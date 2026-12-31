package scscf

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A contactPlan belongs to one terminating request. Only the proxy's
// request loop advances it, including when the no-answer timer fires.
type contactPlan struct {
	remaining []registrar.Contact
	breadth   int // zero for non-INVITE delivery, which is unchanged
	deadline  time.Time
	stopped   bool
	multiple  bool
	entry     string // what this node's Record-Route entry says of the leg
}

// RFC 5393 §5.3.3. Enforce a single positive decimal field and cap before
// integer overflow, even when the peer sends a very long sequence of digits.
func incomingBreadth(m *sip.Message) (int, bool) {
	const limit = 60
	switch m.Count(sip.HdrMaxBreadth) {
	case 0:
		return limit, true
	case 1:
		n := 0
		for _, d := range strings.TrimSpace(m.Get(sip.HdrMaxBreadth)) {
			if d < '0' || d > '9' {
				return 0, false
			}
			n = min(limit, 10*n+int(d-'0'))
		}
		return n, n > 0
	default:
		return 0, false
	}
}

// contacts are in stable descending preference after GRUU, Accept-Contact
// and Reject-Contact filtering. RFC 3841 §9.1 no-fork selects just one.
func planContacts(m *sip.Message, contacts []registrar.Contact) (*contactPlan, bool) {
	p := &contactPlan{remaining: contacts}
	if m.Method != sip.MethodInvite {
		return p, true
	}
	width, ok := incomingBreadth(m)
	if !ok {
		return nil, false
	}
	p.breadth = width
	if len(contacts) > 1 && m.HasOption(sip.HdrRequestDisposition, "no-fork") {
		p.remaining = contacts[:1]
	}
	p.multiple = len(p.remaining) > 1
	return p, true
}

// A P-CSCF serving several devices needs separate dialog and media keys
// even when an earlier target's cleanup overlaps the next priority tier.
// Mark only the terminating P-CSCF Route, never the stored registration.
func forkRoute(v string) string {
	a, err := sip.ParseAddr(v)
	if err != nil || a.URI.User != "term" || !a.URI.IsSIP() {
		return v
	}
	a.URI.SetParam("pfork", "")
	return a.String()
}

func (p *contactPlan) routes(e *proxy.Engine, path []string) []string {
	if !p.multiple || len(path) == 0 {
		return path
	}
	// Only the exact Path advertised by a directly connected P-CSCF in
	// this process gets the hint. Other nodes and peers need no extension.
	for _, n := range e.Nodes() {
		if n.Fn.Name() != "pcscf" {
			continue
		}
		for _, l := range n.Listeners() {
			if path[0] == "<"+l.URI("term", true)+">" {
				out := slices.Clone(path)
				out[0] = forkRoute(path[0])
				return out
			}
		}
	}
	return path
}

// Reserve a whole equal-priority group before sending any branch. Only
// after its final failures can the next group reuse the full budget.
func (p *contactPlan) nextGroup() ([]registrar.Contact, bool) {
	group := p.remaining
	if len(group) == 0 {
		return nil, true
	}
	if p.breadth > 0 {
		q := group[0].Priority()
		n := 1
		for n < len(group) && group[n].Priority() == q {
			n++
		}
		if n > p.breadth {
			return nil, false
		}
		group = group[:n]
	}
	p.remaining = p.remaining[len(group):]
	return group, true
}

func (p *contactPlan) timedOut() bool {
	return !p.deadline.IsZero() && !time.Now().Before(p.deadline)
}

// A lower preference may wait for an entire ringing interval. Recheck its
// binding before delivery. Do not ring a replacement, an expired contact
// or a device that no longer matches the original contact preferences.
func (p *contactPlan) retainCurrent(rec *registrar.Record) {
	now := time.Now()
	p.remaining = slices.DeleteFunc(p.remaining, func(c registrar.Contact) bool {
		for _, live := range rec.Contacts {
			if live.Expires.After(now) && live.Since.Equal(c.Since) && live.URI == c.URI &&
				live.Instance == c.Instance && live.RegID == c.RegID && live.Params == c.Params &&
				live.Priority() == c.Priority() && slices.Equal(live.Path, c.Path) {
				return false
			}
		}
		return true
	})
}

// start returns zero when a group was sent, 480 for exhaustion, 440 for
// insufficient breadth and 487 for a caller CANCEL. A synchronous failure
// resolving every member of a group need not wait for a reply.
func (p *contactPlan) start(r *proxy.Request) int {
	allowed := func() bool { return !p.stopped && !p.timedOut() && r.MayFork() }
	for len(p.remaining) > 0 {
		if !r.MayFork() {
			return 487
		}
		if p.stopped || p.timedOut() {
			return 480
		}
		group, ok := p.nextGroup()
		if !ok {
			return 440
		}
		sent := false
		for i, c := range group {
			t := proxy.Target{URI: c.URI, RecordRoute: true, RRParams: p.entry, Routes: p.routes(r.Node.E, c.Path)}
			if p.breadth > 0 {
				if !allowed() {
					break
				}
				share := p.breadth / len(group)
				if i < p.breadth%len(group) {
					share++
				}
				t.CanSend = allowed
				t.Modify = func(m *sip.Message) { m.Set(sip.HdrMaxBreadth, strconv.Itoa(share)) }
			}
			if _, err := r.Forward(t); err == nil {
				sent = true
			} else {
				r.Node.Log.Debug("contact unreachable", "contact", c.URI, "err", err)
			}
		}
		if sent {
			return 0
		}
	}
	if !r.MayFork() {
		return 487
	}
	return 480
}

// Retry only device or network availability failures. A prior 486 may
// outrank a later 403 in the proxy's aggregate "best" response, so check
// each actual branch result, never just that aggregate.
func retryContact(code int) bool {
	return code == 408 || code == 480 || code == 486 || code/100 == 5
}
