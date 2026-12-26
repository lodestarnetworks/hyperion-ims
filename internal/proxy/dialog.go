package proxy

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Dialog is what a record-routing proxy keeps to end an established call
// itself (RFC 3261 §12 seen from the middle of the route set): each side's
// view of the dialog identifiers, its remote target and the route set
// towards it. It is captured from the INVITE and its 2xx, kept current
// with the CSeq of subsequent requests, and used to send BYE to both
// parties when a call has to be cut off (credit exhausted, bearer lost,
// operator request), as Kamailio's dialog module does with dlg_end_dlg.
type Dialog struct {
	CallID string
	// Caller is what a request towards the caller needs, Callee what a
	// request towards the callee needs.
	Caller, Callee DialogSide

	mu        sync.Mutex
	callerTag string
	claimed   atomic.Bool
}

// Claim marks the dialog as being ended by us; only the first caller gets
// true, so a call is torn down once however many reasons arrive together.
func (d *Dialog) Claim() bool { return d.claimed.CompareAndSwap(false, true) }

// Unclaim gives the dialog back after a claim that came to nothing.
func (d *Dialog) Unclaim() { d.claimed.Store(false) }

// Raise records that a request with CSeq n was sent towards the callee
// (toCallee) or the caller, for requests seen before the dialog was
// captured.
func (d *Dialog) Raise(toCallee bool, n uint32) {
	d.mu.Lock()
	side := &d.Caller
	if toCallee {
		side = &d.Callee
	}
	if n > side.CSeq {
		side.CSeq = n
	}
	d.mu.Unlock()
}

// DialogSide is one direction of a dialog.
type DialogSide struct {
	From, To string   // header values of a request sent to this side, tags included
	Target   string   // the side's remote target (its Contact URI)
	Routes   []string // route set towards the side, next hop first
	CSeq     uint32   // highest CSeq number sent towards this side
	// Listener is the socket requests to this side leave from (nil: chosen
	// by protocol and address family).
	Listener *transport.Listener
	// Resolve, when set, decides the destination instead of Routes and
	// Target (the P-CSCF sends to a UE's registered address or protected
	// port). It is called when the request is sent, so it sees the latest
	// registration.
	Resolve func() (transport.Target, *transport.Listener, bool)
}

// CaptureDialog records the dialog a 2xx to an INVITE establishes. r.In is
// the INVITE as the caller's side sent it to us, b the branch that carried
// it on and resp the 2xx as it arrived on that branch: call it from
// OnReply before the response is rewritten for the caller.
func (r *Request) CaptureDialog(b *Branch, resp *sip.Message) *Dialog {
	in := r.In
	d := &Dialog{CallID: in.CallID(), callerTag: in.FromTag()}
	// Towards the caller: the identities as the caller knows them, the
	// route set from the Record-Route entries below ours.
	to := in.Get(sip.HdrTo)
	if a, err := sip.ParseAddr(to); err == nil {
		a.SetParam("tag", resp.ToTag())
		to = a.String()
	}
	d.Caller = DialogSide{From: to, To: in.Get(sip.HdrFrom), Target: contactURI(in), Routes: in.Values(sip.HdrRecordRoute)}
	if r.ST != nil {
		d.Caller.Listener = r.ST.Listener()
	}
	// Towards the callee: the identities as the callee answered them (after
	// any rewriting on the way out), the route set from the Record-Route
	// entries above ours, nearest first.
	d.Callee = DialogSide{From: resp.Get(sip.HdrFrom), To: resp.Get(sip.HdrTo), Target: contactURI(resp)}
	if n, _, ok := resp.CSeq(); ok {
		d.Callee.CSeq = n
	}
	if b != nil {
		d.Callee.Listener = b.Listener
		rr := resp.Values(sip.HdrRecordRoute)
		mine := 0 // ours plus the caller side's, as sent on the branch
		if b.Req != nil {
			mine = len(b.Req.Values(sip.HdrRecordRoute))
		}
		for i := len(rr) - mine - 1; i >= 0; i-- {
			d.Callee.Routes = append(d.Callee.Routes, rr[i])
		}
	}
	return d
}

// usable reports whether a socket can reach dst (same transport and
// address family).
func usable(l *transport.Listener, dst transport.Target) bool {
	if l == nil || !strings.EqualFold(l.Cfg.Proto, dst.Proto) {
		return false
	}
	la := l.Cfg.Addr.Addr()
	return la.IsUnspecified() || la.Unmap().Is4() == dst.Addr.Addr().Unmap().Is4()
}

func contactURI(m *sip.Message) string {
	if a, err := sip.ParseAddr(m.First(sip.HdrContact)); err == nil {
		return a.URI.String()
	}
	return ""
}

// Seen notes a subsequent request of the dialog that this proxy forwards,
// with in as received and out as sent on, so a request we originate later
// is never out of order for the side that receives it.
func (d *Dialog) Seen(in, out *sip.Message) {
	n, _, ok := out.CSeq()
	if !ok {
		return
	}
	d.mu.Lock()
	side := &d.Caller
	if in.FromTag() == d.callerTag {
		side = &d.Callee
	}
	if n > side.CSeq {
		side.CSeq = n
	}
	d.mu.Unlock()
}

// Terminate ends the dialog: a BYE to each side along its route set, with
// an optional Reason header value (RFC 3326). It waits up to wait for the
// answers and returns each side's final status (0 when none came in time;
// the transactions carry on regardless).
func (n *Node) Terminate(ctx context.Context, d *Dialog, reason string, wait time.Duration) (caller, callee int) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); caller = n.byeTo(ctx, d, &d.Caller, reason, wait) }()
	go func() { defer wg.Done(); callee = n.byeTo(ctx, d, &d.Callee, reason, wait) }()
	wg.Wait()
	return caller, callee
}

func (n *Node) byeTo(ctx context.Context, d *Dialog, s *DialogSide, reason string, wait time.Duration) int {
	var extra []sip.Header
	if reason != "" {
		extra = []sip.Header{{Name: sip.HdrReason, Value: reason}}
	}
	return n.requestTo(ctx, d, s, sip.MethodBye, "", nil, extra, wait)
}

// RequestTo sends a request of the network's own inside the dialog, to
// the caller or to the callee: an INFO with advice of charge, say. It
// returns the status of the answer (0 when none came within wait).
func (n *Node) RequestTo(ctx context.Context, d *Dialog, toCaller bool, method, contentType string, body []byte, wait time.Duration, extra ...sip.Header) int {
	s := &d.Callee
	if toCaller {
		s = &d.Caller
	}
	return n.requestTo(ctx, d, s, method, contentType, body, extra, wait)
}

func (n *Node) requestTo(ctx context.Context, d *Dialog, s *DialogSide, method, contentType string, body []byte, extra []sip.Header, wait time.Duration) int {
	d.mu.Lock()
	s.CSeq++
	m := NewRequest(method, s.Target, s.From, s.To, d.CallID, int(s.CSeq))
	routes, sock, resolve := s.Routes, s.Listener, s.Resolve
	d.mu.Unlock()
	if m.RequestURI == "" {
		return 0
	}
	for _, rt := range routes {
		m.Add(sip.HdrRoute, rt)
	}
	m.Headers = append(m.Headers, extra...)
	if len(body) > 0 {
		m.SetBody(contentType, body)
	}
	var dst transport.Target
	if resolve != nil {
		var l *transport.Listener
		var ok bool
		dst, l, ok = resolve()
		if !ok {
			return 0 // The registered dialog endpoint is no longer available.
		}
		if l != nil {
			sock = l
		}
		if !n.permit(m, dst, false, false) {
			return 0
		}
	} else {
		// The route set and the remote target are what the dialog's
		// parties wrote: the egress guard holds them to every rule, as
		// it does a relayed request's.
		dsts, err := n.nextHops(ctx, m, Target{})
		if err == nil {
			dsts, err = n.permitted(m, dsts, Target{})
		}
		if err != nil {
			n.Log.Debug("no route for a request inside a dialog", "method", method, "call", d.CallID, "err", err)
			return 0
		}
		dst = dsts[0]
	}
	if !usable(sock, dst) {
		sock = n.Listener(dst.Proto, dst.Addr.Addr())
	}
	if sock == nil {
		return 0
	}
	branch := sip.NewBranch()
	m.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, true))
	resp, err := n.E.TL.Request(m, branch, sock, dst, wait)
	if err != nil {
		n.Log.Debug("no answer to a request inside a dialog", "method", method, "call", d.CallID, "to", s.Target, "err", err)
		return 0
	}
	return resp.StatusCode
}
