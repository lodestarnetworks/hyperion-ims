package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// A call can have a leg on each of several nodes: the edge of each phone, a core
// that serves each party, and the core at a carrier's address. A lookup asks
// every node for its legs, so that the operator need not know which to ask.

const (
	// legsRPC asks a node for its legs of a number's calls.
	legsRPC = "operations.legs"
	// legsWait is how long a lookup waits for the other nodes.
	legsWait = 2 * time.Second
	// maxLive bounds the live legs and relay sessions that a lookup copies.
	maxLive = 4096
	// maxLegs bounds what a node answers with: the latest of them.
	maxLegs = 200
)

type legsQuery struct {
	Number string `json:"number"`
}

// legsReply stays between the nodes. What leaves them is lookupReport.
type legsReply struct {
	Legs         []calls.Call `json:"legs"`
	TakenOver    []int        `json:"taken_over,omitempty"` // which of them this node took over
	LiveSkipped  bool         `json:"live_skipped,omitempty"`
	MediaSkipped bool         `json:"media_skipped,omitempty"`
}

// lookupLeg is a leg as one node recorded it.
type lookupLeg struct {
	calls.Call
	node, site string
}

// lookupServers says whose records a lookup has.
type lookupServers struct {
	Asked    int      `json:"asked"`
	Answered int      `json:"answered"`
	Missing  []string `json:"missing,omitempty"`
}

// numberLegs are this node's legs of the calls a number took part in, with what
// the relay has counted so far for those that are up.
func numberLegs(a *app.App, n string) (out legsReply) {
	records := a.Calls.Recent(5000, "")
	if a.Calls.LiveCount() <= maxLive {
		records = append(records, a.Calls.Live()...)
	} else {
		out.LiveSkipped = true
	}
	live := map[string]*calls.Call{}
	// A call that an application server has sent to several numbers has a leg for
	// each, which belongs to the call that it came from.
	from := map[string]*calls.Call{}
	for i := range records {
		if c := &records[i]; c.Within != "" {
			from[c.Within] = nil
		}
	}
	for i := range records {
		if c := &records[i]; len(from) > 0 {
			if _, ok := from[c.Key]; ok {
				from[c.Key] = c
			}
		}
	}
	concerns := func(c *calls.Call) bool {
		for ; c != nil; c = from[c.Within] {
			if lookupIdentity(c.Caller) == n || lookupIdentity(c.Callee) == n {
				return true
			}
		}
		return false
	}
	for i := range records {
		c := &records[i]
		// A leg that this node only carries along is its owner's to tell of.
		if c.Emergency || c.Guest != "" || !concerns(c) {
			continue
		}
		c.Data = nil
		out.Legs = append(out.Legs, *c)
	}
	slices.SortFunc(out.Legs, func(x, y calls.Call) int { return x.Created.Compare(y.Created) })
	out.Legs = out.Legs[max(0, len(out.Legs)-maxLegs):]
	for i := range out.Legs {
		c := &out.Legs[i]
		if c.Adopted {
			out.TakenOver = append(out.TakenOver, i)
		}
		if c.Ended.IsZero() && c.Media == "builtin" && c.Key != "" && c.CallID != "" {
			live[c.Key] = c
		}
	}
	if len(live) == 0 {
		return out
	}
	relay, ok := a.Env.Anchor("builtin").(*media.Relay)
	if !ok {
		return out
	}
	if total, _, _, _ := relay.Capacity(); total > maxLive {
		out.MediaSkipped = true
		return out
	}
	for _, session := range relay.Sessions() {
		if c := live[session.Key]; c != nil && !session.Standby && session.CallID == c.CallID {
			c.MediaStats = &session.Stats
		}
	}
	return out
}

// legsHandler answers another node's lookup. It has as many at a time as this
// node has of its own.
func (s *Server) legsHandler() cluster.RPCHandler {
	slots := make(chan struct{}, 2)
	return func(ctx context.Context, _ string, body json.RawMessage) (any, error) {
		var q legsQuery
		if json.Unmarshal(body, &q) != nil || q.Number == "" || lookupNumber(q.Number) != q.Number {
			return nil, errors.New("not a number")
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-time.After(legsWait):
			return nil, errors.New("busy")
		}
		return numberLegs(s.App, q.Number), nil
	}
}

// legs has every node's legs of the calls of a number. What a node that does not
// answer has seen is missing, and the report says so.
func (out *lookupReport) legs(ctx context.Context, a *app.App, n string) (all []lookupLeg) {
	add := func(node, site string, r legsReply) {
		for i, c := range r.Legs {
			c.Adopted = slices.Contains(r.TakenOver, i)
			all = append(all, lookupLeg{c, node, site})
		}
		if r.LiveSkipped {
			out.Limits = append(out.Limits, "Live calls were skipped on "+node+", which has more than 4,096 active legs.")
		}
		if r.MediaSkipped {
			out.Limits = append(out.Limits, "Live media counters were skipped on "+node+", whose relay has more than 4,096 sessions.")
		}
	}
	add(cmp.Or(out.Node, "this node"), out.Site, numberLegs(a, n))
	cl := a.Cluster
	if cl == nil {
		return all
	}
	members := slices.DeleteFunc(cl.Members(), func(m cluster.Member) bool { return m.Self })
	if len(members) == 0 {
		return all
	}
	replies := make([]*legsReply, len(members))
	ctx, cancel := context.WithTimeout(ctx, legsWait)
	defer cancel()
	var wg sync.WaitGroup
	for i, m := range members {
		if m.State != "alive" {
			continue
		}
		wg.Go(func() {
			var r legsReply
			if cl.Call(ctx, m.Name, legsRPC, legsQuery{n}, &r) == nil {
				replies[i] = &r
			}
		})
	}
	wg.Wait()
	out.Servers = &lookupServers{Asked: len(members) + 1, Answered: 1}
	for i, m := range members {
		node := lookupLabel(m.Name)
		if replies[i] == nil {
			out.Servers.Missing = append(out.Servers.Missing, node)
			continue
		}
		out.Servers.Answered++
		add(node, lookupLabel(m.Site), *replies[i])
	}
	if missing := out.Servers.Missing; len(missing) > 0 {
		out.Limits = append(out.Limits, "No answer from "+strings.Join(missing, ", ")+". What only they have recorded is missing here.")
	}
	return all
}

// lookupPart is what one node's function saw of a call.
type lookupPart struct {
	Node             string       `json:"node"`
	Site             string       `json:"site"`
	Function         string       `json:"function"`
	Leg              string       `json:"leg"`
	State            string       `json:"state"`
	Code             int          `json:"code,omitempty"`
	TakenOver        bool         `json:"taken_over,omitempty"` // from a node that had failed
	Media            *lookupMedia `json:"media,omitempty"`
	PolicyInitial    string       `json:"policy_initial,omitempty"`
	PolicyUpdate     string       `json:"policy_update,omitempty"`
	CreditInitial    string       `json:"credit_initial,omitempty"`
	CreditEnd        string       `json:"credit_end,omitempty"`
	UsageFinal       string       `json:"usage_final,omitempty"`
	UsageOutstanding bool         `json:"usage_outstanding,omitempty"`
}

// maxParts bounds the path that a report gives.
const maxParts = 24

// path puts a call's legs in the order in which it goes through the network, from
// the caller to the phone called.
func path(legs []*lookupLeg, n string) (out []lookupPart) {
	order := func(l *lookupLeg) int {
		phone := l.Function == "pcscf" || l.Function == "accounts"
		switch {
		case phone && l.Leg == "orig":
			return 0
		case l.Leg == "inbound":
			return 1
		case l.Leg == "orig":
			return 2
		case l.Function == "tas":
			return 3
		case l.Leg == "exit":
			return 4
		case phone:
			return 7
		case l.Leg == "term":
			return 5
		}
		return 6
	}
	legs = slices.Clone(legs)
	slices.SortStableFunc(legs, func(x, y *lookupLeg) int {
		return cmp.Or(cmp.Compare(order(x), order(y)), x.Created.Compare(y.Created))
	})
	for _, l := range legs[:min(len(legs), maxParts)] {
		p := lookupPart{Node: l.node, Site: l.site, Function: known(l.Function, "pcscf", "scscf", "tas", "accounts"),
			Leg: known(l.Leg, "orig", "term", "exit", "inbound", "vm", "as"), State: l.State, Code: sipResult(l.Code), TakenOver: l.Adopted}
		p.serviceEvidence(&l.Call, n)
		if l.MediaStats != nil {
			m := packetEvidence(*l.MediaStats)
			p.Media = &m
		}
		out = append(out, p)
	}
	return out
}

// Related application-server legs may have different endpoints. Require
// the exact party and role even if the parent matched the requested number.
// Never forward opaque answers, session identifiers or raw failure detail.
func (p *lookupPart) serviceEvidence(c *calls.Call, n string) {
	if c == nil || n == "" || c.Emergency || c.Guest != "" {
		return
	}
	from := c.Leg == "orig" && lookupIdentity(c.Caller) == n
	switch {
	case c.Function == "pcscf" && (from || c.Leg == "term" && lookupIdentity(c.Callee) == n):
		if c.RxInitial != "" {
			p.PolicyInitial = policyAnswer(c.RxInitial)
		}
		if c.RxUpdate != "" {
			p.PolicyUpdate = policyAnswer(c.RxUpdate)
		}
	case c.Function == "scscf" && from:
		if c.Charged {
			p.CreditInitial = "granted"
		}
		if c.Ended.IsZero() || c.State != "ended" && c.State != "failed" {
			return
		}
		switch v := lookupCharging(c); v {
		case "refused", "unavailable":
			if !c.Charged {
				p.CreditEnd = v
			}
		case "cut_off":
			p.CreditEnd = v
		}
		if !c.Charged {
			return
		}
		switch c.RoFinal {
		case "acknowledged", "rejected", "unanswered", "unknown":
			p.UsageFinal = c.RoFinal
		case "":
			return
		default:
			p.UsageFinal = "unknown"
		}
		p.UsageOutstanding = c.RoOutstanding
	}
}

// known lets only the words through that the report may have.
func known(word string, words ...string) string {
	if slices.Contains(words, word) {
		return word
	}
	return "other"
}

// lostNodes notes the nodes that this one lost while a call was up, or just
// before: the first thing to look at when it did not go as it should.
func (out *lookupReport) lostNodes(a *app.App, from, to time.Time, parts []lookupPart) {
	for _, e := range a.Events.Recent(1000, "cluster.member", "") {
		if state, _ := e.Data["state"].(string); state != "dead" || e.Time.Before(from.Add(-5*time.Second)) || e.Time.After(to.Add(5*time.Second)) {
			continue
		}
		node := lookupLabel(e.Subject)
		if node == "" || slices.ContainsFunc(out.Faults, func(f lookupFault) bool { return f.Step == "cluster" && strings.Contains(f.Summary, " "+node+" ") }) {
			continue
		}
		f := lookupFault{At: e.Time, Step: "cluster", Summary: "This server lost contact with " + node + " around this call.",
			Action: "Check that server and the path to it."}
		if slices.ContainsFunc(parts, func(p lookupPart) bool { return p.TakenOver }) {
			f.Action += " Another server took a part of the call over."
		}
		out.Faults = append(out.Faults, f)
	}
}
