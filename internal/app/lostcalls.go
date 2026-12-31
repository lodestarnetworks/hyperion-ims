package app

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Calls that nobody will end.
//
// Two kinds of call never see a hang-up at a core. The core that had set the
// first up has failed, and the call ended without a request through another:
// it would have no record. The second has lost the edge that both its phones
// were behind: a core would keep its legs, and any charging, for twelve hours
// and then record a call of that length. Some time after a node has gone, the
// other cores go through what is left of its calls. They ask every node that
// can have a phone, an account or a service of a call whether it has this one.
// Only when all of them say no is the call closed. A call that goes on is
// taken over, and with it its charging.
//
// No party is told: if two phones still talk to each other directly, only the
// record ends early.

// lostCallWait is how long a node must have been gone before its calls are
// gone through, and how often that happens.
var lostCallWait = 20 * time.Second

const (
	// lostCallWaits is how many times as long a cluster of two waits, where
	// nobody can say whether the other node is only out of sight.
	lostCallWaits = 30
	// lostCallBatch bounds how many calls are asked about, or taken over,
	// at a time.
	lostCallBatch = 500

	liveCallsRPC = "calls.live"
)

type liveCallsQuery struct {
	IDs []string `json:"ids"`
}

type liveCallsAnswer struct {
	Live []string `json:"live"`
}

// callEnds are the functions whose legs show that a call goes on: a phone, an
// account or a service is behind them.
var callEnds = []string{"pcscf", "accounts", "tas"}

func (l *servingLegs) watchLost(every time.Duration) {
	l.cl.HandleRPC(liveCallsRPC, func(_ context.Context, _ string, body json.RawMessage) (any, error) {
		var q liveCallsQuery
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		return liveCallsAnswer{Live: l.goingOn(q.IDs)}, nil
	})
	safe.Go(l.a.Log, "calls of failed nodes", func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-l.cl.Done():
				return
			case <-t.C:
				l.closeLost(every)
				l.countPlaced(false)
			}
		}
	})
}

// lostLeg is a leg that may have been lost with a node: a shared record whose
// owner has gone, or a leg of this node's own.
type lostLeg struct {
	rec  dialogRecord
	rev  int64 // of the shared record
	left bool  // the owner had said goodbye
	mine *calls.Call
}

func (l *servingLegs) closeLost(wait time.Duration) {
	members, self := l.cl.Members(), l.cl.Name()
	total, alive := votes(self, members)
	certain := total >= 3 || !slices.ContainsFunc(members, func(m cluster.Member) bool { return m.State == "dead" })
	if !certain {
		wait *= lostCallWaits
	} else if 2*alive <= total {
		return
	}
	gone, edge := map[string]bool{}, false // by node, whether it said goodbye
	var last time.Time                     // when the last of them was heard for the last time
	for _, m := range members {
		if m.Self || standing(m) {
			continue
		}
		if time.Since(m.Seen) < wait {
			return // its phones may still turn up elsewhere
		}
		gone[m.Name], edge = m.State == "left", edge || m.Has("pcscf")
		if m.Seen.After(last) {
			last = m.Seen
		}
	}
	// A core that has started again looks after its earlier life itself.
	if back := time.Since(l.started); back > wait && back < 3*wait {
		gone[self] = true
		if last.Before(l.started) {
			last = l.started
		}
	}
	if len(gone) == 0 {
		return
	}
	var legs []lostLeg
	for _, it := range l.cl.Items(NSDlg) {
		left, ok := gone[it.Node]
		if !ok || it.Del || it.Expired(time.Now()) || !l.cl.IsOwner("scscf", it.Key, it.Node) {
			continue
		}
		rec, ok := readLeg(it)
		if !ok || it.Node == self && (rec.Started.Equal(l.started) || rec.Started.IsZero()) {
			continue
		}
		if e := rec.Ending; e == nil {
			legs = append(legs, lostLeg{rec: rec, rev: it.Rev, left: left})
		} else if !legOwnerStands(l.cl, e.Owner, rec.Started) {
			l.record(rec, *e) // the node that was to see to it has gone as well
		}
	}
	if edge {
		for _, c := range l.a.Calls.Live() {
			if c.Function != "scscf" || c.State != "answered" || c.Guest != "" {
				continue
			}
			if d, _ := l.a.Calls.Value(c.Key, "dialog").(*proxy.Dialog); d != nil && phonesGone(members, d.State()) {
				if live, ok := l.a.Calls.Get(c.Key); ok {
					legs = append(legs, lostLeg{rec: dialogRecord{Call: c}, mine: live})
				}
			}
		}
	}
	closed, taken := 0, 0
	for batch := range slices.Chunk(legs, lostCallBatch) {
		up, sure := l.inProgress(members, batch)
		for _, x := range batch {
			c := x.rec.Call
			if x.mine == nil {
				if it, _ := l.cl.Get(NSDlg, c.Key); it.Rev != x.rev {
					continue // it has ended, or somebody has it, by now
				}
			}
			switch {
			case up[c.CallID]:
				if x.mine == nil && certain {
					leg := l.shared(x.rec)
					leg.Call.Guest, leg.Call.Adopted, leg.Call.Bequeathed = "", true, x.left
					l.a.S.CarryOn(leg, false)
					taken++
				}
			case !sure:
			case x.mine != nil:
				l.a.Calls.EndOwnedAt(c.Key, x.mine, 408, lostText, "system", last)
				closed++
			default:
				l.record(x.rec, legEnding{Code: 408, Reason: lostText, By: "system", At: last})
				closed++
			}
		}
		if len(batch) == lostCallBatch {
			time.Sleep(100 * time.Millisecond) // each leg taken over is shared again
		}
	}
	if closed+taken > 0 {
		l.a.Env.Emit("call.lost", "scscf", "", fmt.Sprintf("After the loss of a node, %d call legs that nobody has any more were closed and %d were taken over", closed, taken),
			map[string]any{"closed": closed, "taken_over": taken})
	}
}

const lostText = "Lost with its node"

// inProgress asks the nodes which of the legs' calls they have. sure says that
// every node that can have one has answered.
func (l *servingLegs) inProgress(members []cluster.Member, legs []lostLeg) (up map[string]bool, sure bool) {
	var ids []string
	for _, x := range legs {
		if id := x.rec.Call.CallID; !slices.Contains(ids[max(0, len(ids)-4):], id) { // a call's legs mostly come together
			ids = append(ids, id)
		}
	}
	up, sure = map[string]bool{}, true
	for _, id := range l.goingOn(ids) {
		up[id] = true
	}
	for _, m := range members {
		if m.Self || !standing(m) || !slices.ContainsFunc(callEnds, m.Has) {
			continue
		}
		var ans liveCallsAnswer
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := l.cl.Call(ctx, m.Name, liveCallsRPC, liveCallsQuery{IDs: ids}, &ans)
		cancel()
		if err != nil {
			sure = false // out of sight, or of an earlier version
			continue
		}
		for _, id := range ans.Live {
			up[id] = true
		}
	}
	return up, sure
}

// goingOn lists those of the calls that go on at this node.
func (l *servingLegs) goingOn(ids []string) []string {
	out := l.a.Calls.InProgress(ids, callEnds)
	if l.a.edge != nil {
		out = append(out, l.a.edge.talking(ids)...)
	}
	return out
}

// phonesGone reports whether both parties of a call are phones behind edges
// that have stopped, at addresses that no other edge has. Another party, a
// carrier or an account, or a phone behind an edge that goes on, hangs up by
// itself.
func phonesGone(members []cluster.Member, d *proxy.DialogState) bool {
	gone := func(routes []string) bool {
		for i, r := range routes {
			a, err := sip.ParseAddr(r)
			if err != nil || !a.URI.HasParam("ue") {
				continue
			}
			if stoppedFunction(members, "pcscf", &a.URI) {
				return true
			}
			// With IPsec, that entry names a port of the phone's own. The
			// edge's entry towards the core comes before it.
			if i > 0 {
				if b, err := sip.ParseAddr(routes[i-1]); err == nil {
					return stoppedFunction(members, "pcscf", &b.URI)
				}
			}
			return false
		}
		return false
	}
	return d != nil && gone(d.Caller.Routes) && gone(d.Callee.Routes)
}
