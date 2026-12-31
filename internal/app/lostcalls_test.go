package app

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
)

// manyLegNodes starts nodes a, b, c and so on, each a core and an edge, whose
// edge is at 192.0.2.1, 192.0.2.2 and so on.
func manyLegNodes(t *testing.T, n int) []*legNode {
	t.Helper()
	wait := lostCallWait
	lostCallWait = 600 * time.Millisecond
	t.Cleanup(func() { lostCallWait = wait })
	base := t.TempDir()
	var out []*legNode
	for i := range n {
		name := string(rune('a' + i))
		dir := filepath.Join(base, name)
		if i == 0 {
			if err := cluster.Init(dir, "unit", name); err != nil {
				t.Fatal(err)
			}
			out = append(out, startLegNode(t, dir, name))
			continue
		}
		tok, err := cluster.NewToken(out[0].dir, out[0].Cluster.Addr(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.Join(dir, name, tok, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		out = append(out, startLegNode(t, dir, name, out[0].Cluster.Addr()))
	}
	for _, x := range out {
		eventuallyApp(t, "the nodes", func() bool {
			for _, y := range out {
				if !x.Cluster.Alive(y.Cluster.Name()) {
					return false
				}
			}
			return true
		})
	}
	return out
}

// phoneAt gives a node the leg of a phone in the test call.
func (n *legNode) phoneAt() {
	n.Calls.Start(&calls.Call{Key: calls.Key("pcscf", "call-1", "orig"), CallID: "call-1", Function: "pcscf", Leg: "orig", FromTag: "f"})
}

func recordsAt(nodes ...*legNode) (total int, last calls.Call) {
	for _, n := range nodes {
		for _, r := range n.records() {
			if r.Function == "scscf" {
				total, last = total+1, r
			}
		}
	}
	return total, last
}

// TestLostCallClosed: a core has failed with a call, and no node has a phone of
// it any more. One of the others records it, with the time of the failure.
func TestLostCallClosed(t *testing.T) {
	n := manyLegNodes(t, 3)
	n[0].answered(t, n[1], n[2])
	n[0].Cluster.Stop()
	at := time.Now()
	eventuallyApp(t, "a record of the call", func() bool { total, _ := recordsAt(n[1:]...); return total > 0 })
	time.Sleep(2 * lostCallWait)
	total, r := recordsAt(n[1:]...)
	if total != 1 || r.Code != 408 || r.Reason != lostText || r.Ended.Sub(at).Abs() > 300*time.Millisecond {
		t.Errorf("%d records, the last %d %q, %v after the failure", total, r.Code, r.Reason, r.Ended.Sub(at))
	}
	eventuallyApp(t, "the shared record withdrawn", func() bool { it, _ := n[1].Cluster.Get(NSDlg, legKey); return it.Del })
}

// TestLostCoreCallGoesOn: a core has failed, but another node has a phone of
// its call. One core takes the call over, and it goes on.
func TestLostCoreCallGoesOn(t *testing.T) {
	n := manyLegNodes(t, 3)
	n[0].answered(t, n[1], n[2])
	n[2].phoneAt()
	n[0].Cluster.Stop()
	eventuallyApp(t, "the call taken over", func() bool {
		it, _ := n[1].Cluster.Get(NSDlg, legKey)
		return !it.Del && it.Node != "a"
	})
	time.Sleep(2 * lostCallWait)
	if total, _ := recordsAt(n[1:]...); total != 0 {
		t.Error("a call that goes on was recorded as ended")
	}
	owners := 0
	for _, x := range n[1:] {
		if c, ok := x.Calls.Snapshot(legKey); ok && c.Guest == "" {
			owners++
		}
	}
	if owners != 1 {
		t.Errorf("%d cores have the call, want 1", owners)
	}
}

// TestLostCallAskedInVain: a node does not answer, as one of an earlier version.
// It may have the call, so nothing is done.
func TestLostCallAskedInVain(t *testing.T) {
	n := manyLegNodes(t, 3)
	n[0].answered(t, n[1], n[2])
	for _, x := range n[1:] {
		x.Cluster.HandleRPC(liveCallsRPC, func(context.Context, string, json.RawMessage) (any, error) { return nil, errors.New("unknown method") })
	}
	n[0].Cluster.Stop()
	time.Sleep(5 * lostCallWait)
	if total, _ := recordsAt(n[1:]...); total != 0 {
		t.Error("a call was closed although a node did not say whether it has it")
	}
}

// TestLostCallInClusterOfTwo: nobody can say whether the other node has failed
// or is only out of sight. The survivor waits much longer.
func TestLostCallInClusterOfTwo(t *testing.T) {
	toA, toB := newClusterPath(t), newClusterPath(t)
	wait := lostCallWait
	lostCallWait = 100 * time.Millisecond
	t.Cleanup(func() { lostCallWait = wait })
	a, b := twoLegNodesVia(t, toA, toB)
	a.answered(t, b)
	toA.hang()
	toB.hang()
	at := time.Now()
	eventuallyApp(t, "the other node lost", func() bool { return !b.Cluster.Alive("a") })
	time.Sleep(10 * lostCallWait)
	if total, _ := recordsAt(b); total != 0 {
		t.Fatal("closed after a moment")
	}
	eventuallyApp(t, "the call closed", func() bool { total, _ := recordsAt(b); return total == 1 })
	if d := time.Since(at); d < lostCallWaits*lostCallWait {
		t.Errorf("closed after %v", d)
	}
}

// TestCallWithoutPhones: the edge that both phones of a call were behind has
// failed. The core that set the call up is healthy and closes it. With one
// phone behind another edge, the call is that phone's to end.
func TestCallWithoutPhones(t *testing.T) {
	entry := func(ip, leg string) []string {
		return []string{"<sip:" + ip + ":5060;lr;" + leg + ">", "<sip:" + ip + ":6100;lr;ue;" + leg + ">"} // an IPsec phone's port
	}
	for name, tc := range map[string]struct {
		callee string
		closed bool
	}{"both phones gone": {"192.0.2.3", true}, "one phone elsewhere": {"192.0.2.2", false}} {
		t.Run(name, func(t *testing.T) {
			n := manyLegNodes(t, 3)
			n[0].answered(t, n[1], n[2])
			n[0].Calls.Update(legKey, func(c *calls.Call) {
				c.Data["dialog"] = &proxy.Dialog{CallID: "call-1", Caller: proxy.DialogSide{Routes: entry("192.0.2.3", "orig")},
					Callee: proxy.DialogSide{Routes: append([]string{"<sip:tas.test:7060;lr;tas=o>"}, entry(tc.callee, "term")...)}}
			})
			n[2].Cluster.Stop()
			time.Sleep(5 * lostCallWait)
			if total, _ := recordsAt(n[:2]...); (total == 1) != tc.closed || total > 1 {
				t.Errorf("%d records of the call", total)
			}
			if live := n[0].Calls.LiveCount() == 1; live == tc.closed {
				t.Errorf("the call goes on: %v", live)
			}
		})
	}
}

// TestEarlierLifeLookedThrough: a core that has crashed and started again closes
// the calls of its earlier life that nobody has any more, without waiting for a
// request.
func TestEarlierLifeLookedThrough(t *testing.T) {
	n := manyLegNodes(t, 3)
	n[0].answered(t, n[1], n[2])
	n[0].Cluster.Stop()
	back := startLegNode(t, n[0].dir, "a", n[1].Cluster.Addr())
	eventuallyApp(t, "the core back", func() bool { return n[1].Cluster.Alive("a") && n[2].Cluster.Alive("a") })
	eventuallyApp(t, "a record of the call", func() bool { total, _ := recordsAt(back, n[1], n[2]); return total > 0 })
	time.Sleep(2 * lostCallWait)
	if total, _ := recordsAt(back, n[1], n[2]); total != 1 {
		t.Errorf("%d records of the call", total)
	}
}
