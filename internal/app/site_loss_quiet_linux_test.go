//go:build linux

package app

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// TestSiteLossQuietPair uses the isolated runner of TestSiteLossProtectedMedia.
// Phone handover is off. Both nodes can carry the audio during a partition,
// but only the original edge has the dialog. Keep each relay silent in turn
// for longer than its timeout while the phones talk through its peer.
func TestSiteLossQuietPair(t *testing.T) {
	quietPair(t, false)
}

// Exercise the copy first as well. It has no local SIP leg to protect it.
func TestSiteLossQuietCopy(t *testing.T) {
	quietPair(t, true)
}

func quietPair(t *testing.T, copyFirst bool) {
	requireLossNamespace(t)
	g := newLossGround(t)
	role := groundRole{Kind: "full", Site: "a", Float: routedVIP, Routed: true,
		Phones: false, Silence: 10 * time.Second, ReleaseOnly: true}
	first := g.add(t, "site-a", 200, role)
	role.Site = "b"
	second := g.add(t, "site-b", 100, role)
	var routes lossRoutes
	routes.follow(t, first, second)
	g.ready(t, first)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, routedVIP), g.phone(t, 2, routedVIP)
	lossCheck(t, alice.Register(ctx, 600))
	lossCheck(t, bob.Register(ctx, 600))
	id := alice.call(t, ctx, bob).CallID
	eventuallyApp(t, "two standby relay sessions without phone handover", func() bool {
		s := second.look(t)
		return s.Copies == 2 && s.Legs == 0 && s.Kept == 0
	})
	talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
	defer func() {
		if !talk.end(t, 2*time.Second) {
			t.Error("the call did not carry audio both ways")
		}
	}()
	fresh := func() {
		t.Helper()
		if !talk.both(int(talk.sent.Load())+1, 20, 3*time.Second) {
			t.Fatal("missing fresh numbered audio on the original ports")
		}
	}
	fresh()
	talk.lose()
	mend := sync.OnceFunc(part(t, first, second))
	defer mend()
	eventuallyApp(t, "both isolated nodes holding the media address", func() bool {
		a, b := first.look(t), second.look(t)
		routes.mu.Lock()
		defer routes.mu.Unlock()
		return a.Holds && b.Holds && len(a.Alive) == 1 && len(b.Alive) == 1 && routes.moves >= 2
	})
	// Change only the simulated phones' next hop. The VIP, ports and the
	// two RTP sequence spaces stay the same throughout the original call.
	via := func(n *lossNode) {
		t.Helper()
		lossCheck(t, netlink.RouteReplace((&lossSite{n: n}).via(g.bridge)))
		fresh()
	}
	path := []*lossNode{second, first}
	if copyFirst {
		path = []*lossNode{first, second}
	}
	for _, n := range path {
		via(n)
		time.Sleep(role.Silence + 6*time.Second) // the watchdog runs every five seconds
		fresh()
		a, b := first.look(t), second.look(t)
		if !a.Holds || !b.Holds || a.Relays != 2 || b.Relays != 2 ||
			a.answered("pcscf", id) != 2 || b.answered("pcscf", id) != 0 {
			t.Fatalf("while routing through %s: %d and %d active relays, %d and %d phone legs",
				n.Name, a.Relays, b.Relays, a.answered("pcscf", id), b.answered("pcscf", id))
		}
	}
	via(path[0])
	mend()
	// Reconnection can back off for 15 seconds. Require fresh frames
	// after the election, not just a count accumulated during the split.
	for until := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		a, b := first.look(t), second.look(t)
		if len(a.Alive) == 2 && len(b.Alive) == 2 && a.Holds != b.Holds {
			if a.Holds {
				via(first)
			} else {
				via(second)
			}
			return
		}
		if time.Now().After(until) {
			t.Fatal("the pair did not converge to one holder")
		}
	}
}
