//go:build linux

package app

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSiteLossBrokenPath uses the isolated runner documented on
// TestSiteLossProtectedMedia. Nobody fails. The path between the holder of
// the floating address and its first successor breaks while both still reach
// the third node and the phones, as when one of three links between sites
// goes. The successor must leave the address, and the call on it, where
// they are.
func TestSiteLossBrokenPath(t *testing.T) {
	requireLossNamespace(t)
	runProtectedLoss(t, "caller", brokenPath)
}

// breakPath stops traffic between two nodes' bridge ports. Each still
// reaches every other port.
func breakPath(t *testing.T, a, b *lossNode, broken bool) {
	t.Helper()
	for _, n := range []*lossNode{a, b} {
		link, err := netlink.LinkByName(n.Name + "br")
		lossCheck(t, err)
		lossCheck(t, netlink.LinkSetIsolated(link, broken))
	}
}

// TestSiteLossCutOff cuts the holder of the floating address off from the
// other two nodes, while it still reaches the phones: its cluster links
// fail, silently, both ways or only outwards, so that it goes on hearing the
// others. The next node must take over, and at no time may two nodes hold
// the address: both would answer for it on the same network.
func TestSiteLossCutOff(t *testing.T) {
	requireLossNamespace(t)
	for name, bothWays := range map[string]bool{"both ways": true, "outwards": false} {
		t.Run(name, func(t *testing.T) {
			// A process that the host does not let run cannot let go. Such a
			// trial says nothing, and is done again.
			for try := range 4 {
				done := false
				t.Run(strconv.Itoa(try+1), func(t *testing.T) { done = runCutOff(t, bothWays) })
				if done || t.Failed() {
					return
				}
			}
			t.Error("the host paused the nodes in every trial")
		})
	}
}

// deafen has a node send nothing to the others. Its route to the phones stays.
func deafen(t *testing.T, n *lossNode, others ...*lossNode) {
	t.Helper()
	ns, err := netns.GetFromPid(n.cmd.Process.Pid)
	lossCheck(t, err)
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	lossCheck(t, err)
	defer h.Close()
	block := func(ip string) {
		dst, err := netlink.ParseIPNet(ip + "/32")
		lossCheck(t, err)
		lossCheck(t, h.RouteAdd(&netlink.Route{Dst: dst, Type: unix.RTN_BLACKHOLE}))
	}
	for _, o := range others {
		block(o.IP)
	}
	// Each new route has the connections look for their way again. One that did so in
	// the very moment that the route to its peer came in goes on as before (Linux 6.8,
	// in 151 of 27,000 trials of just that). One more route makes it look once more.
	time.Sleep(time.Millisecond)
	block("10.92.0.250") // nobody's
}

// runCutOff reports false when two nodes had the address, and the host had not
// let this process or the nodes run for longer than the holder lets go before
// the others take over.
func runCutOff(t *testing.T, bothWays bool) (conclusive bool) {
	br := lossBridge(t)
	first := startLossNode(t, br, 1, nil, false)
	second := startLossNode(t, br, 2, first, false)
	third := startLossNode(t, br, 3, first, false)
	eventuallyApp(t, "one holder, all linked", func() bool {
		a, b, c := first.read(t), second.read(t), third.read(t)
		return a.Held && !b.Held && !c.Held && a.SurvivorAlive && b.PrimaryAlive && c.PrimaryAlive && c.SurvivorAlive
	})
	deafen(t, first, second, third)
	if bothWays {
		deafen(t, second, first)
		deafen(t, third, first)
	}
	cut := time.Now()
	var released, taken, pause time.Duration
	last := cut
	for time.Since(cut) < 40*lossHeartbeat() && (taken == 0 || time.Since(cut) < taken+5*lossHeartbeat()) {
		// Whether each has it on its interface, which is what answers. The
		// holder is read last: a move between two readings cannot look like
		// two holders then.
		held := 0
		for _, n := range []*lossNode{third, second, first} {
			st := n.read(t)
			if st.HasVIP {
				held++
			}
			switch {
			case n == first && !st.HasVIP && released == 0:
				released = time.Since(cut)
			case n == second && st.HasVIP && taken == 0:
				taken = time.Since(cut)
			}
		}
		pause = max(pause, time.Since(last))
		last = time.Now()
		if held > 1 {
			if pause > lossHeartbeat()/2 {
				t.Logf("%d nodes had the address %v after the cut, but the host stood still for %v", held, time.Since(cut), pause)
				return false
			}
			t.Fatalf("%d nodes had the address %v after the cut (longest pause %v)", held, time.Since(cut), pause)
		}
		time.Sleep(time.Millisecond)
	}
	if released == 0 || taken == 0 {
		b, c := second.read(t), third.read(t)
		t.Fatalf("released after %v, taken after %v (0: never); the others hear the first node: %v and %v", released, taken, b.PrimaryAlive, c.PrimaryAlive)
	}
	t.Logf("cut off: released after %v, taken over after %v", released, taken)
	return true
}

func verifyBrokenPath(t *testing.T, parent context.Context, holder, successor, third *lossNode, alice, bob *lossPhone, d *ua.Dialog, replicas func(lossStatus, bool) bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	a, b, c := holder.read(t), successor.read(t), third.read(t)
	if !a.Held || !a.HasVIP || b.Held || b.HasVIP || c.Held || c.HasVIP {
		t.Errorf("address held by %v/%v/%v (on the interface %v/%v/%v), want the holder alone", a.Held, b.Held, c.Held, a.HasVIP, b.HasVIP, c.HasVIP)
	}
	if b.PrimaryAlive || a.SurvivorAlive || !c.PrimaryAlive || !c.SurvivorAlive {
		t.Fatalf("the path did not break as meant: successor sees holder %v, holder sees successor %v, third sees them %v/%v",
			b.PrimaryAlive, a.SurvivorAlive, c.PrimaryAlive, c.SurvivorAlive)
	}
	if !slices.Equal(b.PrimaryHeardBy, []string{third.Name}) {
		t.Errorf("the successor knows of the holder through %v, want %s", b.PrimaryHeardBy, third.Name)
	}
	if !replicas(a, false) || !replicas(b, true) || !replicas(c, true) {
		t.Error("the call's media or its copies changed")
	}
	breakPath(t, holder, successor, false)
	eventuallyApp(t, "the path back, nothing moved", func() bool {
		a, b, c := holder.read(t), successor.read(t), third.read(t)
		if !a.Held || b.Held || c.Held {
			t.Fatal("the address moved when the path came back")
		}
		return b.PrimaryAlive && a.SurvivorAlive
	})
	bye, err := alice.Hangup(ctx, d)
	lossCheck(t, err)
	if bye == nil || bye.StatusCode != 200 || bob.byes.Load() != 1 {
		t.Fatalf("hanging up: %s, %d delivered", statusOf(bye), bob.byes.Load())
	}
	eventuallyApp(t, "the call released everywhere", func() bool {
		return lossEmpty(holder.read(t)) && lossEmpty(successor.read(t)) && lossEmpty(third.read(t))
	})
	t.Log("holder and successor lost each other: address, call and media stayed with the holder")
}
