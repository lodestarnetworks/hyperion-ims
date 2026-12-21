package failover

import (
	"net/netip"
	"testing"
)

func TestDecide(t *testing.T) {
	c := func(prio int, held, preempt bool) Claim {
		return Claim{Address: "203.0.113.10", Priority: prio, Held: held, Preempt: preempt}
	}
	nc := func(node string, alive bool, cl Claim) NodeClaim {
		return NodeClaim{Node: node, Alive: alive, Claim: cl}
	}
	for _, tc := range []struct {
		name         string
		mine         Claim
		others       []NodeClaim
		total, alive int
		quorum, want bool
	}{
		{"alone: take it", c(100, false, false), nil, 1, 1, false, true},
		{"the better node takes it", c(100, false, false), []NodeClaim{nc("b", true, c(200, false, false))}, 2, 2, false, false},
		{"the best node takes it", c(200, false, false), []NodeClaim{nc("b", true, c(100, false, false))}, 2, 2, false, true},
		{"equal priority: the lower name", c(100, false, false), []NodeClaim{nc("a", true, c(100, false, false))}, 2, 2, false, false},
		{"held elsewhere: leave it", c(200, false, false), []NodeClaim{nc("b", true, c(100, true, false))}, 2, 2, false, false},
		{"the holder died: take it", c(100, false, false), []NodeClaim{nc("b", false, c(200, true, false))}, 2, 1, false, true},
		{"holding: keep it (no preemption)", c(100, true, false), []NodeClaim{nc("b", true, c(200, false, false))}, 2, 2, false, true},
		{"holding: a better node preempts", c(100, true, false), []NodeClaim{nc("b", true, c(200, false, true))}, 2, 2, false, false},
		{"preempting waits for the release", c(200, false, true), []NodeClaim{nc("b", true, c(100, true, false))}, 2, 2, false, false},
		{"two holders: the better keeps it", c(200, true, false), []NodeClaim{nc("b", true, c(100, true, false))}, 2, 2, false, true},
		{"two holders: the worse lets go", c(100, true, false), []NodeClaim{nc("b", true, c(200, true, false))}, 2, 2, false, false},
		{"cut off from the majority: let go", c(200, true, false), nil, 3, 1, true, false},
		{"with the majority: take it", c(100, false, false), []NodeClaim{nc("b", false, c(200, true, false))}, 3, 2, true, true},
	} {
		if got := Decide("m", tc.mine, tc.others, tc.total, tc.alive, tc.quorum); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFloatingRegistry(t *testing.T) {
	defer SetFloating(nil)
	SetFloating([]netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::10")})
	if !IsFloating(netip.MustParseAddr("::ffff:203.0.113.10")) || !IsFloating(netip.MustParseAddr("2001:db8::10")) || IsFloating(netip.MustParseAddr("203.0.113.11")) {
		t.Fatal("registry")
	}
	if got := Floating(); len(got) != 2 || got[0] != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("%v", got)
	}
}
