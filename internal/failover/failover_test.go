package failover

import (
	"net/netip"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	c := func(prio int, held, preempt bool) Claim {
		return Claim{Address: "203.0.113.10", Priority: prio, Held: held, Preempt: preempt}
	}
	since := func(cl Claim, at int64) Claim { cl.Since = at; return cl }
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
		{"two holders: the worse took it later and keeps it", since(c(100, true, false), 9), []NodeClaim{nc("b", true, since(c(200, true, false), 8))}, 2, 2, false, true},
		{"two holders: the better took it earlier and lets go", since(c(200, true, false), 8), []NodeClaim{nc("b", true, since(c(100, true, false), 9))}, 2, 2, false, false},
		{"two holders at the same count: the better keeps it", since(c(200, true, false), 9), []NodeClaim{nc("b", true, since(c(100, true, false), 9))}, 2, 2, false, true},
		{"two holders, one does not say: the worse lets go", since(c(100, true, false), 9), []NodeClaim{nc("b", true, c(200, true, false))}, 2, 2, false, false},
		{"held before does not count for a candidate", since(c(100, false, false), 9), []NodeClaim{nc("b", true, since(c(200, false, false), 8))}, 2, 2, false, false},
		{"a later holder still gives way to one that preempts", since(c(100, true, false), 9), []NodeClaim{nc("b", true, since(c(200, false, true), 8))}, 2, 2, false, false},
		{"it lacks phones and the other does not: leave it", c(Rank(200, LacksFew), false, false), []NodeClaim{nc("b", true, c(1, false, false))}, 2, 2, false, false},
		{"it lacks a few and the other many: take it", c(Rank(1, LacksFew), false, false), []NodeClaim{nc("b", true, c(Rank(255, LacksMany), false, false))}, 2, 2, false, true},
		{"both lack many: the better node takes it", c(Rank(200, LacksMany), false, false), []NodeClaim{nc("b", true, c(Rank(100, LacksMany), false, false))}, 2, 2, false, true},
		{"one that is drained comes after one that lacks many", c(LastRank, false, false), []NodeClaim{nc("b", true, c(Rank(1, LacksMany), false, false))}, 2, 2, false, false},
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

// TestKeepFor: an interface that is told to keep an address for so long has
// lost it before another node may take it over, though the kernel counts in
// whole seconds and can be one late. Below two seconds that cannot be had.
func TestKeepFor(t *testing.T) {
	for _, tc := range []struct{ left, keep time.Duration }{
		{5 * time.Second, 4 * time.Second},
		{4999 * time.Millisecond, 3 * time.Second},
		{4 * time.Second, 3 * time.Second},
		{2 * time.Second, time.Second},
		{1999 * time.Millisecond, time.Second},
		{700 * time.Millisecond, time.Second},
		{time.Nanosecond, time.Second}, // never 0, which is for good
		{0, time.Second},
		{-time.Hour, time.Second},
		{time.Hour, time.Hour - time.Second},
	} {
		if got := KeepFor(tc.left); got != tc.keep {
			t.Errorf("%v left: kept for %v, want %v", tc.left, got, tc.keep)
		}
		if tc.left >= 2*time.Second && KeepFor(tc.left)+time.Second > tc.left {
			t.Errorf("%v left: the interface can keep it for longer", tc.left)
		}
	}
}
