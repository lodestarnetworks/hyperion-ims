package pcscf

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The two P-CSCF Record-Routes appear in opposite order for the two
// parties. Both must resolve to the same branch with a stable metric label.
func TestForkLegRoutes(t *testing.T) {
	p := &PCSCF{Env: &core.Env{Calls: calls.NewTable(10, "")}}
	t.Cleanup(p.Calls.Close)
	const id = "fork|one@test"
	branch := func(token string) string {
		ue := sip.Addr{URI: sip.MustURI("sip:p.test;lr;ue;term;pleg=" + token)}
		core := sip.Addr{URI: sip.MustURI("sip:p.test;lr;term;pleg=" + token)}
		first := p.legKeyOf([]sip.Addr{ue, core}, id)
		if other := p.legKeyOf([]sip.Addr{core, ue}, id); first != other {
			t.Fatalf("inconsistent route sides: %q vs %q", first, other)
		}
		return first
	}
	winner, loser := branch("0011223344556677"), branch("ffeeddccbbaa9988")
	if winner == loser || legOf(winner) != "term" || legOf(loser) != "term" {
		t.Fatalf("bad terminating keys: %q and %q", winner, loser)
	}
	for _, invalid := range []string{"1", "0123456789abcdeg", "00112233445566778"} {
		if got := branch(invalid); got != "" {
			t.Fatal("malformed branch selected a call", got)
		}
	}
	for _, dir := range []string{"orig", "term"} {
		got := p.legKeyOf([]sip.Addr{{URI: sip.MustURI("sip:p.test;lr;" + dir)}}, id)
		if got != calls.Key("pcscf", id, dir) || got == winner || got == loser {
			t.Fatal("ordinary call key changed", got)
		}
	}
	// A delayed 487 and policy response must not release or attach
	// resources to the new answered branch under the same Call-ID.
	start := func(key string) *calls.Call {
		return p.Calls.Start(&calls.Call{Key: key, Function: "pcscf", CallID: id, Leg: "term"})
	}
	old := start(loser)
	newer := start(winner)
	p.Calls.Answer(winner, "winner")
	released := 0
	if !p.Calls.AttachResource(winner, newer, func(c *calls.Call) { c.Rx = true }, func(*calls.Call) { released++ }) {
		t.Fatal("failed to attach policy to winner")
	}
	p.Calls.End(loser, 487, "Cancelled", "network")
	if p.Calls.AttachResource(loser, old, func(*calls.Call) {}, func(*calls.Call) {}) || released != 0 {
		t.Fatal("stale branch affected winner")
	}
	if live, answered := p.Calls.Count(); live != 1 || answered != 1 {
		t.Fatalf("winner lost after 487, live=%d answered=%d", live, answered)
	}
	p.Calls.End(winner, 200, "BYE", "ue")
	if released != 1 || p.Calls.LiveCount() != 0 {
		t.Fatal("winner's policy was not released exactly once")
	}
}
