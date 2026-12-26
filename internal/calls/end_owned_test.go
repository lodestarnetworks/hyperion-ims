package calls

import "testing"

// EndOwned ends the leg it is given as End does, once, and nothing when
// the key is a new leg's by now: one started again with the same key
// after that leg ended (R11B-SCSCF-STALE-END).
func TestEndOwned(t *testing.T) {
	tb := NewTable(10, "")
	key := Key("scscf", "owned@carrier.example", "inbound")
	first := tb.Start(&Call{Key: key, CallID: "owned@carrier.example", Function: "scscf", Leg: "inbound", FromTag: "first"})
	released := 0
	tb.OnCleanup(key, func(*Call) { released++ })

	if _, ok := tb.EndOwned(key, nil, 503, "no owner", "network"); ok {
		t.Error("a leg ended with no owner given")
	}
	if _, ok := tb.EndOwned(Key("scscf", "other@carrier.example", "inbound"), first, 503, "another key", "network"); ok {
		t.Error("a key with no leg ended")
	}
	if live, ok := tb.Get(key); !ok || live != first || released != 0 {
		t.Fatalf("the leg ended before its own EndOwned (released %d times)", released)
	}
	rec, ok := tb.EndOwned(key, first, 503, "Carrier media relay unavailable", "network")
	if !ok || rec.Code != 503 || rec.Reason != "Carrier media relay unavailable" || rec.EndedBy != "network" || rec.State != "failed" || released != 1 {
		t.Fatalf("EndOwned of the leg: %v, %d %q by %q (%s), released %d times", ok, rec.Code, rec.Reason, rec.EndedBy, rec.State, released)
	}
	if _, ok := tb.EndOwned(key, first, 503, "again", "network"); ok || released != 1 {
		t.Errorf("the leg ended twice (released %d times)", released)
	}

	second := tb.Start(&Call{Key: key, CallID: "owned@carrier.example", Function: "scscf", Leg: "inbound", FromTag: "retry"})
	if second == first {
		t.Fatal("the leg started again is the one that ended")
	}
	tb.OnCleanup(key, func(*Call) { released++ })
	if _, ok := tb.EndOwned(key, first, 503, "stale", "network"); ok {
		t.Error("EndOwned of the leg that ended ended the new one")
	}
	if live, ok := tb.Get(key); !ok || live != second || released != 1 {
		t.Fatalf("the new leg did not go on (released %d times)", released)
	}
	if rec, ok := tb.End(key, 200, "", "party"); !ok || rec.FromTag != "retry" || released != 2 {
		t.Errorf("End of the new leg: %v, tag %q, released %d times", ok, rec.FromTag, released)
	}
}
