package calls

import (
	"reflect"
	"testing"
	"time"
)

// TestObserveLegSteps: the observer hears each step of a leg's life once,
// whatever is repeated, and a leg carried on from another node is not a
// call that started here.
func TestObserveLegSteps(t *testing.T) {
	tb := NewTable(10, "")
	var got []string
	tb.Observe = func(event string, c Call) { got = append(got, c.Function+"/"+c.Leg+":"+event) }

	orig := Key("pcscf", "a", "orig")
	tb.Start(&Call{Key: orig, CallID: "a", Function: "pcscf", Leg: "orig"})
	tb.Start(&Call{Key: orig, CallID: "a", Function: "pcscf", Leg: "orig"}) // the same leg again
	tb.Early(orig)
	tb.Early(orig)
	if legs, _ := tb.Legs(); legs[[3]string{"pcscf", "orig", "early"}] != 1 || len(legs) != 1 {
		t.Fatalf("ringing: %v", legs)
	}
	tb.Answer(orig, "tag")
	tb.Answer(orig, "tag")
	tb.Update(orig, func(c *Call) { c.Rx = true })
	legs, policy := tb.Legs()
	if legs[[3]string{"pcscf", "orig", "answered"}] != 1 || len(legs) != 1 || policy["pcscf"] != 1 {
		t.Fatalf("answered: %v, policy sessions %v", legs, policy)
	}
	if c, ok := tb.Get(orig); !ok || !c.Rang {
		t.Fatal("the leg rang, and its record does not say so")
	}
	tb.End(orig, 200, "", "caller")
	tb.End(orig, 200, "", "caller")

	// One that is refused without ringing.
	term := Key("pcscf", "b", "term")
	tb.Start(&Call{Key: term, CallID: "b", Function: "pcscf", Leg: "term"})
	tb.End(term, 486, "Busy Here", "network")

	// One another node set up: it arrives answered.
	moved := Key("scscf", "c", "term")
	tb.Start(&Call{Key: moved, CallID: "c", Function: "scscf", Leg: "term", State: "answered", Answered: time.Now()})
	tb.End(moved, 200, "", "callee")

	want := []string{
		"pcscf/orig:started", "pcscf/orig:ringing", "pcscf/orig:answered", "pcscf/orig:ended",
		"pcscf/term:started", "pcscf/term:failed",
		"scscf/term:ended",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("observed\n %v\nwant\n %v", got, want)
	}
	if legs, policy := tb.Legs(); len(legs) != 0 || len(policy) != 0 {
		t.Fatalf("legs left after every call ended: %v %v", legs, policy)
	}
}
