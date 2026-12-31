package calls

import (
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"
)

func answeredAccountPair() [2]*Call {
	answered := time.Now().UTC().Add(-time.Minute)
	orig := Call{Key: Key("accounts", "session", "o"), CallID: "session", Function: "accounts", Leg: "orig",
		FromTag: "caller", ToTag: "callee", State: "answered", Created: answered.Add(-time.Second), Answered: answered}
	term := orig
	term.Leg, term.Key = "term", Key("accounts", orig.CallID, "t")
	return [2]*Call{&orig, &term}
}

func TestAdoptAnsweredPairAndEndOwned(t *testing.T) {
	file := &fakeCDR{}
	tb := writerFixture(t, 4, file)
	pair := answeredAccountPair()
	pair[0].Data = map[string]any{"dialog": "saved"}
	var events, ended, released int
	tb.OnAnswer = func(Call) { t.Error("adoption announced a second answer") }
	tb.Observe = func(event string, c Call) {
		if event != "ended" {
			t.Errorf("unexpected event %s", event)
		}
		events++
	}
	tb.OnEnd = func(Call) { ended++ }
	if !tb.AdoptAnsweredPair([2]*Call{pair[1], pair[0]}) {
		t.Fatal("failed to adopt both legs")
	}
	if n, a := tb.Count(); n != 2 || a != 2 || events != 0 || ended != 0 {
		t.Fatalf("live=%d answered=%d events=%d ended=%d", n, a, events, ended)
	}
	if tb.Value(pair[0].Key, "dialog") != "saved" || pair[1].Data == nil {
		t.Fatal("local state unavailable")
	}
	for _, leg := range pair {
		tb.OnCleanup(leg.Key, func(*Call) { released++ })
		snap, ok := tb.Snapshot(leg.Key)
		if !ok || snap.Key != leg.Key || snap.Data != nil || snap.cleanups != nil || snap.Answered != leg.Answered {
			t.Fatal("invalid snapshot")
		}
		snap.State = "changed"
		if _, ok := tb.EndOwned(leg.Key, &snap, 200, "", "party"); ok {
			t.Fatal("snapshot gained ownership")
		}
		rec, ok := tb.EndOwned(leg.Key, leg, 200, "", "party")
		if !ok || rec.State != "ended" || rec.Duration < 60 || rec.Data != nil || rec.cleanups != nil {
			t.Fatal("lost original answer time or retained local state")
		}
		if _, ok := tb.EndOwned(leg.Key, leg, 200, "", "party"); ok {
			t.Fatal("duplicate release")
		}
		if _, ok := tb.Snapshot(leg.Key); ok {
			t.Fatal("ended leg still visible")
		}
	}
	tb.Close()
	if n, a := tb.Count(); n != 0 || a != 0 || ended != 2 || events != 2 || released != 2 {
		t.Fatalf("live=%d answered=%d ended=%d events=%d releases=%d", n, a, ended, events, released)
	}
	dec := json.NewDecoder(file)
	for _, leg := range pair {
		var rec Call
		if err := dec.Decode(&rec); err != nil || rec.Key != leg.Key || rec.Code != 200 ||
			rec.EndedBy != "party" || !rec.Answered.Equal(leg.Answered) || rec.Duration < 60 {
			t.Fatalf("wrong CDR for %s: %v", leg.Leg, err)
		}
	}
	if s := tb.Stats(); s.Written != 2 || s.Dropped != 0 || s.Errors != 0 || s.Pending != 0 {
		t.Fatal(s)
	}
	if tb.AdoptAnsweredPair(answeredAccountPair()) {
		t.Fatal("adopted after CDR shutdown")
	}
}

func TestAdoptAnsweredPairRejectsCollision(t *testing.T) {
	for i := range 2 {
		tb := NewTable(4, "")
		existing := tb.Start(&Call{Key: answeredAccountPair()[i].Key, State: "early"})
		pair := answeredAccountPair()
		if tb.AdoptAnsweredPair(pair) {
			t.Fatal("adopted over an existing leg")
		}
		if live, ok := tb.Get(existing.Key); !ok || live != existing || live.State != "early" {
			t.Fatal("existing leg changed")
		}
		if n, a := tb.Count(); n != 1 || a != 0 || pair[0].Data != nil || pair[1].Data != nil {
			t.Fatal("partial adoption")
		}
	}
}

func TestAdoptAnsweredPairRejectsInvalid(t *testing.T) {
	for name, invalidate := range map[string]func(*Call){
		"empty ID":         func(c *Call) { c.CallID = "" },
		"other ID":         func(c *Call) { c.CallID = "another"; c.Key = Key("accounts", c.CallID, "t") },
		"other key":        func(c *Call) { c.Key = Key("accounts", c.CallID, "o") },
		"other function":   func(c *Call) { c.Function = "scscf" },
		"other leg":        func(c *Call) { c.Leg = "inbound" },
		"empty caller tag": func(c *Call) { c.FromTag = "" },
		"empty callee tag": func(c *Call) { c.ToTag = "" },
		"other caller":     func(c *Call) { c.FromTag = "another" },
		"other answer":     func(c *Call) { c.ToTag = "another" },
		"not answered":     func(c *Call) { c.State = "early" },
		"no creation":      func(c *Call) { c.Created = time.Time{} },
		"no answer":        func(c *Call) { c.Answered = time.Time{} },
		"before creation":  func(c *Call) { c.Answered = c.Created.Add(-time.Second) },
		"ended":            func(c *Call) { c.Ended = time.Now() },
		"released":         func(c *Call) { c.done = true },
		"local resource":   func(c *Call) { c.cleanups = []func(*Call){func(*Call) {}} },
	} {
		t.Run(name, func(t *testing.T) {
			tb := NewTable(4, "")
			pair := answeredAccountPair()
			invalidate(pair[1])
			if tb.AdoptAnsweredPair(pair) || tb.LiveCount() != 0 {
				t.Fatal("invalid pair adopted")
			}
		})
	}
	tb := NewTable(4, "")
	pair := answeredAccountPair()
	if tb.AdoptAnsweredPair([2]*Call{nil, pair[1]}) || tb.AdoptAnsweredPair([2]*Call{pair[0], pair[0]}) {
		t.Fatal("missing or repeated leg adopted")
	}
	pair[0].ToTag, pair[1].ToTag = pair[0].FromTag, pair[1].FromTag
	if tb.AdoptAnsweredPair(pair) {
		t.Fatal("indistinguishable tags adopted")
	}
}

func TestAdoptAnsweredPairConcurrent(t *testing.T) {
	tb := NewTable(4, "")
	start := make(chan struct{})
	won := make(chan [2]*Call, 16)
	var wg sync.WaitGroup
	for range cap(won) {
		wg.Go(func() {
			pair := answeredAccountPair()
			<-start
			if tb.AdoptAnsweredPair(pair) {
				won <- pair
			}
			if n, a := tb.Count(); n != 2 || a != 2 {
				t.Errorf("saw partial adoption: live=%d answered=%d", n, a)
			}
		})
	}
	close(start)
	wg.Wait()
	if len(won) != 1 {
		t.Fatalf("got %d owners", len(won))
	}
	for _, leg := range <-won {
		live, ok := tb.Get(leg.Key)
		if !ok || live != leg {
			t.Fatal("mixed ownership")
		}
	}
}

// TestAdoptAndDetach: a leg goes from one node's table to another's and is no new
// call there. The table that it leaves releases what it held only if it is told
// to. The one that has it when it ends has the record.
func TestAdoptAndDetach(t *testing.T) {
	first, next := NewTable(4, ""), writerFixture(t, 4, &fakeCDR{})
	next.OnAnswer = func(Call) { t.Error("the next node counts another answer") }
	next.Observe = func(event string, _ Call) {
		if event != "ended" {
			t.Errorf("the next node counts a call that is %s", event)
		}
	}
	key := Key("pcscf", "session", "orig")
	c := first.Start(&Call{Key: key, CallID: "session", Function: "pcscf", Leg: "orig"})
	first.Answer(key, "to")
	var order []string
	first.OnCleanup(key, func(*Call) { order = append(order, "held before") })
	if !first.AttachFirst(key, c, func(c *Call) { c.Rx = true }, func(*Call) { order = append(order, "first") }) ||
		!first.AttachResource(key, c, func(*Call) {}, func(*Call) { order = append(order, "held after") }) {
		t.Fatal("the leg does not take what it is to hold")
	}
	if first.AttachFirst(key, new(Call), func(*Call) {}, nil) {
		t.Error("something was attached to another leg")
	}
	there := c.Bare()
	if there.cleanups != nil || there.Data != nil || !there.Rx {
		t.Errorf("another node gets %+v", there)
	}
	release, ok := first.Detach(key, c, time.Now())
	if n, answered := first.Count(); !ok || n != 0 || answered != 0 || len(order) != 0 {
		t.Fatalf("the leg left: %v, %d legs, %d answered, released %q", ok, n, answered, order)
	}
	if _, again := first.Detach(key, c, time.Now()); again {
		t.Error("it has left twice")
	}
	if release(); !slices.Equal(order, []string{"first", "held before", "held after"}) {
		t.Errorf("released in the order %q", order)
	}

	released := 0
	if !next.Adopt(&there, func(*Call) { released++ }) || next.Adopt(new(there.Bare())) {
		t.Fatal("the next node takes the leg once")
	}
	if n, answered := next.Count(); n != 1 || answered != 1 || next.Value(key, "x") != nil {
		t.Errorf("the next node has %d legs, %d answered", n, answered)
	}
	rec, ok := next.EndOwned(key, &there, 200, "", "ue")
	if !ok || released != 1 || !rec.Answered.Equal(c.Answered) || len(next.Recent(4, "")) != 1 || len(first.Recent(4, "")) != 0 {
		t.Errorf("ended %v as %+v, released %d times, %d records there and %d here", ok, rec, released, len(next.Recent(4, "")), len(first.Recent(4, "")))
	}
	next.Close()
	if next.Adopt(new(there.Bare())) {
		t.Error("a table that closes takes a leg")
	}
}
