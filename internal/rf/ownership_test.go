package rf

import (
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
)

func billedLeg() calls.Call {
	at := time.Unix(1700000000, 0).UTC()
	return calls.Call{Key: "scscf|call|orig", CallID: "call", Function: "scscf", Leg: "orig",
		FromTag: "caller", ToTag: "first", Created: at, Answered: at.Add(time.Second)}
}

// Use the same registration as Resume, but inspect the writer's buffered
// command directly so neither a network peer nor sleep is needed.
func registeredWriter(t *testing.T, a *Accounting, c calls.Call, id string) *acct {
	t.Helper()
	ac := a.register(c, Settings{}, Session{ID: id}, false)
	if ac == nil {
		t.Fatal("missing accounting writer", id)
	}
	return ac
}

func TestAccountingIgnoresStaleOwner(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*calls.Call)
	}{
		{"key", func(c *calls.Call) { c.Key = "different" }},
		{"creation", func(c *calls.Call) { c.Created = c.Created.Add(-time.Second) }},
		{"answer", func(c *calls.Call) { c.Answered = c.Answered.Add(-time.Millisecond) }},
		{"unanswered", func(c *calls.Call) { c.Answered = time.Time{} }},
		{"caller tag", func(c *calls.Call) { c.FromTag = "other" }},
		{"call ID", func(c *calls.Call) { c.CallID = "other" }},
		{"function", func(c *calls.Call) { c.Function = "pcscf" }},
		{"leg", func(c *calls.Call) { c.Leg = "term" }},
		{"nested", func(c *calls.Call) { c.Within = "parent" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := new(Accounting)
			current := billedLeg()
			writer := registeredWriter(t, a, current, "current")
			old := current
			tc.change(&old)
			if a.SessionFor(old) != nil {
				t.Error("published another call's accounting session")
			}
			a.LeaveLeg(old)
			a.Ended(old)
			if s := a.SessionFor(current); s == nil || s.ID != "current" || a.Live() != 1 || len(writer.stop) != 0 {
				t.Fatal("stale release touched the current accounting session")
			}
			// A different fork can become the surviving answer. The same
			// creation and answer instants also survive a time zone change.
			zone := time.FixedZone("peer", 3600)
			current.ToTag = "second"
			current.Created = current.Created.In(zone)
			current.Answered = current.Answered.In(zone)
			current.Code = 503
			current.Ended = current.Answered.Add(30 * time.Second)
			a.Ended(current)
			a.Ended(current)
			a.LeaveLeg(current)
			if a.Live() != 0 || len(writer.stop) != 1 {
				t.Fatal("expected a single final accounting command")
			}
			if got := <-writer.stop; got.leave || got.cause != 503 || !got.ended.Equal(current.Ended) {
				t.Errorf("incorrect STOP %+v", got)
			}
		})
	}
}

func TestAccountingOverlappingCleanup(t *testing.T) {
	a := new(Accounting)
	first := billedLeg()
	second := first
	second.Created = first.Created.Add(time.Minute)
	second.Answered = first.Answered.Add(time.Minute)
	previous := registeredWriter(t, a, first, "previous")
	current := registeredWriter(t, a, second, "current")
	if a.register(second, Settings{}, Session{ID: "duplicate"}, false) != nil {
		t.Fatal("second writer for the same answer")
	}
	a.Leave(first.Key)
	if a.Session(first.Key) != nil || a.Live() != 2 {
		t.Fatal("key alone selected an ambiguous session")
	}
	if old, next := a.SessionFor(first), a.SessionFor(second); old == nil || old.ID != "previous" || next == nil || next.ID != "current" {
		t.Fatal("wrong accounting session selected for replication")
	}
	a.LeaveLeg(first)
	a.Ended(first)
	if len(previous.stop) != 1 || !(<-previous.stop).leave || len(current.stop) != 0 || a.Live() != 1 {
		t.Fatal("transferring the previous call affected its replacement")
	}
	if s := a.Session(first.Key); s == nil || s.ID != "current" {
		t.Fatal("unique session not available by key")
	}
	a.Leave(second.Key)
	if len(current.stop) != 1 || !(<-current.stop).leave || a.Live() != 0 {
		t.Fatal("single-session Leave failed")
	}
}

func TestAccountingConcurrentRelease(t *testing.T) {
	a := new(Accounting)
	current := billedLeg()
	writer := registeredWriter(t, a, current, "current")
	old := current
	old.Created = old.Created.Add(-time.Minute)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { a.Ended(current) })
		wg.Go(func() { a.LeaveLeg(old) })
		wg.Go(func() { a.SessionFor(current) })
	}
	wg.Wait()
	if a.Live() != 0 || len(writer.stop) != 1 || (<-writer.stop).leave {
		t.Fatal("stale handoff suppressed final accounting or released twice")
	}
}
