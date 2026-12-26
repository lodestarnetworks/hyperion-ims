package accounts

import (
	"fmt"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/metrics"
)

// TestSubscriptionBoundsOwnAccepted (R10-ACC-SUBS-OWN): when a 2xx
// accepted every subscription in an account's own share, a new one of
// its phones' is not refused: it takes the place of their own ending
// soonest, and the eviction is counted. Expired ones still go first, then
// one no 2xx accepted, and the network's share towards the phones is
// still refused when a 2xx accepted them all.
func TestSubscriptionBoundsOwnAccepted(t *testing.T) {
	reg := metrics.NewRegistry()
	s := subscriptions{capped: reg.Vec("ims_accounts_subscriptions_capped_total", "", "leg", "bound", "action"), limits: func() (int, int) { return 100, 3 }}
	now := time.Now()
	n := 0
	sub := func(leg string, lasts time.Duration) *dialogSet {
		n++
		ds := newDialogSet(leg, fmt.Sprintf("own-%d@test", n), "subscriber", "desk", false, party{phone: leg == "o"})
		ds.setExpiry(now.Add(lasts))
		return ds
	}
	accept := func(ds *dialogSet) { ds.answered("notifier", party{confirmed: true}) }
	add := func(ds *dialogSet, at time.Time, want bool, what string) {
		t.Helper()
		if got := s.add(ds, at); got != want {
			t.Fatalf("%s: kept %v, want %v", what, got, want)
		}
	}
	counted := func(leg, action string, want uint64) {
		t.Helper()
		if got := s.capped.With(leg, "account", action).Value(); got != want {
			t.Errorf("%s account %s: counted %d, want %d", leg, action, got, want)
		}
	}

	// The phone's own, all accepted: its message waiting lasts longest.
	mwi := sub("o", 3*time.Hour)
	first := sub("o", time.Hour)
	second := sub("o", 2*time.Hour)
	for _, ds := range []*dialogSet{mwi, first, second} {
		accept(ds)
		add(ds, now, true, "the phone's own")
	}
	// The phone subscribes again without ending its old subscriptions:
	// each new one is kept in place of the one of theirs ending soonest.
	again := sub("o", time.Hour+30*time.Minute)
	accept(again)
	add(again, now, true, "a new subscription of the phone's, all its own accepted")
	if s.has(first) || !s.has(mwi) || !s.has(second) || !s.has(again) {
		t.Fatalf("the soonest of the phone's own gone %v; kept: message waiting %v, the others %v %v", !s.has(first), s.has(mwi), s.has(second), s.has(again))
	}
	counted("o", "evicted", 1)
	counted("o", "refused", 0)
	unaccepted := sub("o", 4*time.Hour)
	add(unaccepted, now, true, "another new one of the phone's")
	if s.has(again) || !s.has(mwi) || !s.has(second) {
		t.Fatalf("the soonest of the phone's own gone %v; message waiting kept %v", !s.has(again), s.has(mwi))
	}
	counted("o", "evicted", 2)

	// One no 2xx accepted yet goes before any accepted one, though those
	// end sooner.
	pending := sub("o", 5*time.Hour)
	add(pending, now, true, "a new one of the phone's, one of its own not accepted")
	if s.has(unaccepted) || !s.has(second) || !s.has(mwi) {
		t.Fatalf("the one not accepted gone %v; kept: the accepted %v, message waiting %v", !s.has(unaccepted), s.has(second), s.has(mwi))
	}
	counted("o", "evicted", 3)

	// An expired one makes room first, and is not counted.
	later := now.Add(2*time.Hour + time.Second)
	add(sub("o", 7*time.Hour), later, true, "a new one of the phone's after one of its own expired")
	if s.has(second) || !s.has(mwi) {
		t.Fatalf("the expired one gone %v; message waiting kept %v", !s.has(second), s.has(mwi))
	}
	counted("o", "evicted", 3)

	// The network's towards the phone: refused once a 2xx accepted them
	// all, and never in place of the phone's own.
	for i := range 3 {
		ds := sub("t", time.Hour+time.Duration(i)*time.Minute)
		accept(ds)
		add(ds, now, true, "a subscription towards the phone")
	}
	add(sub("t", 8*time.Hour), now, false, "a subscription towards the phone, its share all accepted")
	counted("t", "refused", 1)
	counted("t", "evicted", 0)
	counted("o", "evicted", 3)
	if !s.has(mwi) || s.len() != 6 {
		t.Fatalf("message waiting kept %v, %d kept, want 6", s.has(mwi), s.len())
	}
}
