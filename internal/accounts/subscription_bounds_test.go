package accounts

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/metrics"
)

// TestSubscriptionBounds (R9-ACC-SUBS): an account's subscriptions are
// bounded on each leg apart, so what the network sets up towards its
// phones never takes the place of what they set up themselves. At the
// bound a new subscription takes the place of the one ending soonest that
// no 2xx accepted, and is refused when a 2xx accepted them all; the whole
// table is bounded too, and expired subscriptions make room first. The
// bounds come from the configuration (the defaults when it says nothing),
// and every refusal and eviction is counted, with the table's size.
func TestSubscriptionBounds(t *testing.T) {
	reg := metrics.NewRegistry()
	s := subscriptions{capped: reg.Vec("ims_accounts_subscriptions_capped_total", "", "leg", "bound", "action"), limits: func() (int, int) { return 13, 4 }}
	now := time.Now()
	n := 0
	sub := func(user, leg string, lasts time.Duration) *dialogSet {
		n++
		ds := newDialogSet(leg, fmt.Sprintf("sub-%d@test", n), "subscriber", user, false, party{phone: leg == "o"})
		ds.setExpiry(now.Add(lasts))
		return ds
	}
	accept := func(ds *dialogSet) { ds.answered("notifier", party{confirmed: true}) }
	add := func(ds *dialogSet, want bool, what string) {
		t.Helper()
		if got := s.add(ds, now); got != want {
			t.Fatalf("%s: kept %v, want %v", what, got, want)
		}
	}
	counted := func(want map[string]uint64) {
		t.Helper()
		for _, leg := range []string{"o", "t"} {
			for _, bound := range []string{"account", "total"} {
				for _, action := range []string{"evicted", "refused"} {
					k := leg + " " + bound + " " + action
					if got := s.capped.With(leg, bound, action).Value(); got != want[k] {
						t.Errorf("%s: counted %d, want %d", k, got, want[k])
					}
				}
			}
		}
	}

	// The phone's own message waiting, accepted, ending soonest of all.
	mwi := sub("desk", "o", 10*time.Minute)
	accept(mwi)
	add(mwi, true, "the phone's own subscription")
	// The network's towards the phone: a full share, none accepted yet.
	var towards []*dialogSet
	for i := range 4 {
		ds := sub("desk", "t", time.Hour+time.Duration(i)*time.Minute)
		towards = append(towards, ds)
		add(ds, true, "a subscription towards the phone")
	}
	// One more takes the place of the one of those ending soonest, never
	// the phone's own.
	more := sub("desk", "t", 2*time.Hour)
	add(more, true, "one more towards the phone")
	if s.has(towards[0]) || !s.has(mwi) || !s.has(towards[1]) {
		t.Fatalf("evicted: the soonest towards the phone %v, the phone's own %v", !s.has(towards[0]), !s.has(mwi))
	}
	// Once a 2xx accepted all of them, a new one is refused.
	for _, ds := range append(towards[1:], more) {
		accept(ds)
	}
	add(sub("desk", "t", time.Hour), false, "a subscription towards a phone whose share is all accepted")
	counted(map[string]uint64{"t account evicted": 1, "t account refused": 1})

	// The phone's own share is its own: three more fit beside its message
	// waiting, and the next takes the place of the soonest of those not
	// accepted, though the accepted message waiting ends sooner.
	var own []*dialogSet
	for i := range 3 {
		ds := sub("desk", "o", time.Hour+time.Duration(i)*time.Minute)
		own = append(own, ds)
		add(ds, true, "the phone's own")
	}
	add(sub("desk", "o", 3*time.Hour), true, "one more of the phone's own")
	if !s.has(mwi) || s.has(own[0]) || !s.has(own[1]) {
		t.Fatalf("the phone's own: message waiting kept %v, the soonest not accepted gone %v", s.has(mwi), !s.has(own[0]))
	}
	// Expired subscriptions make room before any other goes.
	brief := sub("other", "t", time.Second)
	add(brief, true, "a brief subscription of another account")
	for i := range 3 {
		add(sub("other", "t", time.Hour+time.Duration(i)*time.Minute), true, "another account's")
	}
	later := now.Add(2 * time.Second)
	if !s.add(sub("other", "t", time.Hour), later) || s.has(brief) {
		t.Fatal("an expired subscription was not the one to make room")
	}
	counted(map[string]uint64{"t account evicted": 1, "t account refused": 1, "o account evicted": 1})
	// The whole table: 4 + 4 + 4 kept, room for one more, then 503.
	if s.len() != 12 {
		t.Fatalf("%d kept, want 12", s.len())
	}
	add(sub("third", "o", time.Hour), true, "the last place in the table")
	add(sub("third", "o", time.Hour), false, "a subscription beyond the table's bound")
	counted(map[string]uint64{"t account evicted": 1, "t account refused": 1, "o account evicted": 1, "o total refused": 1})
	if s.len() != 13 {
		t.Fatalf("%d kept, want 13", s.len())
	}

	// Without the configuration's bounds: 64 per account and leg, 16384 in
	// all.
	var plain subscriptions
	if total, per := plain.bounds(); total != 16384 || per != 64 {
		t.Errorf("default bounds %d, %d", total, per)
	}
	plain.limits = func() (int, int) { return 0, 0 }
	if total, per := plain.bounds(); total != 16384 || per != 64 {
		t.Errorf("bounds of a configuration without them %d, %d", total, per)
	}
	var b strings.Builder
	reg.WriteProm(&b)
	if !strings.Contains(b.String(), `ims_accounts_subscriptions_capped_total{leg="t",bound="account",action="evicted"} 1`) {
		t.Errorf("the counter's series:\n%s", b.String())
	}
}
