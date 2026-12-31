package scscf

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ro"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
)

func remoteEndingFixture(t *testing.T) (*SCSCF, *ocs, SharedLeg) {
	t.Helper()
	o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 0, false }}
	s := creditSCSCF(t, o)
	s.CreditSettle = time.Hour
	answer := time.Now().UTC().Add(-45 * time.Second)
	return s, o, SharedLeg{
		Call: calls.Call{
			Key: creditKey, CallID: "credit-call", Function: "scscf", Leg: "orig", State: "answered",
			FromTag: "near", ToTag: "far", Created: answer.Add(-3 * time.Second), Answered: answer,
			Charged: true, Adopted: true,
		},
		Credit: &CreditState{
			Session: "origin.test;1;2", Served: "sip:a@test", Called: "+441",
			Next: 3, Reported: 5, Granted: 120, At: answer.Add(5 * time.Second),
		},
	}
}

// The remote hang-up happened earlier. Its time and the five seconds that
// were already reported must survive both ways of closing the same call.
func closeRemoteLeg(t *testing.T, s *SCSCF, o *ocs, leg SharedLeg) {
	t.Helper()
	at := leg.Call.Answered.Add(12500 * time.Millisecond)
	s.EndShared(leg, 200, "", "callee", at)
	if _, live := s.Calls.Get(leg.Call.Key); live {
		t.Error("matching leg still live")
	}
	recent := s.Calls.Recent(2, "")
	if len(recent) != 1 || !recent[0].Ended.Equal(at) || recent[0].EndedBy != "callee" ||
		recent[0].RoFinal != "acknowledged" || recent[0].RoOutstanding {
		t.Errorf("expected one confirmed remote ending, got %+v", recent)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	want := ccr{Session: leg.Credit.Session, Type: ro.Termination, Number: 4, Used: 7}
	if len(o.got) != 1 || o.got[0] != want {
		t.Errorf("expected exactly %+v, got %+v", want, o.got)
	}
}

func TestEndSharedMatchesServingIdentity(t *testing.T) {
	// Match the serving-leg identity used in cluster publication. Each stale
	// ending reuses the lookup key. Times can differ even with identical tags.
	for _, tc := range []struct {
		name   string
		change func(*calls.Call)
	}{
		{"earlier creation", func(c *calls.Call) { c.Created = c.Created.Add(-time.Second) }},
		{"earlier answer", func(c *calls.Call) { c.Answered = c.Answered.Add(-time.Second) }},
		{"caller tag", func(c *calls.Call) { c.FromTag = "previous" }},
		{"callee tag", func(c *calls.Call) { c.ToTag = "previous" }},
		{"call ID", func(c *calls.Call) { c.CallID = "previous" }},
		{"function", func(c *calls.Call) { c.Function = "pcscf" }},
		{"leg", func(c *calls.Call) { c.Leg = "term" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, leg := remoteEndingFixture(t)
			owner := s.CarryOn(leg, false)
			session := s.Calls.Value(creditKey, "ro")
			old := leg
			tc.change(&old.Call)
			s.EndShared(old, 200, "", "caller", old.Call.Answered.Add(10*time.Second))
			check(t, "no settlement for an unrelated ending", o.seen())
			if live, ok := s.Calls.Get(creditKey); !ok || live != owner || session == nil ||
				s.Calls.Value(creditKey, "ro") != session || len(s.Calls.Recent(2, "")) != 0 {
				t.Fatal("stale ending displaced the current call or its credit")
			}
			closeRemoteLeg(t, s, o, leg)
		})
	}
}

func TestEndSharedClosesExactLeg(t *testing.T) {
	t.Run("already carried", func(t *testing.T) {
		s, o, leg := remoteEndingFixture(t)
		s.CarryOn(leg, false)
		// The same instants can arrive with different time zone offsets.
		zone := time.FixedZone("peer", 3600)
		leg.Call.Created = leg.Call.Created.In(zone)
		leg.Call.Answered = leg.Call.Answered.In(zone)
		closeRemoteLeg(t, s, o, leg)
	})
	t.Run("first seen on hang-up", func(t *testing.T) {
		s, o, leg := remoteEndingFixture(t)
		closeRemoteLeg(t, s, o, leg)
	})
	t.Run("guest remains with its owner", func(t *testing.T) {
		s, o, leg := remoteEndingFixture(t)
		guest := leg
		guest.Call.Guest, guest.Call.Adopted = "origin", false
		owner := s.CarryOn(guest, false)
		handed := 0
		s.Calls.GuestEnd = func(c calls.Call) bool {
			handed++
			return c.Guest == guest.Call.Guest
		}
		leg.Call.Created = leg.Call.Created.Add(-time.Second)
		s.EndShared(leg, 200, "", "caller", leg.Call.Answered.Add(10*time.Second))
		if live, ok := s.Calls.Get(creditKey); !ok || live != owner || handed != 0 {
			t.Fatal("unrelated ending handed back a guest")
		}
		if _, ok := s.Calls.EndOwned(creditKey, owner, 200, "", "caller"); !ok || handed != 1 || len(s.Calls.Recent(2, "")) != 0 {
			t.Fatal("guest did not hand the genuine ending to its owner")
		}
		check(t, "no local charge for a guest", o.seen())
	})
}

// The prior owner's update has been sent but its reply is still in flight.
// The newer owner already counted that update and has a different one open.
func TestCreditReclaimedDuringUpdate(t *testing.T) {
	for _, tc := range []struct {
		name string
		code uint32
	}{
		{"stale renewal", d.ResultSuccess},
		{"stale rejection", ro.EndUserServiceDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, leg := remoteEndingFixture(t)
			leg.Credit.Reported = 7
			leg.Credit.Open = &usageReport{Number: 2, Used: 10}
			owner := s.CarryOn(leg, false)
			rs := s.Calls.Value(creditKey, "ro").(*roSession)
			newer := CreditState{
				Session: leg.Credit.Session, Next: 7, Reported: 17, Granted: 600, At: time.Now().UTC(),
				Open: &usageReport{Number: 6, Used: 13},
			}
			// The peer handler runs on its own goroutine. Capture the installed
			// timer under the session lock and make assertions on the test thread.
			var installed *timerwheel.Timer
			o.mu.Lock()
			o.answer = func(r ccr) (uint32, uint32, bool) {
				if r.Type == ro.Update && r.Number == 2 {
					s.ReclaimCredit(creditKey, &newer)
					rs.mu.Lock()
					installed = rs.interim
					rs.mu.Unlock()
					return tc.code, 120, false
				}
				return d.ResultSuccess, 600, false
			}
			o.mu.Unlock()
			s.chargeUpdate(rs)
			o.mu.Lock()
			timer := installed
			o.mu.Unlock()
			rs.mu.Lock()
			unchanged := timer != nil && timer == rs.interim
			rs.mu.Unlock()
			if !unchanged {
				t.Error("stale reply replaced the reclaimed timer")
			}
			if st := rs.state(); st == nil || st.Next != 8 || st.Reported != newer.Reported || st.Granted != newer.Granted ||
				!st.At.Equal(newer.At) || st.Open == nil || *st.Open != *newer.Open {
				t.Errorf("stale reply changed the reclaimed report or grant: %+v", st)
			}
			if len(s.Events.Recent(4, "ro.exhausted", "")) != 0 {
				t.Error("stale denial attempted to disconnect the reclaimed call")
			}
			at := leg.Call.Answered.Add(36500 * time.Millisecond)
			end, ok := s.Calls.EndOwnedAt(creditKey, owner, 200, "", "caller", at)
			if !ok || end.RoFinal != "acknowledged" || end.RoOutstanding {
				t.Error("wrong final usage evidence")
			}
			check(t, "reclaimed usage", o.seen(), "U2 used 10 again", "U6 used 13 again", "T8 used 6")
		})
	}
}
