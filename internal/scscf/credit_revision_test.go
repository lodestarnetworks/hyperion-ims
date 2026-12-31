package scscf

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
)

func TestCreditExpiryDuringReclaim(t *testing.T) {
	s, o, leg := remoteEndingFixture(t)
	owner := s.CarryOn(leg, false)
	rs := s.Calls.Value(creditKey, "ro").(*roSession)
	rs.mu.Lock()
	rev := rs.revision
	rs.mu.Unlock()
	dialog := new(proxy.Dialog)
	s.Calls.Update(creditKey, func(c *calls.Call) { c.Data["dialog"] = dialog })
	asked := 0
	s.MayCharge = func(bool) bool {
		asked++
		s.ReclaimCredit(creditKey, &CreditState{Session: leg.Credit.Session, Next: 7, Reported: 12, Granted: 600, At: time.Now().UTC()})
		return true
	}
	s.creditExhausted(rs, rev)
	rs.mu.Lock()
	timer := rs.interim
	rs.mu.Unlock()
	s.chargeUpdateAt(rs, rev)
	s.creditExhausted(rs, rev)
	rs.mu.Lock()
	intact := timer != nil && rs.interim == timer
	rs.mu.Unlock()
	if !intact || asked != 1 || !dialog.Claim() || len(s.Events.Recent(4, "ro.exhausted", "")) != 0 {
		t.Fatal("stale expiry or retry touched the replacement grant or dialog")
	}
	if c, _ := s.Calls.Get(creditKey); c != owner || s.Calls.Value(creditKey, "ro") != rs {
		t.Fatal("claim no longer live")
	}
	check(t, "no interim or final request", o.seen())
	s.LeaveCredit(creditKey)
	s.Calls.EndOwned(creditKey, owner, 200, "", "caller")
	check(t, "no termination after transfer", o.seen())
}

func TestCreditTransferDuringCleanup(t *testing.T) {
	s, o, leg := remoteEndingFixture(t)
	owner := s.CarryOn(leg, false)
	rs := s.Calls.Value(creditKey, "ro").(*roSession)
	release, ok := s.Calls.DetachServing(owner, leg.Call, time.Now())
	if !ok {
		t.Fatal("could not remove first leg")
	}
	newer := leg
	newer.Call.Created = newer.Call.Created.Add(time.Second)
	state := *leg.Credit
	state.Session = "replacement.test;1;2"
	newer.Credit = &state
	s.CarryOn(newer, false)
	stop := DetachCredit(owner)
	if stop == nil {
		t.Fatal("missing timer release")
	}
	release() // even before Stop, cleanup must see relinquished credit
	stop()
	if rs.state() != nil || s.Calls.Value(creditKey, "ro") == rs {
		t.Fatal("old session survived")
	}
	check(t, "no local termination for a handed off leg", o.seen())
	closeRemoteLeg(t, s, o, newer)
}

func TestCreditCutoffNeedsDialog(t *testing.T) {
	s, o, leg := remoteEndingFixture(t)
	s.CarryOn(leg, false)
	rs := s.Calls.Value(creditKey, "ro").(*roSession)
	rs.mu.Lock()
	rev := rs.revision
	rs.mu.Unlock()
	s.creditExhausted(rs, rev)
	if len(s.Events.Recent(4, "ro.exhausted", "")) != 0 {
		t.Fatal("reported cutoff without a claimed dialog")
	}
	closeRemoteLeg(t, s, o, leg)
}
