package scscf

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ro"
)

func TestFinalUsageResult(t *testing.T) {
	if finalUsage(&ro.Answer{Code: d.ResultSuccess}) != "unknown" {
		t.Fatal("unmatched success")
	}
	if finalUsage(nil) != "unanswered" {
		t.Fatal("missing reply")
	}
	for code, want := range map[uint32]string{0: "unknown", 1001: "unknown", d.ResultSuccess: "acknowledged", 2002: "unknown", 3002: "rejected", ro.CreditLimitReached: "rejected", 5003: "rejected", 6000: "unknown"} {
		if got := finalUsage(&ro.Answer{Code: code, FinalCode: code}); got != want {
			t.Fatalf("code %d: %s", code, got)
		}
	}
}

// Exercise the wire, the real takeover cleanup and the stored call record.
// The test OCS returns an outer success even when the individual service
// rejects the request. No second termination may be sent.
func TestFinalUsageOnAdoptedLeg(t *testing.T) {
	for _, tc := range []struct {
		name string
		code uint32
		want string
	}{
		{"accepted", d.ResultSuccess, "acknowledged"},
		{"service rejection", 5003, "rejected"},
		{"no answer", 0, "unanswered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return tc.code, 0, false }}
			s := creditSCSCF(t, o)
			s.CreditSettle = time.Hour
			takeOver(s, 30*time.Second, CreditState{Next: 1, Granted: 60, At: time.Now()})
			owner, live := s.Calls.Get(creditKey)
			if !live {
				t.Fatal("missing adopted leg")
			}
			leg, ok := s.Calls.EndOwnedAt(creditKey, owner, 200, "", "caller", owner.Answered.Add(12500*time.Millisecond))
			if !ok || leg.RoFinal != tc.want || leg.RoOutstanding || !leg.Charged {
				t.Fatalf("bad final evidence %t %q %v", ok, leg.RoFinal, leg.RoOutstanding)
			}
			if _, again := s.Calls.End(creditKey, 200, "", "caller"); again {
				t.Fatal("closed twice")
			}
			records := s.Calls.Recent(2, "")
			if len(records) != 1 || records[0].RoFinal != tc.want || records[0].Data != nil {
				t.Fatal("history mismatch")
			}
			check(t, "only one final request", o.seen(), "T2 used 12")
		})
	}
}

func TestFinalUsageEarlierUnanswered(t *testing.T) {
	o := &ocs{answer: func(r ccr) (uint32, uint32, bool) {
		if r.Type == ro.Update {
			return 0, 0, false
		}
		return d.ResultSuccess, 0, false
	}}
	s := creditSCSCF(t, o)
	now := time.Now().UTC()
	owner := s.Calls.Start(&calls.Call{Key: creditKey, CallID: "credit-call", Function: "scscf", Leg: "orig", Charged: true, Created: now.Add(-13 * time.Second), State: "answered", Answered: now.Add(-12500 * time.Millisecond)})
	rs := &roSession{id: "trial", leg: creditKey, callID: "credit-call", number: 2, open: &usageReport{Number: 1, Used: 10}, answered: now.Add(-12500 * time.Millisecond)}
	s.Calls.Update(creditKey, func(c *calls.Call) { c.Data["ro"] = rs })
	s.Calls.OnCleanup(creditKey, func(c *calls.Call) { s.chargeStop(rs, c) })
	leg, ok := s.Calls.EndOwnedAt(creditKey, owner, 200, "", "caller", now)
	if !ok || leg.RoFinal != "acknowledged" || !leg.RoOutstanding {
		t.Fatalf("earlier usage lost %q %v", leg.RoFinal, leg.RoOutstanding)
	}
	check(t, "unresolved seconds never repeated as new usage", o.seen(), "U1 used 10 again", "T2 used 2")
}

func TestFinalUsageCannotCrossOwners(t *testing.T) {
	o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 0, false }}
	s := creditSCSCF(t, o)
	rs := &roSession{id: "first", leg: creditKey, callID: "same", number: 1}
	other := &calls.Call{Key: creditKey, CallID: "same", Charged: true, Ended: time.Now(), Data: map[string]any{"ro": &roSession{id: "second"}}}
	s.chargeStop(rs, other)
	if other.RoFinal != "" || other.RoOutstanding {
		t.Fatal("overwrote another session")
	}
	check(t, "single request", o.seen(), "T1 used 0")
}
