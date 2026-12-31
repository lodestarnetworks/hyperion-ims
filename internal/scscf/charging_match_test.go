package scscf

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ro"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The transport correlation is correct but the answer echoes another request.
func TestFinalUsageWrongRequest(t *testing.T) {
	o := &ocs{
		answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 0, false },
		adjust: func(a *d.Message) {
			a.Remove(d.CCRequestNumber)
			a.Add(d.CCRequestNumber.U32(99))
		},
	}
	s := creditSCSCF(t, o)
	s.CreditSettle = time.Hour
	takeOver(s, 30*time.Second, CreditState{Next: 1, Granted: 60, At: time.Now()})
	owner, live := s.Calls.Get(creditKey)
	if !live {
		t.Fatal("missing owner")
	}
	ended, ok := s.Calls.EndOwnedAt(creditKey, owner, 200, "", "caller", owner.Answered.Add(12*time.Second))
	check(t, "only the original request", o.seen(), "T2 used 12")
	if !ok || ended.RoFinal != "unknown" {
		t.Fatalf("mismatched final report marked %q", ended.RoFinal)
	}
}

func TestLateGrantCannotChargeReplacement(t *testing.T) {
	for _, withUse := range []bool{true, false} {
		name := "fallback owner"
		if withUse {
			name = "request owner"
		}
		t.Run(name, func(t *testing.T) {
			o := &ocs{}
			s := creditSCSCF(t, o)
			fresh := func() *calls.Call {
				return &calls.Call{Key: creditKey, CallID: "credit-call", Function: "scscf", Leg: "orig"}
			}
			first := s.Calls.Start(fresh())
			second := fresh()
			o.mu.Lock()
			o.answer = func(r ccr) (uint32, uint32, bool) {
				if r.Type == ro.Initial {
					s.Calls.EndOwned(creditKey, first, 487, "Cancelled", "caller")
					s.Calls.Start(second)
				}
				return d.ResultSuccess, 600, false
			}
			o.mu.Unlock()
			in := &sip.Message{Method: sip.MethodInvite, RequestURI: "tel:+441", Headers: []sip.Header{{Name: sip.HdrCallID, Value: "credit-call"}}}
			r := &proxy.Request{In: in, Ctx: t.Context()}
			if withUse {
				r.Data = []*legUse{{key: creditKey, owner: first, r: r}}
			}
			s.chargeStart(r, creditKey, "sip:a@test", "+441")
			live, ok := s.Calls.Snapshot(creditKey)
			if !ok || live.Charged || s.Calls.Value(creditKey, "ro") != nil {
				t.Error("late grant attached to replacement")
			}
			check(t, "immediate release of abandoned session", o.seen(), "I0 used 0", "T1 used 0")
			end, ok := s.Calls.EndOwnedAt(creditKey, second, 200, "", "caller", time.Now())
			if !ok || end.Charged || end.RoFinal != "" || end.RoOutstanding {
				t.Error("a replacement inherited earlier usage")
			}
			check(t, "no second release", o.seen(), "I0 used 0", "T1 used 0")
		})
	}
}

func TestRestoredCreditStillBelongsToInstalledCall(t *testing.T) {
	for _, mode := range []string{"replaced", "yielded", "occupied"} {
		t.Run(mode, func(t *testing.T) {
			o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 0, false }}
			s := creditSCSCF(t, o)
			s.CreditSettle = time.Hour
			leg := calls.Call{Key: creditKey, CallID: "credit-call", Charged: true, State: "answered", Answered: time.Now(), Adopted: true}
			st := CreditState{Session: "adopted", Next: 1, Granted: 60, At: time.Now()}
			old := leg
			owner := s.Calls.Start(&old)
			current := owner
			var want any
			var requests []string
			switch mode {
			case "replaced":
				s.Calls.EndOwned(creditKey, owner, 200, "", "caller")
				next := leg
				next.Charged = false
				current = s.Calls.Start(&next)
				requests = []string{"T2 used 0"}
			case "yielded":
				if !s.Calls.Yield(creditKey, owner, "other") {
					t.Fatal("yield")
				}
			case "occupied":
				want = &roSession{id: "another"}
				s.Calls.Update(creditKey, func(c *calls.Call) { c.Data["ro"] = want })
			}
			s.resumeCredit(leg, owner, &st)
			if s.Calls.Value(creditKey, "ro") != want {
				t.Fatal("installed obsolete credit")
			}
			ended, ok := s.Calls.EndOwned(creditKey, current, 200, "", "caller")
			if !ok || ended.RoFinal != "" || ended.RoOutstanding {
				t.Error("stale evidence")
			}
			check(t, "credit ownership", o.seen(), requests...)
		})
	}
}
