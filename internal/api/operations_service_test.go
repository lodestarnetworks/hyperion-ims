package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
)

func TestLookupServiceEvidence(t *testing.T) {
	s, _, _ := testServer(t)
	now := time.Now().UTC()
	const callee = "+447700900124"
	makeLeg := func(fn, side string) lookupLeg {
		return lookupLeg{node: fn + "-" + side, Call: calls.Call{
			Key: fn + side, Caller: "tel:" + lookupTestNumber, Callee: "tel:" + callee,
			CallID: "private-call", ICID: "private-icid", FromTag: "private-from", ToTag: "private-to",
			Created: now.Add(-time.Minute), Answered: now.Add(-50 * time.Second), Ended: now.Add(-time.Second),
			State: "ended", Function: fn, Leg: side, Code: 200}}
	}
	from, core, to := makeLeg("pcscf", "orig"), makeLeg("scscf", "orig"), makeLeg("pcscf", "term")
	from.RxInitial, from.RxUpdate = "2001", "released"
	to.RxInitial, to.RxUpdate = "experimental 5003", "pending"
	core.Charged, core.RoFinal, core.RoOutstanding, core.EndedBy, core.Adopted = true, "acknowledged", true, "ocs", true
	foreign := makeLeg("scscf", "orig")
	foreign.ICID = "another"
	foreign.RoFinal = "rejected"
	foreign.Charged = true
	for _, number := range []string{lookupTestNumber, callee} {
		out := lookupReport{At: now}
		out.calls(s.App, number, []lookupLeg{from, core, to, foreign})
		c := out.LastCall
		if c == nil || len(c.Path) != 3 {
			t.Fatalf("wrong path %+v", c)
		}
		a, b, d := c.Path[0], c.Path[1], c.Path[2]
		data, err := json.Marshal(c)
		if err != nil || bytes.Contains(data, []byte("private")) || bytes.Contains(data, []byte("447700")) {
			t.Fatal("private evidence")
		}
		if number == lookupTestNumber {
			if c.Policy != "released" || a.PolicyInitial != "authorised" || a.PolicyUpdate != "released" || d.PolicyInitial != "" || d.PolicyUpdate != "" ||
				c.Charging != "cut_off" || b.CreditInitial != "granted" || b.CreditEnd != "cut_off" || b.UsageFinal != "acknowledged" || !b.UsageOutstanding || !b.TakenOver {
				t.Fatalf("bad caller report %s", data)
			}
		} else if c.Policy != "pending" || d.PolicyInitial != "rejected" || d.PolicyUpdate != "pending" || a.PolicyInitial != "" || a.PolicyUpdate != "" ||
			c.Charging != "unknown" || strings.Contains(string(data), "usage_") || strings.Contains(string(data), "credit_") {
			t.Fatalf("wrong party %s", data)
		}
	}
}

func TestLookupForwardedLegCannotBorrowServiceEvidence(t *testing.T) {
	s, _, _ := testServer(t)
	now := time.Now().UTC()
	parent := lookupLeg{node: "one", Call: calls.Call{Function: "tas", Leg: "as", CallID: "main", FromTag: "a", ToTag: "b", Key: "outer", Caller: "tel:" + lookupTestNumber, Callee: "tel:+447700900124", State: "answered", Created: now.Add(-time.Minute)}}
	sub := parent
	sub.Key = "inner"
	sub.Within = parent.Key
	sub.CallID = "child"
	sub.Function = "pcscf"
	sub.Leg = "term"
	sub.Caller = "tel:+447700900127"
	sub.Callee = "tel:+447700900128"
	sub.RxInitial = "2001"
	out := lookupReport{At: now}
	out.calls(s.App, lookupTestNumber, []lookupLeg{parent, sub})
	if out.LastCall == nil || len(out.LastCall.Path) != 2 || out.LastCall.Policy != "unknown" || out.LastCall.Path[1].PolicyInitial != "" {
		t.Fatalf("linked leg supplied unrelated policy %+v", out.LastCall)
	}
}

func TestLookupChargingFailureRequiresOriginatingCaller(t *testing.T) {
	s, _, _ := testServer(t)
	now := time.Now().UTC()
	const other = "+447700900124"
	for _, role := range []string{"orig", "term", "exit", "inbound", "as", ""} {
		for _, number := range []string{lookupTestNumber, other} {
			leg := lookupLeg{node: "one", Call: calls.Call{
				Key: "failed", CallID: "failed", FromTag: "a", Function: "scscf", Leg: role,
				Caller: "tel:" + lookupTestNumber, Callee: "tel:" + other,
				State: "failed", EndedBy: "ocs", Code: 402, Created: now.Add(-time.Minute), Ended: now}}
			out := lookupReport{At: now}
			out.calls(s.App, number, []lookupLeg{leg})
			if out.LastFailure == nil || !out.LastFailure.Latest || out.LastCall == nil || len(out.LastCall.Path) != 1 {
				t.Fatalf("missing failed attempt for role %q", role)
			}
			if role == "orig" && number == lookupTestNumber {
				if out.LastFailure.Step != "charging" || out.LastCall.Charging != "refused" || out.LastCall.Path[0].CreditEnd != "refused" {
					t.Fatal("missing caller credit refusal")
				}
			} else if out.LastFailure.Step != "signalling" || out.LastCall.Charging != "unknown" || out.LastCall.Path[0].CreditEnd != "" {
				t.Fatalf("attributed a charging failure to the wrong party or role %q", role)
			}
		}
	}
}

func TestLookupServiceAllowlist(t *testing.T) {
	p := func(c calls.Call) lookupPart {
		c.Caller = lookupTestNumber
		var item lookupPart
		item.serviceEvidence(&c, lookupTestNumber)
		raw, err := json.Marshal(item)
		if err != nil || strings.Contains(string(raw), "private") {
			t.Fatal("unfiltered state")
		}
		return item
	}
	c := calls.Call{Function: "scscf", Leg: "orig", Charged: true, State: "ended", Ended: time.Now(), RoFinal: "private", RoOutstanding: true}
	if got := p(c); got.UsageFinal != "unknown" || !got.UsageOutstanding {
		t.Fatal("opaque answer")
	}
	for _, v := range []string{"acknowledged", "rejected", "unanswered", "unknown"} {
		c.RoFinal = v
		if p(c).UsageFinal != v {
			t.Fatal(v)
		}
	}
	for _, state := range []string{"setup", "early", "answered"} {
		c.State = state
		if got := p(c); got.CreditInitial != "granted" || got.UsageFinal != "" || got.UsageOutstanding {
			t.Fatal("premature result")
		}
	}
	c.State = "ended"
	for _, role := range []string{"term", "exit", "as", ""} {
		c.Leg = role
		if got := p(c); got != (lookupPart{}) {
			t.Fatal("wrong role")
		}
	}
	c.Leg = "orig"
	c.RoFinal = ""
	if got := p(c); got.UsageFinal != "" || got.UsageOutstanding {
		t.Fatal("older record")
	}
	c.Charged = false
	c.RoFinal = "acknowledged"
	c.State = "failed"
	c.EndedBy = "ocs"
	for code, want := range map[int]string{402: "refused", 403: "refused", 503: "unavailable"} {
		c.Code = code
		if got := p(c); got.CreditInitial != "" || got.CreditEnd != want || got.UsageFinal != "" || got.UsageOutstanding {
			t.Fatal("setup refusal")
		}
	}
	c.Function = "pcscf"
	c.RxInitial = "private"
	c.RxUpdate = "no_media"
	if got := p(c); got.PolicyInitial != "unknown" || got.PolicyUpdate != "error" || got.CreditEnd != "" {
		t.Fatal("opaque policy")
	}
	c.Guest = "other"
	if got := p(c); got != (lookupPart{}) {
		t.Fatal("unowned record")
	}
}
