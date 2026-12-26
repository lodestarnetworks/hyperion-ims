package accounts

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestForkedLeg (R9-ACC-FORKS): the requests of a call the network forked
// to several accounts share its leg. A fork that fails leaves the leg to
// the others: the leg ends when the last fails unanswered, with that one's
// final response, and lives on when one was answered, recorded as answered
// by that fork's account. A fork arriving once the leg is answered takes
// no part in it, and one arriving while the leg closes starts it again.
func TestForkedLeg(t *testing.T) {
	a := relayAccounts(t)
	leg := func(callID, number, user string) func() *calls.Call {
		return func() *calls.Call {
			return &calls.Call{Key: calls.Key("accounts", callID, "t"), CallID: callID, Function: "accounts", Leg: "term", Caller: "+441632960000",
				Callee: "+" + number, FromTag: "caller", UE: user}
		}
	}
	live := func(callID string) bool {
		_, ok := a.Calls.Get(calls.Key("accounts", callID, "t"))
		return ok
	}
	records := func(callID string) []calls.Call {
		var out []calls.Call
		for _, c := range a.Calls.Recent(16, callID) {
			if c.Key == calls.Key("accounts", callID, "t") {
				out = append(out, c)
			}
		}
		return out
	}

	// Both ring; one is busy, then the other is cancelled.
	key := calls.Key("accounts", "fork-1@test", "t")
	if a.join(leg("fork-1@test", "441632960761", "desk-a")) != 0 || a.join(leg("fork-1@test", "441632960762", "desk-b")) != 0 {
		t.Fatal("the forks did not join the leg")
	}
	a.leaveLeg(key, 486, "Busy Here", "network")
	if !live("fork-1@test") {
		t.Fatal("the leg ended with a fork still ringing")
	}
	a.leaveLeg(key, 487, "Request Terminated", "network")
	if live("fork-1@test") {
		t.Fatal("the leg outlived its last fork")
	}
	if got := records("fork-1@test"); len(got) != 1 || got[0].State != "failed" || got[0].Code != 487 || got[0].EndedBy != "network" {
		t.Errorf("the leg's record: %+v", got)
	}

	// One answers, the other is cancelled: the leg lives on, answered by
	// the second account, and a late fork is refused.
	key = calls.Key("accounts", "fork-2@test", "t")
	if a.join(leg("fork-2@test", "441632960761", "desk-a")) != 0 || a.join(leg("fork-2@test", "441632960762", "desk-b")) != 0 {
		t.Fatal("the forks did not join the leg")
	}
	answer := &sip.Message{StatusCode: 200, Headers: []sip.Header{{Name: sip.HdrTo, Value: "<sip:441632960762@voice.test>;tag=phone-b"}}}
	a.Calls.Answer(key, answer.ToTag())
	a.answeredBy(key, answer, "+441632960761", "desk-a") // the other fork's account: not the one that answered
	a.answeredBy(key, answer, "+441632960762", "desk-b")
	if got := a.join(leg("fork-2@test", "441632960763", "desk-c")); got != 482 {
		t.Errorf("a fork arriving after the answer: %d, want 482", got)
	}
	a.leaveLeg(key, 487, "Request Terminated", "network")
	a.leaveLeg(key, 200, "OK", "network")
	if !live("fork-2@test") {
		t.Fatal("the answered leg ended with the fork that lost")
	}
	a.Calls.End(key, 200, "", "party")
	if got := records("fork-2@test"); len(got) != 1 || got[0].State != "ended" || got[0].Callee != "+441632960762" || got[0].UE != "desk-b" || got[0].ToTag != "phone-b" {
		t.Errorf("the answered leg's record: %+v", got)
	}

	// A fork arriving while the leg closes: its last fork failed, and has
	// not ended it yet.
	key = calls.Key("accounts", "fork-3@test", "t")
	if a.join(leg("fork-3@test", "441632960761", "desk-a")) != 0 {
		t.Fatal("the first fork did not start the leg")
	}
	a.Calls.Update(key, func(c *calls.Call) {
		f := c.Data[dataForks].(*forks)
		f.pending, f.closing, f.code, f.reason, f.by = 0, true, 480, "Temporarily Unavailable", "network"
	})
	if a.join(leg("fork-3@test", "441632960762", "desk-b")) != 0 {
		t.Fatal("a fork arriving as the leg closed was refused")
	}
	if got := records("fork-3@test"); len(got) != 1 || got[0].Code != 480 || got[0].Callee != "+441632960761" {
		t.Errorf("the closed leg's record: %+v", got)
	}
	if !live("fork-3@test") {
		t.Fatal("the leg did not start again")
	}
	a.leaveLeg(key, 408, "Request Timeout", "network")
	if got := records("fork-3@test"); live("fork-3@test") || len(got) != 2 || got[0].Code != 408 || got[0].Callee != "+441632960762" {
		t.Errorf("the second leg's record: %+v", got)
	}
}
