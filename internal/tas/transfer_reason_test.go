package tas

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// referReasonAccounts is transferAccounts with one account rated.
type referReasonAccounts struct {
	transferAccounts
	rated string
}

func (a referReasonAccounts) Rated(n string) bool { return strings.TrimPrefix(n, "+") == a.rated }

// TestBlockedReferReason (R11B-RATED-PHRASE): a REFER in a call with a
// Home Voice account whose rated calls may not be forwarded is refused
// with the phrase that says why (core.ForwardingUnavailable) only when
// the accounts function's proof shows it comes from that account's own
// phone. Every other REFER refused there, the other party's, a forged
// one or one with a proof made for another account, call, side or
// request, gets a plain Forbidden, the reply a forged REFER gets in any
// account's call, and so tells its sender nothing of the account's
// rating.
func TestBlockedReferReason(t *testing.T) {
	s := transferTAS(t)
	s.SetAccounts(referReasonAccounts{transferAccounts{"441632960771": true, "441632960772": true}, "441632960771"})
	cfg := s.Cfg().Clone()
	cfg.Accounts.BlockRatedForwarding = true
	s.SetConfig(cfg)
	refer := func(method, callID, fromTag string) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: "sip:192.0.2.7:5060"}
		m.Add(sip.HdrFrom, "<sip:01632960771@voice.example.test>;tag="+fromTag)
		m.Add(sip.HdrTo, "<sip:01632960772@voice.example.test>;tag=b1")
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, "5 "+method)
		return m
	}
	with := func(m *sip.Message, value string) *sip.Message {
		m.Set(core.HdrAccount, value)
		return m
	}
	own := refer(sip.MethodRefer, "c1", "a1")
	if got := s.blockedReferReason(with(own, s.SignTransfer("441632960771", own))); got != core.ForwardingUnavailable {
		t.Fatalf("the rated account's own REFER: %q, want %q", got, core.ForwardingUnavailable)
	}
	for what, m := range map[string]*sip.Message{
		"no proof":                          refer(sip.MethodRefer, "c1", "a1"),
		"a proof for the other account":     with(refer(sip.MethodRefer, "c1", "b1"), s.SignTransfer("441632960772", refer(sip.MethodRefer, "c1", "b1"))),
		"a proof for another call":          with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960771", refer(sip.MethodRefer, "c2", "a1"))),
		"a proof for the other side":        with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960771", refer(sip.MethodRefer, "c1", "b1"))),
		"a proof for another request":       with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960771", refer(sip.MethodBye, "c1", "a1"))),
		"a forged proof":                    with(refer(sip.MethodRefer, "c1", "a1"), "441632960771;transfer=00112233445566778899aabbccddeeff"),
		"the call's account assertion":      with(refer(sip.MethodRefer, "c1", "a1"), s.SignAccount("441632960771", "c1")),
		"a handset's proof":                 with(refer(sip.MethodRefer, "c1", "b1"), s.SignTransfer("sip:+447700900101@ims.example.test", refer(sip.MethodRefer, "c1", "b1"))),
		"a handset's proof with the number": with(refer(sip.MethodRefer, "c1", "b1"), s.SignTransfer("tel:+441632960771", refer(sip.MethodRefer, "c1", "b1"))),
	} {
		if got := s.blockedReferReason(m); got != "Forbidden" {
			t.Errorf("%s: %q, want Forbidden", what, got)
		}
	}
	// Without accounts.block_rated_forwarding no account's forwarding is
	// blocked, and no REFER is refused as such.
	cfg = s.Cfg().Clone()
	cfg.Accounts.BlockRatedForwarding = false
	s.SetConfig(cfg)
	if got := s.blockedReferReason(own); got != "Forbidden" {
		t.Errorf("the rated account's own REFER, forwarding not blocked: %q, want Forbidden", got)
	}
}
