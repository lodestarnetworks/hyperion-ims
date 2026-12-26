package tas

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// ratedTransferAccounts is transferAccounts with every account rated.
type ratedTransferAccounts struct{ transferAccounts }

func (ratedTransferAccounts) Rated(string) bool { return true }

// TestTransferAccountProof (R10-TAS-REFER-PROOF): the TAS carries out a
// REFER as a Home Voice account's transfer only with the accounts
// function's proof that the account's own phone sent it, in this dialog,
// from this side; and never for an account whose rated calls may not be
// forwarded, whatever the proof.
// R11-PROOF-RATED-ORDER: the proof is checked first, so a REFER without
// one is refused as unproven on a rated account too (a plain 403 that
// says nothing of the account), and only the account's own REFER is
// refused as rated.
func TestTransferAccountProof(t *testing.T) {
	s := transferTAS(t)
	refer := func(method, callID, fromTag string) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: "sip:192.0.2.7:5060"}
		m.Add(sip.HdrFrom, "<sip:01632960772@voice.example.test>;tag="+fromTag)
		m.Add(sip.HdrTo, "<sip:01632960771@voice.example.test>;tag=b1")
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, "5 "+method)
		return m
	}
	with := func(m *sip.Message, value string) *sip.Message {
		if value != "" {
			m.Set(core.HdrAccount, value)
		}
		return m
	}
	own := refer(sip.MethodRefer, "c1", "a1")
	if why := s.accountTransfer(with(own, s.SignTransfer("441632960771", own)), "441632960771"); why != "" {
		t.Fatalf("the account's own REFER: refused (%s)", why)
	}
	for what, m := range map[string]*sip.Message{
		"no proof":                     refer(sip.MethodRefer, "c1", "a1"),
		"a proof for another account":  with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960772", refer(sip.MethodRefer, "c1", "a1"))),
		"a proof for another call":     with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960771", refer(sip.MethodRefer, "c2", "a1"))),
		"a proof for the other side":   with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960771", refer(sip.MethodRefer, "c1", "b1"))),
		"a proof for another request":  with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960771", refer(sip.MethodBye, "c1", "a1"))),
		"the call's account assertion": with(refer(sip.MethodRefer, "c1", "a1"), s.SignAccount("441632960771", "c1")),
		"a proof by another network":   with(refer(sip.MethodRefer, "c1", "a1"), transferTAS(t).SignTransfer("441632960771", refer(sip.MethodRefer, "c1", "a1"))),
	} {
		if why := s.accountTransfer(m, "441632960771"); why != transferUnproven {
			t.Errorf("%s: %q, want %q", what, why, transferUnproven)
		}
	}
	// A rated account whose calls may not be forwarded transfers nothing.
	s.SetAccounts(ratedTransferAccounts{transferAccounts{"441632960771": true}})
	if why := s.accountTransfer(own, "441632960771"); why != "" {
		t.Fatalf("a rated account, forwarding not blocked: refused (%s)", why)
	}
	cfg := s.Cfg().Clone()
	cfg.Accounts.BlockRatedForwarding = true
	s.SetConfig(cfg)
	if why := s.accountTransfer(own, "441632960771"); why != transferRated {
		t.Fatalf("a rated account, forwarding blocked: %q, want %q", why, transferRated)
	}
	for what, m := range map[string]*sip.Message{
		"no proof":                    refer(sip.MethodRefer, "c1", "a1"),
		"a proof for another account": with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960772", refer(sip.MethodRefer, "c1", "a1"))),
		"a proof for the other side":  with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("441632960771", refer(sip.MethodRefer, "c1", "b1"))),
	} {
		if why := s.accountTransfer(m, "441632960771"); why != transferUnproven {
			t.Errorf("a rated account, forwarding blocked, %s: %q, want %q", what, why, transferUnproven)
		}
	}
}

// transferCounted is the TAS's count of REFERs with a result (as
// refuseTransfer and subscriberTransfer count them).
func transferCounted(s *TAS, result string) float64 {
	var b strings.Builder
	s.M.Reg.WriteProm(&b)
	total := 0.0
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(line, "ims_sessions_total{") && strings.Contains(line, `function="tas"`) && strings.Contains(line, `leg="transfer"`) &&
			strings.Contains(line, `result="`+result+`"`) {
			v, _ := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:], 64)
			total += v
		}
	}
	return total
}

// TestTransferSubscriberProof (R11-PROOF-MOBILE): the TAS carries out a
// REFER as an IMS subscriber's transfer only with a P-CSCF's proof that
// the subscriber's own handset sent it, in this dialog, from this side,
// naming an identity of the served user (as a sip: or tel: URI). An
// account's proof for the same number is no subscriber's. With
// tas.transfer_proof: accounts a subscriber's REFER without one is
// carried out as before, counted, while an account's still needs its
// proof. V12A-2: a valid proof for another identity, a subscriber's or
// an account's, is another device's REFER in the subscriber's name:
// refused as proof_other_identity, with tas.transfer_proof: accounts
// too (before, it was taken for a REFER without a proof).
func TestTransferSubscriberProof(t *testing.T) {
	s := transferTAS(t)
	refer := func(method, callID, fromTag string) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: "sip:192.0.2.7:5060"}
		m.Add(sip.HdrFrom, "<sip:+447700900101@ims.example.test;user=phone>;tag="+fromTag)
		m.Add(sip.HdrTo, "<tel:+447700900102>;tag=b1")
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, "5 "+method)
		return m
	}
	with := func(m *sip.Message, value string) *sip.Message {
		if value != "" {
			m.Set(core.HdrAccount, value)
		}
		return m
	}
	const alice = "sip:+447700900101@ims.example.test"
	sv := served{uri: alice + ";user=phone", key: s.Key(alice + ";user=phone"), orig: true}
	if sv.key != "447700900101" {
		t.Fatalf("served key %q", sv.key)
	}
	pc := &proxiedCall{s: sv, caller: true}
	for what, id := range map[string]string{
		"its SIP identity": alice,
		"its tel identity": "tel:+447700900101",
	} {
		m := refer(sip.MethodRefer, "c1", "a1")
		if why := s.transferProof(with(m, s.SignTransfer(id, m)), nil, pc); why != "" {
			t.Errorf("the subscriber's own REFER, proof naming %s: refused (%s)", what, why)
		}
	}
	// No valid proof: none, or one made for another call, side, request
	// or network, or an account assertion.
	unproven := map[string]*sip.Message{
		"no proof":                    refer(sip.MethodRefer, "c1", "a1"),
		"a proof for another call":    with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer(alice, refer(sip.MethodRefer, "c2", "a1"))),
		"a proof for the other side":  with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer(alice, refer(sip.MethodRefer, "c1", "b1"))),
		"a proof for another request": with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer(alice, refer(sip.MethodBye, "c1", "a1"))),
		"an account assertion":        with(refer(sip.MethodRefer, "c1", "a1"), s.SignAccount("447700900101", "c1")),
		"a proof by another network":  with(refer(sip.MethodRefer, "c1", "a1"), transferTAS(t).SignTransfer(alice, refer(sip.MethodRefer, "c1", "a1"))),
	}
	// A valid proof that another device sent the REFER, in this dialog
	// and from this side: another subscriber's handset, an account's
	// phone.
	other := map[string]*sip.Message{
		"a proof for another identity": with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("sip:+447700900102@ims.example.test", refer(sip.MethodRefer, "c1", "a1"))),
		"an account's proof":           with(refer(sip.MethodRefer, "c1", "a1"), s.SignTransfer("447700900101", refer(sip.MethodRefer, "c1", "a1"))),
	}
	for what, m := range unproven {
		if why := s.transferProof(m, nil, pc); why != transferSubscriberUnproven {
			t.Errorf("%s: %q, want %q", what, why, transferSubscriberUnproven)
		}
	}
	for what, m := range other {
		if why := s.transferProof(m, nil, pc); why != transferProofOther {
			t.Errorf("%s: %q, want %q", what, why, transferProofOther)
		}
	}
	// A Home Voice account's call takes the account's proof, not a
	// subscriber's for its number.
	m := refer(sip.MethodRefer, "c1", "a1")
	if why := s.transferProof(with(m, s.SignTransfer("tel:+441632960771", m)), nil, &proxiedCall{s: sv, account: "441632960771"}); why != transferUnproven {
		t.Errorf("an account's call with a subscriber's proof: %q, want %q", why, transferUnproven)
	}
	m = refer(sip.MethodRefer, "c1", "a1")
	if why := s.transferProof(with(m, s.SignTransfer("441632960771", m)), nil, &proxiedCall{s: sv, account: "441632960771"}); why != "" {
		t.Errorf("an account's own REFER: refused (%s)", why)
	}

	// tas.transfer_proof: accounts, the opt-out.
	cfg := s.Cfg().Clone()
	cfg.TAS.TransferProof = config.TransferProofAccounts
	s.SetConfig(cfg)
	before := transferCounted(s, transferUnprovenAllowed)
	for what, m := range unproven {
		if why := s.transferProof(m, nil, pc); why != "" {
			t.Errorf("transfer_proof accounts, %s: refused (%s)", what, why)
		}
	}
	for what, m := range other {
		if why := s.transferProof(m, nil, pc); why != transferProofOther {
			t.Errorf("transfer_proof accounts, %s: %q, want %q", what, why, transferProofOther)
		}
	}
	if n := transferCounted(s, transferUnprovenAllowed) - before; n != float64(len(unproven)) {
		t.Errorf("transfer_proof accounts: %v carried out without a proof counted, want %d", n, len(unproven))
	}
	if why := s.transferProof(refer(sip.MethodRefer, "c1", "a1"), nil, &proxiedCall{s: sv, account: "441632960771"}); why != transferUnproven {
		t.Errorf("transfer_proof accounts, an account's REFER without a proof: %q, want %q", why, transferUnproven)
	}
}

// TestProofOtherIdentityLog (VF13A-2): a REFER refused as
// proof_other_identity is logged with its call alone: neither the served
// user's number nor the one the proof names, nor the address it came
// from. Both ways to the refusal: the other party's tags with a proof for
// the served user, refused at the sender's own entry (transfer), and the
// served user's tags with a proof for another identity
// (subscriberTransfer). Before, the line gave the served user's number.
func TestProofOtherIdentityLog(t *testing.T) {
	const caller, callee = "<tel:+" + placedParty + ">", "<tel:" + crossedNumber + ">"
	for _, c := range []struct {
		what     string
		from, to string // the REFER's tags
		proof    string // the identity its proof names
	}{
		{"the other party's tags, a proof for the served user", "b1", "a1", "tel:+" + placedParty},
		{"the served user's tags, a proof for another identity", "a1", "b1", "tel:" + crossedNumber},
	} {
		t.Run(c.what, func(t *testing.T) {
			s := newPlacedSCSCF(t, false)
			logs := &placedLog{}
			as := placedTAS(t, s, logs.logger(), "", nil)
			at := placedAt(as)
			callID := "proof-other-" + sip.NewTag() + "@ims.example.test"
			pd := &proxy.Dialog{CallID: callID, Caller: proxy.DialogSide{To: caller + ";tag=a1"}, Callee: proxy.DialogSide{To: callee + ";tag=b1"}}
			as.proxied.put(callID+"|o", &proxiedCall{pd: pd, s: served{uri: "tel:+" + placedParty, key: placedParty, orig: true}, caller: true, since: time.Now()})
			from, to := caller, callee
			if c.from == "b1" {
				from, to = callee, caller
			}
			m := proxy.NewRequest(sip.MethodRefer, crossedCallee, from+";tag="+c.from, to+";tag="+c.to, callID, 7)
			m.Add(sip.HdrRoute, "<sip:"+at.String()+";lr;tas=o>")
			m.Add(sip.HdrRoute, "<"+s.uri()+";lr>")
			m.Add(sip.HdrReferTo, "<tel:+447700900124>")
			m.Set(core.HdrAccount, as.SignTransfer(c.proof, m))
			if res := s.doMsg(t, at, m); res.StatusCode != 403 {
				t.Fatalf("the REFER: %d, want 403", res.StatusCode)
			}
			if n := transferCounted(as, transferProofOther); n != 1 {
				t.Fatalf("counted %v times as %s, want once", n, transferProofOther)
			}
			line := ""
			for _, l := range strings.Split(logs.String(), "\n") {
				if strings.Contains(l, "TAS refused a transfer whose proof names another") {
					line = l
				}
			}
			if line == "" || !strings.Contains(line, "call_id="+callID) {
				t.Fatalf("the refusal is not logged with its call:\n%s", logs.String())
			}
			for _, what := range []string{placedParty, strings.TrimPrefix(crossedNumber, "+"), "served=", "src=", placedAddr} {
				if strings.Contains(line, what) {
					t.Fatalf("the log line gives %q:\n%s", what, line)
				}
			}
		})
	}
}
