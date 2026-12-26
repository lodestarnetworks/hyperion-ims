package tas

import (
	"log/slog"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// transferAccounts is an accounts directory of the given numbers.
type transferAccounts map[string]bool

func (a transferAccounts) Has(n string) bool      { return a[n] }
func (a transferAccounts) PSTN(string) bool       { return true }
func (a transferAccounts) Registered(string) bool { return true }
func (a transferAccounts) URI() string            { return "sip:127.0.0.1:28060" }

func transferTAS(t *testing.T) *TAS {
	t.Helper()
	c := config.Default()
	old := c.IMS.Domain
	c.IMS.Domain = "ims.example.test"
	c.RederiveDomain(old)
	c.Accounts.Domain = "voice.example.test"
	c.ApplyDefaults()
	s := &TAS{Env: core.NewEnv(c, slog.New(slog.DiscardHandler), nil, nil, nil)}
	s.SetAccounts(transferAccounts{"441632960771": true, "441632960772": true})
	return s
}

// TestTransferServedAccount (R9-HV-TRANSFER): the TAS knows a call is a
// Home Voice account's as the S-CSCF decided it. Originating, only by the
// signed account header the S-CSCF leaves on the request it hands the
// TAS, for the served user itself; terminating, by the served number
// being an account's.
func TestTransferServedAccount(t *testing.T) {
	s := transferTAS(t)
	invite := func(account, callID string) *sip.Message {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: "tel:+441632960772"}
		m.Add(sip.HdrCallID, callID)
		if account != "" {
			m.Add(core.HdrAccount, account)
		}
		return m
	}
	orig := served{uri: "tel:+441632960771", key: "441632960771", orig: true}
	if got := s.servedAccount(invite(s.SignAccount("441632960771", "c1"), "c1"), orig); got != "441632960771" {
		t.Errorf("an account's own call: %q", got)
	}
	for what, m := range map[string]*sip.Message{
		"no account header":          invite("", "c2"),
		"signed for another call":    invite(s.SignAccount("441632960771", "other"), "c3"),
		"signed for another account": invite(s.SignAccount("441632960772", "c4"), "c4"),
		"a forged signature":         invite("441632960771;sig=00112233445566778899aabbccddeeff", "c5"),
		"no signature":               invite("441632960771", "c6"),
		"signed with another key":    invite(transferTAS(t).SignAccount("441632960771", "c7"), "c7"),
	} {
		if got := s.servedAccount(m, orig); got != "" {
			t.Errorf("%s: served as account %q", what, got)
		}
	}
	// A handset of the IMS with an account's number calls as itself.
	if got := s.servedAccount(invite("", "c8"), served{uri: "tel:+447700900101", key: "447700900101", orig: true}); got != "" {
		t.Errorf("a handset's call: served as account %q", got)
	}
	term := served{uri: "tel:+441632960772", key: "441632960772"}
	if got := s.servedAccount(invite("", "c9"), term); got != "441632960772" {
		t.Errorf("a call to an account: %q", got)
	}
	if got := s.servedAccount(invite("", "c10"), served{uri: "tel:+447700900102", key: "447700900102"}); got != "" {
		t.Errorf("a call to a handset: served as account %q", got)
	}
}

// TestTransferAccountDialled (R9-HV-TRANSFER): the target a Home Voice
// phone transfers to becomes the Request-URI the accounts function makes
// of what its phones dial, so the S-CSCF routes the transfer as it does
// the phone's own call.
func TestTransferAccountDialled(t *testing.T) {
	s := transferTAS(t)
	for in, want := range map[string]string{
		// What a phone writes: the dialled digits at its registrar's domain.
		"sip:01632960773@voice.example.test":   "sip:01632960773@ims.example.test;user=phone",
		"sip:07700900103@voice.example.test":   "sip:07700900103@ims.example.test;user=phone",
		"sip:441632960773@voice.example.test":  "sip:+441632960773@ims.example.test;user=phone",
		"sip:+441632960773@voice.example.test": "sip:+441632960773@ims.example.test;user=phone",
		// At the registrar's address, or with user=phone.
		"sip:01632960773@192.0.2.20:5060":                  "sip:01632960773@ims.example.test;user=phone",
		"sip:441632960773@voice.example.test;user=phone":   "sip:+441632960773@ims.example.test;user=phone",
		"sip:*21*01632960773%23@voice.example.test":        "sip:*21*01632960773%23@ims.example.test;user=phone",
		"sip:441632960773;x=y@ims.example.test":            "sip:441632960773@ims.example.test;user=phone",
		"sip:+441632960773@carrier.example.com;user=phone": "sip:+441632960773@ims.example.test;user=phone",
		// Any user at the accounts domain.
		"sip:reception@voice.example.test": "sip:reception@ims.example.test;user=phone",
		// Left as they are.
		"tel:+441632960773":                    "tel:+441632960773",
		"sip:bob@example.com":                  "sip:bob@example.com",
		"sip:voice.example.test":               "sip:voice.example.test",
		"sips:alice@example.org;transport=tls": "sips:alice@example.org;transport=tls",
		"not a uri":                            "not a uri",
	} {
		if got := s.accountDialled(in); got != want {
			t.Errorf("accountDialled(%q) = %q, want %q", in, got, want)
		}
	}
}
