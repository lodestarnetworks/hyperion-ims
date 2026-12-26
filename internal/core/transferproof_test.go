package core

import (
	"log/slog"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// proofRequest is a request in a dialog, from the side tagged fromTag.
func proofRequest(method, callID, fromTag string) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: "sip:198.51.100.7:5060"}
	m.Add(sip.HdrFrom, "<sip:441632960771@voice.example>;tag="+fromTag)
	m.Add(sip.HdrTo, "<sip:441632960772@voice.example>;tag=b1")
	m.Add(sip.HdrCallID, callID)
	m.Add(sip.HdrCSeq, "3 "+method)
	return m
}

// TestTransferProof (R10-TAS-REFER-PROOF): the accounts function's proof
// that a REFER came from an account's own phone holds for that account's
// REFER in that dialog, from that side, under the node's (the cluster's)
// secret, and for nothing else: not for another account, Call-ID, From
// tag or method, and neither it nor an account assertion passes for the
// other.
func TestTransferProof(t *testing.T) {
	env := func(secret string) *Env {
		e := NewEnv(config.Default(), slog.New(slog.DiscardHandler), nil, nil, nil)
		if secret != "" {
			e.SetSecret([]byte(secret))
		}
		return e
	}
	e := env("cluster secret")
	with := func(m *sip.Message, value string) *sip.Message {
		m.Set(HdrAccount, value)
		return m
	}
	refer := func() *sip.Message { return proofRequest(sip.MethodRefer, "c1@192.0.2.1", "a1") }
	// The signature alone, of a value SignTransfer or SignAccount made.
	sigOf := func(v string) string {
		_, params, _ := strings.Cut(v, ";")
		_, s, _ := strings.Cut(params, "=")
		return s
	}
	proof := e.SignTransfer("441632960771", refer())
	if got := e.VerifyTransfer(with(refer(), proof)); got != "441632960771" {
		t.Fatalf("the account's own REFER: %q", got)
	}
	if got := env("cluster secret").VerifyTransfer(with(refer(), proof)); got != "441632960771" {
		t.Fatalf("checked by another node of the cluster: %q", got)
	}
	for what, m := range map[string]*sip.Message{
		"no proof":                  refer(),
		"made for another account":  with(refer(), "441632960772;transfer="+sigOf(proof)),
		"made for another Call-ID":  with(refer(), e.SignTransfer("441632960771", proofRequest(sip.MethodRefer, "c2@192.0.2.1", "a1"))),
		"made for another From tag": with(refer(), e.SignTransfer("441632960771", proofRequest(sip.MethodRefer, "c1@192.0.2.1", "b1"))),
		"made for another method":   with(refer(), e.SignTransfer("441632960771", proofRequest(sip.MethodInvite, "c1@192.0.2.1", "a1"))),
		"an account assertion":      with(refer(), e.SignAccount("441632960771", "c1@192.0.2.1")),
		"an assertion's signature":  with(refer(), "441632960771;transfer="+sigOf(e.SignAccount("441632960771", "c1@192.0.2.1"))),
		"another cluster's secret":  with(refer(), env("another secret").SignTransfer("441632960771", refer())),
		"a lone node's own secret":  with(refer(), env("").SignTransfer("441632960771", refer())),
		"a forged signature":        with(refer(), "441632960771;transfer=00112233445566778899aabbccddeeff"),
		"an empty signature":        with(refer(), "441632960771;transfer="),
		"no number":                 with(refer(), ";transfer="+sigOf(proof)),
		"no parameters":             with(refer(), "441632960771"),
	} {
		if got := e.VerifyTransfer(m); got != "" {
			t.Errorf("%s: vouched for %q", what, got)
		}
	}
	// Nor is a proof an account assertion (VerifyAccount).
	if got := e.VerifyAccount(with(refer(), proof)); got != "" {
		t.Errorf("a transfer proof passed as an account assertion: %q", got)
	}
}
