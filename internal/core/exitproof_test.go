package core

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A core takes only an order that another core of its cluster has signed, for
// the request it was made for.
func TestExitProof(t *testing.T) {
	var a, b, other Env
	a.SetSecret([]byte("one cluster"))
	b.SetSecret([]byte("one cluster"))
	other.SetSecret([]byte("another"))
	request := func(method, callID, tag string) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: "tel:+442079460000"}
		m.Headers = []sip.Header{{Name: sip.HdrFrom, Value: "<sip:alice@example.test>;tag=" + tag}, {Name: sip.HdrTo, Value: "<tel:+442079460000>"},
			{Name: sip.HdrCallID, Value: callID}}
		return m
	}
	order := `{"trunk":"carrier","number":"442079460000"}`
	token := a.SignExit([]byte(order), request("INVITE", "c1", "t1"))
	open := func(e *Env, m *sip.Message, token string) string {
		if token != "" {
			m.Set(HdrExit, token)
		}
		return string(e.VerifyExit(m))
	}
	if got := open(&b, request("INVITE", "c1", "t1"), token); got != order {
		t.Errorf("another core reads %q", got)
	}
	body, sig, _ := strings.Cut(token, ".")
	for what, got := range map[string]string{
		"of another cluster":       open(&other, request("INVITE", "c1", "t1"), token),
		"for another call":         open(&b, request("INVITE", "c2", "t1"), token),
		"for another caller":       open(&b, request("INVITE", "c1", "t2"), token),
		"for another method":       open(&b, request("MESSAGE", "c1", "t1"), token),
		"with a changed order":     open(&b, request("INVITE", "c1", "t1"), "A"+body[1:]+"."+sig),
		"with no signature":        open(&b, request("INVITE", "c1", "t1"), body+"."),
		"that is no order at all":  open(&b, request("INVITE", "c1", "t1"), "x"),
		"that is a transfer proof": open(&b, request("INVITE", "c1", "t1"), a.SignTransfer("442079460000", request("INVITE", "c1", "t1"))),
		"that is missing":          open(&b, request("INVITE", "c1", "t1"), ""),
	} {
		if got != "" {
			t.Errorf("an order %s is taken: %q", what, got)
		}
	}
}
