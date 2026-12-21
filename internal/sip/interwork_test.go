package sip

import (
	"strings"
	"testing"
)

func voLTEInvite() *Message {
	m := &Message{Method: MethodInvite, RequestURI: "sip:+442079460000@example.net"}
	m.Headers = []Header{
		{Name: HdrRequire, Value: "sec-agree, precondition"},
		{Name: HdrRequire, Value: "100rel"},
		{Name: HdrProxyRequire, Value: "sec-agree"},
		{Name: HdrSecurityVerify, Value: "ipsec-3gpp;alg=hmac-sha-1-96"},
		{Name: HdrSupported, Value: "precondition, timer, sec-agree, replaces"},
	}
	m.SetBody("application/sdp", []byte("v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 4000 RTP/AVP 8\r\na=curr:qos local none\r\n"+
		"a=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=conf:qos remote sendrecv\r\na=sendrecv\r\n"))
	return m
}

func TestToPlainSIP(t *testing.T) {
	m := voLTEInvite()
	orig := string(m.Body)
	shared := m.Body
	ToPlainSIP(m)
	for _, h := range []string{HdrRequire, HdrProxyRequire, HdrSecurityVerify} {
		if m.Has(h) {
			t.Fatalf("%s kept: %v", h, m.Values(h))
		}
	}
	if got := m.Values(HdrSupported); len(got) != 1 || got[0] != "100rel" {
		t.Fatalf("Supported: %v", got)
	}
	want := "v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\n"
	if string(m.Body) != want {
		t.Fatalf("SDP:\n%q\nwant\n%q", m.Body, want)
	}
	if string(shared) != orig {
		t.Fatal("the shared body was modified")
	}
	// Without 100rel offered, no Supported at all.
	n := &Message{Method: MethodInvite}
	n.Headers = []Header{{Name: HdrSupported, Value: "timer"}, {Name: HdrRequire, Value: "precondition"}}
	ToPlainSIP(n)
	if n.Has(HdrSupported) || n.Has(HdrRequire) {
		t.Fatalf("headers left: %v", n.Headers)
	}
}

func TestDropIMSExtensions(t *testing.T) {
	m := voLTEInvite()
	DropIMSExtensions(m)
	if got := strings.Join(m.Values(HdrRequire), "|"); got != "100rel" {
		t.Fatalf("Require: %q", got)
	}
	if m.Has(HdrProxyRequire) || m.Has(HdrSecurityVerify) {
		t.Fatalf("headers left: %v", m.Headers)
	}
	if got := strings.Join(m.Values(HdrSupported), "|"); got != "timer|replaces" {
		t.Fatalf("Supported: %q", got)
	}
	if strings.Contains(string(m.Body), "qos") {
		t.Fatalf("SDP:\n%s", m.Body)
	}
	// A body without preconditions is returned as it is.
	b := []byte("v=0\nm=audio 1 RTP/AVP 0\n")
	if got := StripPreconditions(b); &got[0] != &b[0] {
		t.Fatal("an SDP body without preconditions was copied")
	}
	// Not SDP: left alone.
	o := &Message{Method: MethodMessage}
	o.SetBody("text/plain", []byte("a=curr:qos local none\r\n"))
	DropIMSExtensions(o)
	if string(o.Body) != "a=curr:qos local none\r\n" {
		t.Fatalf("a non-SDP body changed: %q", o.Body)
	}
}
