package sip

import (
	"strings"
	"testing"
)

const invite = "INVITE sip:+447700900002@ims.mnc070.mcc999.3gppnetwork.org;user=phone SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 10.46.0.2:5060;branch=z9hG4bK776asdhds;rport\r\n" +
	"Via: SIP/2.0/TCP [2001:db8::9]:5070;branch=z9hG4bKold, SIP/2.0/UDP 192.0.2.4;branch=z9hG4bKolder\r\n" +
	"Max-Forwards: 70\r\n" +
	"Route: <sip:pcscf.ims.mnc070.mcc999.3gppnetwork.org:5060;lr>, <sip:orig@scscf.ims.mnc070.mcc999.3gppnetwork.org:6060;lr;orig>\r\n" +
	"To: <tel:+447700900002>\r\n" +
	"f: \"Alice \\\"A\\\" Smith\" <sip:+447700900001@ims.mnc070.mcc999.3gppnetwork.org>;tag=1928301774\r\n" +
	"i: a84b4c76e66710@pc33.atlanta.com\r\n" +
	"CSeq: 314159 INVITE\r\n" +
	"m: <sip:999700000000001@10.46.0.2:5060;transport=udp>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n" +
	"P-Preferred-Identity: <sip:+447700900001@ims.mnc070.mcc999.3gppnetwork.org>\r\n" +
	"Subject: folded\r\n  continuation line\r\n" +
	"Content-Type: application/sdp\r\n" +
	"l: 4\r\n" +
	"\r\n" +
	"v=0\r\nextra-bytes-beyond-content-length"

func TestParseInvite(t *testing.T) {
	m, err := Parse([]byte(invite))
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "INVITE" || m.RequestURI != "sip:+447700900002@ims.mnc070.mcc999.3gppnetwork.org;user=phone" {
		t.Fatalf("start line %q %q", m.Method, m.RequestURI)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := m.CallID(); got != "a84b4c76e66710@pc33.atlanta.com" {
		t.Fatalf("compact Call-ID: %q", got)
	}
	if n, meth, ok := m.CSeq(); !ok || n != 314159 || meth != "INVITE" {
		t.Fatalf("cseq %d %s", n, meth)
	}
	if string(m.Body) != "v=0\r" {
		t.Fatalf("body honours Content-Length: %q", m.Body)
	}
	if m.Get(HdrSubject) != "folded continuation line" {
		t.Fatalf("folding: %q", m.Get(HdrSubject))
	}
	vias := m.Values(HdrVia)
	if len(vias) != 3 {
		t.Fatalf("vias: %v", vias)
	}
	v, _ := ParseVia(vias[1])
	if v.Transport != "TCP" || v.Host != "[2001:db8::9]" || v.Port != 5070 || v.Branch() != "z9hG4bKold" {
		t.Fatalf("ipv6 via %+v", v)
	}
	top, _ := m.TopVia()
	if _, ok := top.Param("rport"); !ok || top.Branch() != "z9hG4bK776asdhds" {
		t.Fatalf("top via %+v", top)
	}
	from, err := m.FromAddr()
	if err != nil || from.Display != `Alice "A" Smith` || from.Tag() != "1928301774" || from.URI.User != "+447700900001" {
		t.Fatalf("from %+v %v", from, err)
	}
	to, _ := m.ToAddr()
	if to.URI.Scheme != "tel" || to.URI.Number() != "+447700900002" || to.URI.AOR() != "tel:+447700900002" {
		t.Fatalf("to %+v", to)
	}
	routes, _ := ParseAddrList(m.Get(HdrRoute))
	if len(routes) != 2 || !routes[1].URI.HasParam("orig") || routes[1].URI.Port != 6060 {
		t.Fatalf("routes %+v", routes)
	}
	c, _ := ParseAddr(m.Get(HdrContact))
	if icsi, _ := c.Param("+g.3gpp.icsi-ref"); !strings.Contains(icsi, "mmtel") {
		t.Fatalf("contact feature tag %q", icsi)
	}
	ru, _ := ParseURI(m.RequestURI)
	if !ru.UserIsPhone() || ru.Number() != "+447700900002" {
		t.Fatalf("ruri phone %+v", ru)
	}
}

func TestHeaderEditing(t *testing.T) {
	m, _ := Parse([]byte(invite))
	m.PopFirst(HdrRoute)
	if got := m.First(HdrRoute); !strings.Contains(got, "orig@scscf") {
		t.Fatalf("pop route left %q", got)
	}
	m.PopFirst(HdrRoute)
	if m.Has(HdrRoute) {
		t.Fatal("route header should be gone")
	}
	m.Prepend(HdrVia, "SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKnew")
	if v, _ := m.TopVia(); v.Branch() != "z9hG4bKnew" {
		t.Fatal("prepend via")
	}
	m.PopFirst(HdrVia)
	m.PopFirst(HdrVia)
	if v, _ := m.TopVia(); v.Branch() != "z9hG4bKold" {
		t.Fatalf("pop via in list: %+v", v)
	}
	m.Set(HdrMaxForwards, "69")
	if m.MaxForwards() != 69 || m.Count(HdrMaxForwards) != 1 {
		t.Fatal("set")
	}
	m.Add(HdrPAssertedIdentity, "<sip:a@b>")
	m.Add(HdrPAssertedIdentity, "<tel:+1>")
	if got := m.GetAll(HdrPAssertedIdentity); len(got) != 2 || got[1] != "<tel:+1>" {
		t.Fatalf("add: %v", got)
	}
	out := m.String()
	m2, err := Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if m2.Get(HdrContentLength) != "4" || string(m2.Body) != "v=0\r" {
		t.Fatalf("round trip content-length %q body %q", m2.Get(HdrContentLength), m2.Body)
	}
}

func TestResponseAndParams(t *testing.T) {
	m, _ := Parse([]byte(invite))
	r := NewResponse(m, 180, "", "abc")
	if r.Reason != "Ringing" || r.ToTag() != "abc" || r.Count(HdrVia) != 2 {
		t.Fatalf("response %s", r.String())
	}
	p, err := Parse(r.Bytes())
	if err != nil || p.StatusCode != 180 || p.CSeqMethod() != "INVITE" {
		t.Fatalf("parse response: %v %+v", err, p)
	}
	params := ";a=1;lr;q=\"x;y\""
	if v, ok := ParamValue(params, "q"); !ok || v != "x;y" {
		t.Fatalf("quoted param %q", v)
	}
	if _, ok := ParamValue(params, "LR"); !ok {
		t.Fatal("flag param")
	}
	if got := SetParam(params, "a", "2"); !strings.Contains(got, "a=2") || strings.Contains(got, "a=1") {
		t.Fatalf("set param %q", got)
	}
	if got := DelParam(params, "lr"); strings.Contains(got, "lr") {
		t.Fatalf("del param %q", got)
	}
}

func TestAuthHeader(t *testing.T) {
	v := `Digest username="999700000000001@ims.mnc070.mcc999.3gppnetwork.org", realm="ims.mnc070.mcc999.3gppnetwork.org", nonce="abc==", uri="sip:ims.mnc070.mcc999.3gppnetwork.org", response="", algorithm=AKAv1-MD5, integrity-protected="no"`
	a, err := ParseAuth(v)
	if err != nil || a.Scheme != "Digest" || a.Get("algorithm") != "AKAv1-MD5" || a.Get("nonce") != "abc==" {
		t.Fatalf("%+v %v", a, err)
	}
	a.Set("integrity-protected", "yes", true)
	a.Del("response")
	b, _ := ParseAuth(a.String())
	if b.Get("integrity-protected") != "yes" || b.Has("response") {
		t.Fatalf("round trip %s", a.String())
	}
	// RFC 2617 §3.5 example.
	ha1 := DigestHA1(DigestHash("MD5"), "Mufasa", "testrealm@host.com", "Circle Of Life")
	resp := DigestResponse(DigestHash("MD5"), ha1, "GET", "/dir/index.html", "dcd98b7102dd2f0e8b11d0f600bfb0c093", "00000001", "0a4f113b", "auth", nil)
	if resp != "6629fae49393a05397450978507c4ef1" {
		t.Fatalf("digest %s", resp)
	}
}

func TestMalformed(t *testing.T) {
	for _, s := range []string{
		"",
		"INVITE sip:a@b\r\n\r\n",
		"SIP/2.0 99 Bad\r\n\r\n",
		"INVITE  SIP/2.0\r\n\r\n",
		"INVITE sip:a@b SIP/2.0\r\nNoColonHere\r\n\r\n",
		"INVITE sip:a@b SIP/2.0\r\nContent-Length: 50\r\n\r\nshort",
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
	m, err := Parse([]byte("OPTIONS sip:a@b SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nCSeq: 1 INVITE\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:a@b>\r\nCall-ID: x\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Validate() == nil {
		t.Fatal("CSeq method mismatch must fail validation")
	}
}

func TestURIForms(t *testing.T) {
	cases := map[string]string{
		"sip:alice:secret@[2001:db8::1]:5070;transport=tcp?subject=hi": "sip:alice:secret@[2001:db8::1]:5070;transport=tcp?subject=hi",
		"SIP:Bob@Example.COM":                   "sip:Bob@Example.COM",
		"tel:+44-7700-900001;phone-context=+44": "tel:+44-7700-900001;phone-context=+44",
		"urn:service:sos":                       "urn:service:sos",
	}
	for in, want := range cases {
		u, err := ParseURI(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := u.String(); got != want {
			t.Errorf("%s => %s, want %s", in, got, want)
		}
	}
	u := MustURI("tel:+44-7700-900001")
	if u.AOR() != "tel:+447700900001" {
		t.Fatalf("tel aor %s", u.AOR())
	}
	if NormalizeAOR("<sip:+447700900001@IMS.example;user=phone>") != "sip:+447700900001@ims.example" {
		t.Fatalf("aor %s", NormalizeAOR("<sip:+447700900001@IMS.example;user=phone>"))
	}
	if CanonicalName("p-asserted-identity") != HdrPAssertedIdentity || CanonicalName("v") != HdrVia || CanonicalName("X-Foo") != "X-Foo" {
		t.Fatal("canonical names")
	}
}

var benchRegister = []byte("REGISTER sip:ims.mnc070.mcc999.3gppnetwork.org SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 10.46.0.2:5060;branch=z9hG4bK1234567890;rport\r\n" +
	"Max-Forwards: 70\r\n" +
	"From: <sip:999700000000001@ims.mnc070.mcc999.3gppnetwork.org>;tag=abcdef\r\n" +
	"To: <sip:999700000000001@ims.mnc070.mcc999.3gppnetwork.org>\r\n" +
	"Call-ID: 1234567890abcdef@10.46.0.2\r\n" +
	"CSeq: 2 REGISTER\r\n" +
	"Contact: <sip:999700000000001@10.46.0.2:5060>;+sip.instance=\"<urn:gsma:imei:35693803-000000-0>\";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";expires=600000\r\n" +
	"Authorization: Digest username=\"999700000000001@ims.mnc070.mcc999.3gppnetwork.org\",realm=\"ims.mnc070.mcc999.3gppnetwork.org\",nonce=\"\",uri=\"sip:ims.mnc070.mcc999.3gppnetwork.org\",response=\"\"\r\n" +
	"Supported: path,gruu,sec-agree\r\n" +
	"Require: sec-agree\r\n" +
	"Proxy-Require: sec-agree\r\n" +
	"Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=1111;spi-s=2222;port-c=5100;port-s=5101\r\n" +
	"Expires: 600000\r\n" +
	"User-Agent: Hyperion-UE/1.0\r\n" +
	"Content-Length: 0\r\n\r\n")

func BenchmarkParseRegister(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(int64(len(benchRegister)))
	for i := 0; i < b.N; i++ {
		m, err := Parse(benchRegister)
		if err != nil || m.Method != "REGISTER" {
			b.Fatal(err)
		}
	}
}

func BenchmarkProxyHop(b *testing.B) {
	// Parse, inspect the headers a proxy uses, add Via and Record-Route,
	// decrement Max-Forwards and serialise: the per-hop work of a CSCF.
	b.ReportAllocs()
	buf := make([]byte, 0, 4096)
	for i := 0; i < b.N; i++ {
		m, err := Parse(benchRegister)
		if err != nil {
			b.Fatal(err)
		}
		if _, ok := m.TopVia(); !ok {
			b.Fatal("via")
		}
		_, _, _ = m.CSeq()
		_ = m.CallID()
		m.Set(HdrMaxForwards, "69")
		m.Prepend(HdrVia, FormatVia("UDP", "192.0.2.2", 5060, NewBranch(), false))
		m.Prepend(HdrPath, "<sip:term@pcscf.ims.mnc070.mcc999.3gppnetwork.org:5060;lr>")
		buf = m.AppendTo(buf[:0])
	}
}

func TestByeReason(t *testing.T) {
	for v, want := range map[string]string{
		"":                                      "BYE",
		`SIP;cause=402;text="Credit exhausted"`: "BYE: Credit exhausted",
		`RELEASE_CAUSE;cause=3;text="Media bearer loss"`: "BYE: Media bearer loss",
		"Q.850;cause=16": "BYE",
	} {
		m := &Message{Method: MethodBye}
		if v != "" {
			m.Headers = []Header{{Name: HdrReason, Value: v}}
		}
		if got := ByeReason(m); got != want {
			t.Errorf("ByeReason(%q) = %q, want %q", v, got, want)
		}
	}
}
