package sip

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Fuzz targets for what the SIP stack reads from the network. Run one at a
// time, for example go test -run='^$' -fuzz=FuzzParse ./internal/sip/
// (FuzzURI, FuzzAddr).

var fuzzMessages = []string{
	invite,
	string(benchRegister),
	"INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK776asdhds;rport\r\nMax-Forwards: 70\r\nTo: Bob <sip:bob@example.com>\r\nFrom: Alice <sip:alice@example.com>;tag=1928301774\r\nCall-ID: a84b4c76e66710\r\nCSeq: 314159 INVITE\r\nContact: <sip:alice@10.0.0.1>\r\nUser-Agent: x\r\nContent-Type: application/sdp\r\nContent-Length: 4\r\n\r\nv=0\n",
	"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP [::1]:5060;branch=z9hG4bKx;received=1.2.3.4\r\nTo: <sip:b@x>;tag=2\r\nFrom: <sip:a@x>;tag=1\r\nCall-ID: c\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n",
	"REGISTER sips:[::1]:5061;transport=tcp SIP/2.0\r\nv: SIP/2.0/TLS h;branch=z9hG4bK;rport=\r\nt: \"a\\\"\" <tel:+1>\r\nf: <sip:a@b>;tag=\r\ni: x\r\nCSeq: 1 REGISTER\r\nm: *\r\nl: 0\r\n\r\n",
	limitsHead + "Subject: a\r\n a\r\n\ta\r\n a\r\n\r\n",
	limitsHead + "Subject: hi\rP-Asserted-Identity: <sip:victim@x>\r\nContent-Length: 0\r\n\r\n",
	limitsHead + "From: <sip:other@x>;tag=2\r\nCall-ID: c2\r\nContent-Length: 0\r\n\r\n",
	limitsHead + "Content-Type: application/sdp\r\nContent-Length: 500\r\n\r\nv=0\r\n",
	limitsHead + "Content-Length: 10",
	limitsHead + "Content-Type: multipart/mixed;boundary=b1\r\n\r\n--b1\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--b1\r\nContent-Type: application/vnd.etsi.mcid+xml\r\n\r\n<x/>\r\n--b1--\r\n",
	"\r\n\r\nOPTIONS sip:x SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nRoute: <sip:p;lr>, <sip:orig@s;lr;orig>\n\n",
	// Request-URIs that forwarding (StripAngle) reads as another URI than
	// the one written (R6-PARSE), and one with a control character.
	"INFO :<sip:127.0.0.1:5432;transport=tcp> SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKp1\r\nTo: <sip:b@x>;tag=2\r\nFrom: <sip:a@x>;tag=1\r\nCall-ID: p1\r\nCSeq: 2 INFO\r\nRoute: <sip:127.0.0.1:6060;lr;as>\r\nContent-Length: 0\r\n\r\n",
	"BYE sip:x@198.51.100.10;p=<sip:127.0.0.1:5432;transport=tcp> SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKp2\r\nTo: <sip:b@x>;tag=2\r\nFrom: <sip:a@x>;tag=1\r\nCall-ID: p2\r\nCSeq: 3 BYE\r\nContent-Length: 0\r\n\r\n",
	"SUBSCRIBE sip:x@[<sip:127.0.0.1:5432;transport=tcp> SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKp3\r\n\r\n",
	"INVITE <sip:user@example.com> SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKp4\r\n\r\n",
	"ACK sip:x@example.com;p=\"a\"\t SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKp5\r\n\r\n",
}

// referenceParse is the parser as it was before the header limits and the
// one-copy unfolding. Within the limits the two must read every message
// the same way.
func referenceParse(b []byte) (*Message, error) {
	s := string(b)
	off := 0
	for off < len(s) && (s[off] == '\r' || s[off] == '\n') {
		off++
	}
	eol := strings.IndexByte(s[off:], '\n')
	if eol < 0 {
		return nil, ErrTruncated
	}
	line := trimCR(s[off : off+eol])
	off += eol + 1
	m := &Message{}
	if err := m.parseStartLine(line); err != nil {
		return nil, err
	}
	bodyStart := -1
	for off < len(s) {
		eol = strings.IndexByte(s[off:], '\n')
		var line string
		if eol < 0 {
			line = trimCR(s[off:])
			off = len(s)
		} else {
			line = trimCR(s[off : off+eol])
			off += eol + 1
		}
		if line == "" {
			bodyStart = off
			break
		}
		for off < len(s) && (s[off] == ' ' || s[off] == '\t') {
			e2 := strings.IndexByte(s[off:], '\n')
			var cont string
			if e2 < 0 {
				cont, off = s[off:], len(s)
			} else {
				cont, off = s[off:off+e2], off+e2+1
			}
			line = line + " " + strings.TrimSpace(trimCR(cont))
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, ErrHeader
		}
		name := trimSpaceRight(line[:colon])
		if name == "" {
			return nil, ErrHeader
		}
		m.Headers = append(m.Headers, Header{Name: CanonicalName(name), Value: trimSpace(line[colon+1:])})
	}
	if bodyStart >= 0 && bodyStart < len(b) {
		body := b[bodyStart:]
		if cl := m.Get(HdrContentLength); cl != "" {
			n, err := strconv.Atoi(cl)
			if err != nil || n < 0 {
				return nil, ErrHeader
			}
			if n > len(body) {
				return nil, ErrBodyLength
			}
			body = body[:n]
		}
		if len(body) > 0 {
			m.Body = body
		}
	}
	return m, nil
}

func withoutLength(hs []Header) []Header {
	return slices.DeleteFunc(slices.Clone(hs), func(h Header) bool { return h.Name == HdrContentLength })
}

// plainURI reports whether a URI has none of the characters a URI may not
// carry unescaped (RFC 3261 §25.1): white space, control characters, '<'
// and '>'. The parser accepts them, but a URI holding them is not
// written back the way it was read, so only plain URIs are expected to
// survive a round trip.
func plainURI(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c == 0x7f || c == '<' || c == '>' {
			return false
		}
	}
	return true
}

func FuzzParse(f *testing.F) {
	for _, s := range fuzzMessages {
		f.Add([]byte(s))
	}
	f.Add(foldFlood(2000))
	f.Fuzz(checkMessage)
}

// checkMessage is the body of FuzzParse.
func checkMessage(t *testing.T, b []byte) {
	if len(b) == 0 || len(b) > 1<<16 {
		return
	}
	m, err := ParseOwned(bytes.Clone(b))
	if errors.Is(err, ErrLimit) || errors.Is(err, errBareCR) {
		return // refused since; the reference may take long or accept it
	}
	ref, rerr := referenceParse(b)
	if err != nil || rerr != nil {
		if !errors.Is(err, rerr) {
			t.Fatalf("parse error %v, before the limits %v", err, rerr)
		}
		return
	}
	if m.Method != ref.Method || m.RequestURI != ref.RequestURI || m.StatusCode != ref.StatusCode || m.Reason != ref.Reason ||
		!slices.Equal(m.Headers, ref.Headers) || !bytes.Equal(m.Body, ref.Body) {
		t.Fatalf("read differently than before the limits:\n%+v\n%+v", m, ref)
	}
	// A function that checks the Request-URI reads it as forwarding does,
	// through StripAngle (R6-PARSE).
	if m.IsRequest() {
		u, err1 := ParseURI(m.RequestURI)
		v, err2 := ParseURI(StripAngle(m.RequestURI))
		if !PlainRequestURI(m.RequestURI) || (err1 == nil) != (err2 == nil) || u != v {
			t.Fatalf("Request-URI %q is read as %+v (%v), through StripAngle as %+v (%v)", m.RequestURI, u, err1, v, err2)
		}
	}

	// What is sent on reads back the same, when it is within the limits
	// (a Content-Length field is added, ": " may be one byte longer).
	fits := len(m.Headers) < MaxHeaders && len(m.Method)+len(m.RequestURI)+len(m.Reason)+16 <= MaxLine
	for _, h := range m.Headers {
		fits = fits && len(h.Name)+2+len(h.Value) <= MaxLine
	}
	if fits {
		again, err := Parse(m.Bytes())
		if err != nil {
			t.Fatalf("serialised message does not parse: %v\n%q", err, m.Bytes())
		}
		if again.Method != m.Method || again.RequestURI != m.RequestURI || again.StatusCode != m.StatusCode || again.Reason != m.Reason ||
			!slices.Equal(withoutLength(again.Headers), withoutLength(m.Headers)) || !bytes.Equal(again.Body, m.Body) ||
			again.Get(HdrContentLength) != strconv.Itoa(len(m.Body)) {
			t.Fatalf("serialised message reads back differently:\n%+v\n%+v", m, again)
		}
	}

	// The accessors a proxy uses on every message.
	_ = strings.ToLower(m.Get(HdrUserAgent))
	_ = m.Validate()
	if v, ok := m.TopVia(); ok {
		_ = v.Branch()
		_ = v.SentBy()
		_ = v.HostAddrStr()
		_, _ = v.Param("rport")
		v.Params = SetParam(v.Params, "received", "192.0.2.1")
		m.ReplaceFirst(HdrVia, v.String())
	}
	_, _, _ = m.CSeq()
	_ = m.CSeqMethod()
	_ = m.CallID()
	_ = m.FromTag()
	_ = m.ToTag()
	_ = m.MaxForwards()
	_ = m.Expires()
	_ = m.ContentType()
	_ = m.HasOption(HdrRequire, "sec-agree")
	_, _ = m.FromAddr()
	_, _ = m.ToAddr()
	if u, err := ParseURI(m.RequestURI); err == nil {
		_ = u.String()
		_ = u.Number()
	}
	for _, r := range m.Values(HdrRoute) {
		if a, err := ParseAddr(r); err == nil {
			_ = a.URI.String()
		}
	}
	_ = m.Parts()
	_ = m.SDP()
	_ = m.Summary()
	c := m.Clone()
	c.PopFirst(HdrVia)
	c.Prepend(HdrVia, FormatVia("UDP", "192.0.2.2", 5060, NewBranch(), true))
	c.Del(HdrRoute)
	_ = c.Bytes()
	if m.IsRequest() && m.Validate() == nil {
		_ = NewResponse(m, 200, "", "x").Bytes()
	}
}

func FuzzURI(f *testing.F) {
	for _, s := range []string{
		"sip:alice:secret@[2001:db8::1]:5070;transport=tcp?subject=hi",
		"SIP:Bob@Example.COM",
		"tel:+44-7700-900001;phone-context=+44",
		"urn:service:sos",
		"sip:+447700900002@ims.mnc070.mcc999.3gppnetwork.org;user=phone",
		"sip:%2A31%23447700900001@ims.example;user=phone",
		"sips:[::1]:5061;transport=tls;lr",
		"sip:::1",
		"sip::pw@h",
		"sip:a@b;x=c@d?h=1@2",
		"tel:447700900123",
		"sip:pw@h\t?",
	} {
		f.Add(s)
	}
	f.Fuzz(checkURI)
}

// checkURI is the body of FuzzURI.
func checkURI(t *testing.T, s string) {
	_ = NormalizeAOR(s)
	_ = IdentityKey(s)
	_ = PlusIdentity(s)
	_ = PhoneURI(s)
	_ = UKIdentity(s)
	u, err := ParseURI(s)
	if err != nil {
		return
	}
	if out := u.String(); plainURI(out) {
		u2, err := ParseURI(out)
		if err != nil {
			t.Fatalf("%q is written %q, which does not parse: %v", s, out, err)
		}
		if again := u2.String(); again != out {
			t.Fatalf("%q is written %q, then %q", s, out, again)
		}
	}
	_ = u.Number()
	_ = u.GlobalNumber()
	_ = u.AOR()
	_, _ = u.IP()
	_ = u.HostAddr()
	_ = u.Transport()
	_ = u.PortOrDefault()
	_ = u.UserIsPhone()
	u.SetParam("lr", "")
	u.DelParam("transport")
	_ = u.String()
}

func FuzzAddr(f *testing.F) {
	for _, s := range []string{
		`"Alice \"A\" Smith" <sip:+447700900001@ims.example>;tag=1928301774`,
		`<sip:orig@scscf.ims.example:6060;lr;orig>, <sip:pcscf.ims.example;lr>`,
		`sip:+447700900001@ims.example;user=phone;tag=x`,
		`*`,
		`<sip:999700000000001@10.46.0.2:5060>;+sip.instance="<urn:gsma:imei:35693803-000000-0>";expires=600000`,
		`SIP/2.0/UDP 10.46.0.2:5060;branch=z9hG4bK776asdhds;rport`,
		`SIP  / 2.0  / TCP     spindle.example.com   ; branch  =   z9hG4bK9ikj8`,
		`Digest username="999700000000001@ims.example", realm="ims.example", nonce="abc==", uri="sip:ims.example", response="", algorithm=AKAv1-MD5`,
		`"J Rosenberg \\\""       <sip:jdrosen@example.com> ; tag = 98asjd8`,
		`sip:a>b@h`,
		`sis>p:a>bb@:a>bb@h`,
		`"ims.example";x=1, other.example`,
		"Digest username=\"u@r\", realm=\"r\"\r, integrity-protected=\"yes\", nonce=\"\", response=\"\"",
		"\nS\v&\n\t,",
	} {
		f.Add(s)
	}
	f.Fuzz(checkAddr)
}

// checkAddr is the body of FuzzAddr.
func checkAddr(t *testing.T, s string) {
	if a, err := ParseAddr(s); err == nil {
		if out := a.String(); plainURI(a.URI.String()) {
			b, err := ParseAddr(out)
			if err != nil {
				t.Fatalf("%q is written %q, which does not parse: %v", s, out, err)
			}
			if again := b.String(); again != out {
				t.Fatalf("%q is written %q, then %q", s, out, again)
			}
		}
		_ = a.Tag()
		_, _ = a.Param("expires")
		a.SetParam("tag", "x")
		_ = a.String()
	}
	_, _ = ParseAddrList(s)
	if v, err := ParseVia(s); err == nil {
		out := v.String()
		w, err := ParseVia(out)
		if err != nil {
			t.Fatalf("Via %q is written %q, which does not parse: %v", s, out, err)
		}
		if again := w.String(); again != out {
			t.Fatalf("Via %q is written %q, then %q", s, out, again)
		}
		_ = v.Branch()
		_ = v.SentBy()
		_ = v.HostAddrStr()
		_ = v.PortOrDefault()
	}
	if a, err := ParseAuth(s); err == nil {
		out := a.String()
		b, err := ParseAuth(out)
		if err != nil {
			t.Fatalf("auth %q is written %q, which does not parse: %v", s, out, err)
		}
		if again := b.String(); again != out {
			t.Fatalf("auth %q is written %q, then %q", s, out, again)
		}
		_ = a.Get("nonce")
		a.Set("integrity-protected", "yes", true)
		a.Del("response")
		_ = a.String()
	}
	_, _ = ParamValue(s, "tag")
	_ = SetParam(s, "received", "192.0.2.1")
	_ = DelParam(s, "rport")
	_ = SplitParameters(s)
	_ = SplitList(s, nil)
	_ = headerTag(s)
	_ = StripAngle(s)
	_ = FirstVisitedNetwork([]string{s})
	_, _ = AnonymousFrom(s)
}
