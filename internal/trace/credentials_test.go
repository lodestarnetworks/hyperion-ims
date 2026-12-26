package trace

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	ck = "0123456789abcdef0123456789abcdef"
	ik = "fedcba9876543210fedcba9876543210"
)

var challenge = []byte("SIP/2.0 401 Unauthorized\r\n" +
	"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\r\n" +
	"Call-ID: reg-1\r\nCSeq: 1 REGISTER\r\n" +
	`WWW-Authenticate: Digest realm="ims.test", nonce="cmFuZGF1dG4=", algorithm=AKAv1-MD5, qop="auth", ck="` + ck + `", ik="` + ik + "\"\r\n" +
	"Content-Length: 0\r\n\r\n")

var answer = []byte("INVITE sip:+441632960001@voice.test SIP/2.0\r\n" +
	"Call-ID: call-1\r\nCSeq: 2 INVITE\r\n" +
	`proxy-authorization: Digest username="alice", realm="voice.test", nonce="AAAA", uri="sip:+441632960001@voice.test",` + "\r\n" +
	` response = "6629fae49393a05397450978507c4ef1", qop=auth, nc=00000001, cnonce=0a4f113b` + "\r\n" +
	`Authorization: Digest username="response=keep", realm="x", nonce="n", uri="sip:x", response="aaaa1111", algorithm=MD5` + "\r\n" +
	"Content-Type: text/plain\r\nContent-Length: 20\r\n\r\nresponse=\"body text\"")

// TestTraceWithholdsCredentials: the ring and HEP get the AKA keys and
// Digest answers withheld and everything else as sent; the message on the
// wire is not changed.
func TestTraceWithholdsCredentials(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	b := NewBuffer(8, false)
	if err := b.SetHEP(pc.LocalAddr().String(), 7); err != nil {
		t.Fatal(err)
	}
	defer b.SetHEP("", 0)
	for _, m := range []struct {
		msg        []byte
		gone, kept []string
	}{
		{challenge, []string{ck, ik}, []string{`ck="withheld"`, `ik="withheld"`, `nonce="cmFuZGF1dG4="`, `algorithm=AKAv1-MD5`, "Call-ID: reg-1"}},
		{answer, []string{"6629fae4", "0a4f113b", "aaaa1111"}, []string{`response = "withheld"`, `cnonce="withheld"`, `username="response=keep"`,
			"nc=00000001", `response="withheld", algorithm=MD5`, "Content-Length: 20\r\n\r\nresponse=\"body text\""}},
	} {
		wire := bytes.Clone(m.msg)
		b.Capture(false, "UDP", netip.MustParseAddrPort("127.0.0.1:5060"), netip.MustParseAddrPort("127.0.0.1:5070"), m.msg)
		if !bytes.Equal(wire, m.msg) {
			t.Fatal("the message on the wire was changed")
		}
		got := b.Recent(Filter{Limit: 1})[0].Text
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64<<10)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no HEP copy: %v", err)
		}
		hep := string(buf[:n])
		for _, s := range m.gone {
			if strings.Contains(got, s) || strings.Contains(hep, s) {
				t.Errorf("%q is in the trace", s)
			}
		}
		for _, s := range m.kept {
			if !strings.Contains(got, s) || !strings.Contains(hep, s) {
				t.Errorf("%q is not in the trace:\n%s", s, got)
			}
		}
	}
}

// TestCredentialsUntouchedElsewhere: messages without credentials come
// back as they are, without a copy.
func TestCredentialsUntouchedElsewhere(t *testing.T) {
	for _, msg := range [][]byte{
		[]byte("OPTIONS sip:x SIP/2.0\r\nCall-ID: a\r\nSubject: response=\"1\" ck=\"2\"\r\nContent-Length: 0\r\n\r\n"),
		[]byte("MESSAGE sip:x SIP/2.0\r\nCall-ID: a\r\nContent-Length: 30\r\n\r\nAuthorization: response=\"x\""),
	} {
		got := withholdCredentials(msg)
		if &got[0] != &msg[0] || !bytes.Equal(got, msg) {
			t.Errorf("changed: %q", got)
		}
	}
}

// TestBareLFWithheld: the SIP parser takes messages whose lines end in LF
// alone, or in a mix of CRLF and LF, so what the trace withholds is
// withheld from those too: Digest answers, and SMS bodies.
func TestBareLFWithheld(t *testing.T) {
	lf := []byte(strings.ReplaceAll(string(answer), "\r\n", "\n"))
	mixed := []byte(strings.Replace(string(answer), "\r\n", "\n", 2))
	// Blank lines before the start line (RFC 3261 §7.5), which the parser
	// skips: they must not hide the headers from the trace.
	leadCRLF := append([]byte("\r\n\r\n"), answer...)
	leadLF := append([]byte("\n"), lf...)
	for name, msg := range map[string][]byte{"LF": lf, "mixed": mixed, "leading CRLF": leadCRLF, "leading LF": leadLF} {
		wire := bytes.Clone(msg)
		got := string(withholdCredentials(msg))
		if !bytes.Equal(wire, msg) {
			t.Fatalf("%s: the message on the wire was changed", name)
		}
		for _, s := range []string{"6629fae4", "0a4f113b", "aaaa1111"} {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q is in the trace:\n%s", name, s, got)
			}
		}
		for _, s := range []string{`response = "withheld"`, `cnonce="withheld"`, `username="response=keep"`, "nc=00000001", "response=\"body text\""} {
			if !strings.Contains(got, s) {
				t.Errorf("%s: %q is not in the trace:\n%s", name, s, got)
			}
		}
	}
	sms := []byte("MESSAGE sip:+441632960001@ims.test SIP/2.0\nCall-ID: sms-1\nContent-Type: application/vnd.3gpp.sms\nContent-Length: 11\n\nhello there")
	b := NewBuffer(4, false)
	b.Capture(false, "UDP", netip.MustParseAddrPort("127.0.0.1:5060"), netip.MustParseAddrPort("192.0.2.7:5060"), sms)
	if got := b.Recent(Filter{Limit: 1})[0].Text; strings.Contains(got, "hello") || !strings.Contains(got, "[SMS withheld: 11 octets]") || !strings.Contains(got, "Call-ID: sms-1") {
		t.Errorf("SMS with LF line ends in the trace:\n%s", got)
	}
	led := append([]byte("\r\n"), strings.ReplaceAll(string(sms), "\n", "\r\n")...)
	b.Capture(false, "WS", netip.MustParseAddrPort("127.0.0.1:5060"), netip.MustParseAddrPort("192.0.2.7:5060"), led)
	got := b.Recent(Filter{Limit: 1})[0]
	if strings.Contains(got.Text, "hello") || !strings.Contains(got.Text, "[SMS withheld: 11 octets]") || got.CallID != "sms-1" {
		t.Errorf("SMS after a blank line in the trace (Call-ID %q):\n%s", got.CallID, got.Text)
	}
}
