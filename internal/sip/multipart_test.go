package sip

import (
	"strings"
	"testing"
)

// TestMultipartBodies: a session description keeps its place when the XML
// of a supplementary service travels beside it, and is found and replaced
// there as it is alone.
func TestMultipartBodies(t *testing.T) {
	sdp := []byte("v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\n")
	m := &Message{Method: MethodInvite, RequestURI: "sip:bob@example.test"}
	m.SetBody("application/sdp", sdp)
	if string(m.SDP()) != string(sdp) || len(m.Parts()) != 1 {
		t.Fatalf("an ordinary body: %q, %d parts", m.SDP(), len(m.Parts()))
	}
	// A second part makes it multipart/mixed; the session description is
	// still found.
	cug := []byte(`<?xml version="1.0"?><cug xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap"/>`)
	m.SetPart("application/vnd.etsi.cug+xml", cug, Header{Name: "Content-Disposition", Value: "signal;handling=optional"})
	if !strings.HasPrefix(m.ContentType(), "multipart/mixed") || string(m.SDP()) != string(sdp) {
		t.Fatalf("two parts: Content-Type %q, SDP %q", m.Get(HdrContentType), m.SDP())
	}
	if b, ok := m.BodyOf("Application/VND.etsi.cug+xml"); !ok || string(b) != string(cug) {
		t.Fatalf("the XML part: %q %v", b, ok)
	}
	// It survives the wire.
	wire := m.AppendTo(nil)
	back, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	parts := back.Parts()
	if len(parts) != 2 || mediaType(parts[0].Type) != "application/sdp" || string(parts[1].Body) != string(cug) ||
		len(parts[1].Headers) != 1 || parts[1].Headers[0].Value != "signal;handling=optional" {
		t.Fatalf("after parsing: %+v", parts)
	}
	// A relay rewrites the session description in place.
	other := []byte(strings.Replace(string(sdp), "192.0.2.1", "198.51.100.7", -1))
	back.SetSDP(other)
	if string(back.SDP()) != string(other) || len(back.Parts()) != 2 {
		t.Fatalf("after SetSDP: %q, %d parts", back.SDP(), len(back.Parts()))
	}
	if b, _ := back.BodyOf("application/vnd.etsi.cug+xml"); string(b) != string(cug) {
		t.Fatalf("the XML part after SetSDP: %q", b)
	}
	// Without the XML it is an ordinary body again.
	if !back.DelPart("application/vnd.etsi.cug+xml") || back.ContentType() != "application/sdp" || string(back.Body) != string(other) {
		t.Fatalf("after DelPart: %q %q", back.Get(HdrContentType), back.Body)
	}
	if back.DelPart("application/vnd.etsi.cug+xml") {
		t.Fatal("nothing was left to remove")
	}
	// SetSDP on an ordinary body is an assignment: the type stays.
	back.SetSDP(sdp)
	if back.ContentType() != "application/sdp" || string(back.Body) != string(sdp) {
		t.Fatalf("SetSDP on an ordinary body: %q", back.Body)
	}
	// A body that claims to be multipart and is not is left whole.
	bad := &Message{}
	bad.SetBody("multipart/mixed;boundary=x", []byte("not parts"))
	if p := bad.Parts(); len(p) != 1 || bad.SDP() != nil {
		t.Fatalf("an unreadable multipart body: %+v", p)
	}
}
