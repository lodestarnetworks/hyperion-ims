package media

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/dtls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// TestWebRTCCallee: a call to a browser. The relay offers it WebRTC
// (actpass, ICE-lite, rtcp-mux); the browser answers active, so the relay
// is the DTLS server; the caller sees plain RTP.
func TestWebRTCCallee(t *testing.T) {
	r, err := NewRelay([]Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 33500, 33599, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	offer := []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n")
	toBrowser, err := r.Offer(ctx, SDP{Key: "k1", CallID: "c1", FromCaller: true, CalleeWebRTC: true, Body: offer})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := sdp.Parse(toBrowser)
	m := s.Media[0]
	get := func(s *sdp.Session, name string) string { v, _ := s.Attr(s.Media[0], name); return v }
	if m.Proto != "UDP/TLS/RTP/SAVPF" || get(s, "setup") != "actpass" || get(s, "fingerprint") != WebRTCFingerprint() ||
		!strings.Contains(string(toBrowser), "a=ice-lite") || !strings.Contains(string(toBrowser), "a=group:BUNDLE 0") {
		t.Fatalf("offer to the browser:\n%s", toBrowser)
	}
	relay := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(m.Port))
	cert, _ := dtls.NewCertificate()
	browser, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer browser.Close()
	bport := browser.LocalAddr().(*net.UDPAddr).Port
	answer := []byte(fmt.Sprintf("v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=audio %d UDP/TLS/RTP/SAVPF 8\r\n"+
		"c=IN IP4 127.0.0.1\r\na=mid:0\r\na=ice-ufrag:bb\r\na=ice-pwd:browserpasswordbrowserpw\r\na=fingerprint:%s\r\na=setup:active\r\n"+
		"a=rtcp-mux\r\na=rtpmap:8 PCMA/8000\r\n", bport, cert.Fingerprint))
	toCaller, err := r.Answer(ctx, SDP{Key: "k1", CallID: "c1", FromCaller: false, Body: answer})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(toCaller), "fingerprint") || !strings.Contains(string(toCaller), "RTP/AVP") {
		t.Fatalf("answer to the caller:\n%s", toCaller)
	}
	// ICE check, then the browser (active) runs DTLS as client.
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, 1)
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:], "abcdefghijkl")
	user := []byte(get(s, "ice-ufrag") + ":bb")
	b = append(b, 0, 6, 0, byte(len(user)))
	b = append(b, user...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+24))
	mac := hmac.New(sha1.New, []byte(get(s, "ice-pwd")))
	mac.Write(b)
	b = append(append(b, 0, 8, 0, 20), mac.Sum(nil)...)
	_, _ = browser.WriteToUDPAddrPort(b, relay)
	buf := make([]byte, 2048)
	_ = browser.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := browser.ReadFromUDPAddrPort(buf)
	if err != nil || binary.BigEndian.Uint16(buf) != 0x0101 {
		t.Fatalf("no ICE answer: %v %x", err, buf[:min(n, 20)])
	}
	cli := dtls.New(dtls.Config{Cert: cert, Client: true, PeerFingerprint: get(s, "fingerprint")}, func(p []byte) error {
		_, err := browser.WriteToUDPAddrPort(p, relay)
		return err
	})
	go func() {
		for {
			_ = browser.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _, err := browser.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			cli.Feed(append([]byte(nil), buf[:n]...))
		}
	}()
	cli.Start()
	select {
	case <-cli.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("DTLS timed out")
	}
	if _, ok := cli.Keys(); !ok {
		t.Fatalf("DTLS: %v", cli.Err())
	}
	if _, err := r.Delete(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
}
