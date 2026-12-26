package media

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/dtls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// iceCheck builds a Binding request the relay's ICE-lite agent answers:
// USERNAME "<ours>:<theirs>", protected with our password.
func iceCheck(ours, theirs, pwd string, nominate bool) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, 1)
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:], "abcdefghijkl")
	user := []byte(ours + ":" + theirs)
	b = append(b, 0, 6, 0, byte(len(user)))
	b = append(b, user...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	if nominate {
		b = append(b, 0, 0x25, 0, 0) // USE-CANDIDATE
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+24))
	mac := hmac.New(sha1.New, []byte(pwd))
	mac.Write(b)
	return append(append(b, 0, 8, 0, 20), mac.Sum(nil)...)
}

// webrtcOffer offers a call from a plain caller to a browser. It returns
// the caller, the relay's address facing the browser and the relay's ICE
// credentials.
func webrtcOffer(t *testing.T, r *Relay, key string) (*party, netip.AddrPort, string, string) {
	t.Helper()
	caller := newParty(t, "127.0.0.1", 0xA)
	toBrowser, err := r.Offer(context.Background(), SDP{Key: key, CallID: key, FromCaller: true, CalleeWebRTC: true, Body: caller.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := sdp.Parse(toBrowser)
	get := func(name string) string { v, _ := s.Attr(s.Media[0], name); return v }
	return caller, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(s.Media[0].Port)), get("ice-ufrag"), get("ice-pwd")
}

// webrtcAnswer is the browser's answer: its address, certificate and DTLS
// role (setup). It returns where the caller sends its media.
func webrtcAnswer(t *testing.T, r *Relay, key string, browser *net.UDPConn, cert *dtls.Certificate, setup string) netip.AddrPort {
	t.Helper()
	answer := []byte(fmt.Sprintf("v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=audio %d UDP/TLS/RTP/SAVPF 0\r\n"+
		"c=IN IP4 127.0.0.1\r\na=mid:0\r\na=ice-ufrag:bb\r\na=ice-pwd:browserpasswordbrowserpw\r\na=fingerprint:%s\r\na=setup:%s\r\n"+
		"a=rtcp-mux\r\na=rtpmap:0 PCMU/8000\r\n", browser.LocalAddr().(*net.UDPAddr).Port, cert.Fingerprint, setup))
	toCaller, err := r.Answer(context.Background(), SDP{Key: key, CallID: key, FromCaller: false, Body: answer})
	if err != nil {
		t.Fatal(err)
	}
	return target(t, toCaller)
}

func browserSocket(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// webrtcCallee sets up a call from a plain caller to a browser answering
// with the given DTLS role. It returns the caller, the browser's socket,
// the relay's address facing it and the relay's ICE credentials.
func webrtcCallee(t *testing.T, r *Relay, key string, cert *dtls.Certificate, setup string) (*party, *net.UDPConn, netip.AddrPort, string, string) {
	t.Helper()
	caller, relayAddr, ufrag, pwd := webrtcOffer(t, r, key)
	browser := browserSocket(t, "127.0.0.1")
	webrtcAnswer(t, r, key, browser, cert, setup)
	return caller, browser, relayAddr, ufrag, pwd
}

// checked sends an ICE check and waits for the relay's answer.
func checked(t *testing.T, c *net.UDPConn, to netip.AddrPort, ufrag, pwd string) bool {
	t.Helper()
	if _, err := c.WriteToUDPAddrPort(iceCheck(ufrag, "bb", pwd, true), to); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	deadline := time.Now().Add(2 * time.Second)
	for {
		_ = c.SetReadDeadline(deadline)
		n, _, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return false
		}
		if n >= 20 && binary.BigEndian.Uint16(buf) == 0x0101 {
			return true
		}
	}
}

// dtlsPeer runs a browser's DTLS handshake over its socket and counts the
// datagrams the relay sends it.
type dtlsPeer struct {
	*dtls.Conn
	sock    *net.UDPConn
	got     atomic.Int32
	stopped atomic.Bool
	exited  chan struct{}
}

func runDTLS(t *testing.T, c *net.UDPConn, to netip.AddrPort, cfg dtls.Config) *dtlsPeer {
	t.Helper()
	p := &dtlsPeer{sock: c, exited: make(chan struct{})}
	p.Conn = dtls.New(cfg, func(b []byte) error {
		_, err := c.WriteToUDPAddrPort(b, to)
		return err
	})
	go func() {
		defer close(p.exited)
		buf := make([]byte, 2048)
		for !p.stopped.Load() {
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			p.got.Add(1)
			if dtls.IsDTLS(buf[:n]) {
				p.Feed(append([]byte(nil), buf[:n]...))
			}
		}
	}()
	t.Cleanup(p.Close)
	if cfg.Client {
		p.Start()
	}
	return p
}

// stop ends the handshake and its reader, leaving the socket to another.
func (p *dtlsPeer) stop() {
	p.Close()
	p.stopped.Store(true)
	_ = p.sock.SetReadDeadline(time.Now())
	<-p.exited
}

func done(p *dtlsPeer, d time.Duration) bool {
	select {
	case <-p.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// Only the party ICE found may run the handshake: anyone else's hello
// goes unanswered and leaves the party's handshake alone.
func TestWebRTCHandshakeOnlyWithICEPeer(t *testing.T) {
	r := relay(t)
	cert, _ := dtls.NewCertificate()
	_, browser, relayAddr, ufrag, pwd := webrtcCallee(t, r, "k", cert, "active")
	strangerCert, _ := dtls.NewCertificate()
	stranger := runDTLS(t, browserSocket(t, "127.0.0.2"), relayAddr, dtls.Config{Cert: strangerCert, Client: true, PeerFingerprint: WebRTCFingerprint()})
	time.Sleep(300 * time.Millisecond)
	if n := stranger.got.Load(); n != 0 {
		t.Fatalf("the relay answered a stranger's hello before ICE: %d datagrams", n)
	}
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("no ICE answer")
	}
	b := runDTLS(t, browser, relayAddr, dtls.Config{Cert: cert, Client: true, PeerFingerprint: WebRTCFingerprint()})
	if !done(b, 5*time.Second) {
		t.Fatal("DTLS timed out")
	}
	if _, ok := b.Keys(); !ok {
		t.Fatalf("DTLS: %v", b.Err())
	}
	if n := stranger.got.Load(); n != 0 {
		t.Fatalf("the relay answered a stranger: %d datagrams", n)
	}
}

// Before the browser's answer gives its certificate, no handshake is
// started (one would accept any certificate); once it is there, the
// browser's next hello completes.
func TestWebRTCNoHandshakeBeforeFingerprint(t *testing.T) {
	r := relay(t)
	cert, _ := dtls.NewCertificate()
	_, relayAddr, ufrag, pwd := webrtcOffer(t, r, "k")
	browser := browserSocket(t, "127.0.0.1")
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("no ICE answer")
	}
	b := runDTLS(t, browser, relayAddr, dtls.Config{Cert: cert, Client: true, PeerFingerprint: WebRTCFingerprint()})
	time.Sleep(300 * time.Millisecond)
	if n := b.got.Load(); n != 0 {
		t.Fatalf("the relay answered a hello before it knew the certificate to expect: %d datagrams", n)
	}
	r.mu.Lock()
	w := r.sessions["k"].streams[0].web[1]
	r.mu.Unlock()
	w.mu.Lock()
	started := w.conn != nil
	w.mu.Unlock()
	if started {
		t.Fatal("a handshake was started without the party's fingerprint")
	}
	webrtcAnswer(t, r, "k", browser, cert, "active")
	if !done(b, 5*time.Second) {
		t.Fatal("DTLS timed out after the answer")
	}
	if _, ok := b.Keys(); !ok {
		t.Fatalf("DTLS: %v", b.Err())
	}
}

// Until the handshake gives keys, nothing from a WebRTC party's side is
// relayed: plain RTP there is not the party's.
func TestWebRTCNoPlainMediaBeforeKeys(t *testing.T) {
	r := relay(t)
	cert, _ := dtls.NewCertificate()
	caller, browser, relayAddr, ufrag, pwd := webrtcCallee(t, r, "k", cert, "active")
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("no ICE answer")
	}
	rtp := make([]byte, 172)
	rtp[0], rtp[1] = 0x80, 0
	binary.BigEndian.PutUint32(rtp[8:], 0xE)
	for range 3 {
		if _, err := browser.WriteToUDPAddrPort(rtp, relayAddr); err != nil {
			t.Fatal(err)
		}
	}
	if !quiet(caller, 300*time.Millisecond) {
		t.Fatal("plain RTP from the WebRTC side reached the caller before the keys")
	}
}

// A browser that answers passive after its first ICE check still gets the
// relay's hello (the relay is the DTLS client): on its next check.
func TestWebRTCClientAfterLateAnswer(t *testing.T) {
	r := relay(t)
	cert, _ := dtls.NewCertificate()
	_, relayAddr, ufrag, pwd := webrtcOffer(t, r, "k")
	browser := browserSocket(t, "127.0.0.1")
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("no ICE answer")
	}
	webrtcAnswer(t, r, "k", browser, cert, "passive")
	if _, err := browser.WriteToUDPAddrPort(iceCheck(ufrag, "bb", pwd, true), relayAddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	deadline := time.Now().Add(2 * time.Second)
	for {
		_ = browser.SetReadDeadline(deadline)
		n, _, err := browser.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal("the relay, DTLS client, sent no hello")
		}
		if dtls.IsClientHello(buf[:n]) {
			break
		}
	}
}

// After a handshake fails, the party's next hello starts a new one.
func TestWebRTCHandshakeStartsOver(t *testing.T) {
	r := relay(t)
	cert, _ := dtls.NewCertificate()
	_, browser, relayAddr, ufrag, pwd := webrtcCallee(t, r, "k", cert, "active")
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("no ICE answer")
	}
	// No SRTP profile in common: the relay's handshake fails.
	bad := runDTLS(t, browser, relayAddr, dtls.Config{Cert: cert, Client: true, PeerFingerprint: WebRTCFingerprint(), Profiles: []uint16{0x0099}})
	r.mu.Lock()
	w := r.sessions["k"].streams[0].web[1]
	r.mu.Unlock()
	deadline := time.Now().Add(3 * time.Second)
	for {
		w.mu.Lock()
		c := w.conn
		w.mu.Unlock()
		if c != nil && c.Err() != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first handshake did not fail")
		}
		time.Sleep(10 * time.Millisecond)
	}
	bad.stop()
	good := runDTLS(t, browser, relayAddr, dtls.Config{Cert: cert, Client: true, PeerFingerprint: WebRTCFingerprint()})
	if !done(good, 5*time.Second) {
		t.Fatal("DTLS timed out")
	}
	if _, ok := good.Keys(); !ok {
		t.Fatalf("the second handshake: %v", good.Err())
	}
}
