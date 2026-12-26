package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// selfSigned returns a server configuration with a certificate for
// 127.0.0.1 and its certificate, to trust in a client.
func selfSigned(t *testing.T) (*tls.Config, *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sip.test"},
		DNSNames: []string{"sip.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}, cert
}

// silentServer accepts TCP connections, counts them and never says
// anything.
func silentServer(t *testing.T) (netip.AddrPort, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	return ln.Addr().(*net.TCPAddr).AddrPort(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(held)
	}
}

func shortTimeouts(m *Manager) {
	m.tmo = &streamTimeouts{dial: 400 * time.Millisecond, handshake: 400 * time.Millisecond,
		firstMessage: 400 * time.Millisecond, message: 400 * time.Millisecond}
}

// Connecting and the TLS handshake share one deadline: a server that
// accepts TCP and never answers the ClientHello does not hold a sender
// longer. Senders to one destination share one attempt.
func TestTLSDialHasOneDeadline(t *testing.T) {
	dst, accepted := silentServer(t)
	m := NewManager(nil)
	defer m.Close()
	shortTimeouts(m)
	udp, err := m.Listen(ListenerConfig{Name: "u", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- m.SendBytes(udp, []byte("OPTIONS sip:x SIP/2.0\r\n\r\n"), Target{Proto: "TLS", Addr: dst})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("a send to a server that never shook hands succeeded")
		}
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("senders waited %v", el)
	}
	if n := accepted(); n != 1 {
		t.Fatalf("%d connection attempts, want 1 shared by the senders", n)
	}
}

// A server certificate is checked as the policy says: against the name the
// destination was resolved from, with the authorities given.
func TestTLSClientChecksCertificate(t *testing.T) {
	srvConf, cert := selfSigned(t)
	srv := NewManager(nil)
	defer srv.Close()
	got := make(chan *sip.Message, 4)
	l, err := srv.Listen(ListenerConfig{Name: "tls", Proto: "TLS", Addr: netip.MustParseAddrPort("127.0.0.1:0"), TLS: srvConf},
		func(m *sip.Message) { got <- m })
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(cert)
	opts := func(id string) []byte {
		return []byte("OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TLS 127.0.0.1:5061;branch=z9hG4bK" + id + "\r\nMax-Forwards: 70\r\n" +
			"From: <sip:a@x>;tag=1\r\nTo: <sip:x@x>\r\nCall-ID: " + id + "\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
	}
	for _, tc := range []struct {
		name  string
		check *TLSCheck
		sni   string
		ok    bool
	}{
		{"unchecked", nil, "", true},
		{"opted out", &TLSCheck{Skip: true}, "", true},
		{"system roots", &TLSCheck{}, "sip.test", false},
		{"trusted, right name", &TLSCheck{Roots: trusted}, "sip.test", true},
		{"trusted, wrong name", &TLSCheck{Roots: trusted}, "other.test", false},
		{"trusted, by address", &TLSCheck{Roots: trusted}, "", true},
		{"trusted, name given", &TLSCheck{Roots: trusted, ServerName: "sip.test"}, "other.test", true},
	} {
		m := NewManager(nil)
		check := tc.check
		m.SetTLSClient(func(Target) *TLSCheck { return check })
		udp, err := m.Listen(ListenerConfig{Name: "u", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = m.SendBytes(udp, opts(tc.name), Target{Proto: "TLS", Addr: l.LocalAddr(), ServerName: tc.sni})
		if tc.ok != (err == nil) {
			t.Errorf("%s: send error %v", tc.name, err)
		}
		if tc.ok {
			select {
			case <-got:
			case <-time.After(3 * time.Second):
				t.Errorf("%s: nothing arrived", tc.name)
			}
		}
		m.Close()
	}
}

// A connection a peer opens has a short time for its TLS handshake and its
// first message, whole: a peer that connects and says nothing, or starts a
// message and never ends it, is let go. Once it has spoken, it may stay
// silent between messages for the idle timeout.
func TestInboundStreamDeadlines(t *testing.T) {
	srvConf, _ := selfSigned(t)
	m := NewManager(nil)
	defer m.Close()
	shortTimeouts(m)
	m.SetIdleTimeout(time.Hour)
	got := make(chan *sip.Message, 4)
	h := func(msg *sip.Message) { got <- msg }
	tcp, err := m.Listen(ListenerConfig{Name: "tcp", Proto: "TCP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, h)
	if err != nil {
		t.Fatal(err)
	}
	tl, err := m.Listen(ListenerConfig{Name: "tls", Proto: "TLS", Addr: netip.MustParseAddrPort("127.0.0.1:0"), TLS: srvConf}, h)
	if err != nil {
		t.Fatal(err)
	}
	closedWithin := func(name string, c net.Conn, d time.Duration) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(d))
		_, err := io.ReadAll(c)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("%s: still open after %v", name, d)
		}
	}
	dial := func(a netip.AddrPort) net.Conn {
		c, err := net.Dial("tcp", a.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	closedWithin("silent TCP", dial(tcp.LocalAddr()), 3*time.Second)
	closedWithin("silent TLS", dial(tl.LocalAddr()), 3*time.Second)
	partial := dial(tcp.LocalAddr())
	if _, err := io.WriteString(partial, "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:5060"); err != nil {
		t.Fatal(err)
	}
	closedWithin("unfinished first message", partial, 3*time.Second)

	spoke := dial(tcp.LocalAddr())
	msg := "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKd1\r\nMax-Forwards: 70\r\n" +
		"From: <sip:a@x>;tag=1\r\nTo: <sip:x@x>\r\nCall-ID: d1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	if _, err := io.WriteString(spoke, msg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("the first message did not arrive")
	}
	_ = spoke.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := spoke.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a connection that has spoken was closed while idle: %v", err)
	}
	if _, err := io.WriteString(spoke, "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\n"); err != nil {
		t.Fatal(err)
	}
	closedWithin("unfinished later message", spoke, 3*time.Second)
}

// Inbound stream connections are limited in all and per source, an IPv6
// /64 counting as one source. Loopback and exempt sources are counted but
// not limited.
func TestStreamLimits(t *testing.T) {
	var c connLimits
	c.init()
	c.cfg.Store(&StreamLimits{Total: 4, PerSource: 2, Exempt: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("192.0.2.9") }})
	log := NewManager(nil).log
	admit := func(s string) limitSlot { return c.admit(log, netip.MustParseAddr(s)) }
	a1, a2 := admit("192.0.2.1"), admit("192.0.2.1")
	if !a1.ok || !a2.ok {
		t.Fatal("first connections refused")
	}
	if admit("192.0.2.1").ok {
		t.Fatal("a third connection from one address was admitted")
	}
	if !admit("2001:db8:1:2::1").ok || !admit("2001:db8:1:2::2").ok {
		t.Fatal("connections within the limits refused")
	}
	if admit("192.0.2.2").ok {
		t.Fatal("admitted over the total")
	}
	var exempt []limitSlot
	for i := 0; i < 3; i++ {
		e, lo := admit("192.0.2.9"), admit("127.0.0.1")
		if !e.ok || !lo.ok {
			t.Fatal("an exempt source was refused")
		}
		exempt = append(exempt, e, lo)
	}
	c.release(a1)
	c.release(a2)
	for _, e := range exempt {
		c.release(e)
	}
	if admit("2001:db8:1:2:ffff::3").ok {
		t.Fatal("an IPv6 /64 is not limited as one source")
	}
	if !admit("192.0.2.1").ok {
		t.Fatal("released places were not reused")
	}
	if n := c.refused.Load(); n != 3 {
		t.Fatalf("refused %d, want 3", n)
	}
}
