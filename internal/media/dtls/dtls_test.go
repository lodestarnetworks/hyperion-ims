package dtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipe connects two handshakes in memory.
func pipe(t *testing.T, a, b *Conn) {
	t.Helper()
	ab, ba := make(chan []byte, 64), make(chan []byte, 64)
	a.send = func(p []byte) error { ab <- append([]byte(nil), p...); return nil }
	b.send = func(p []byte) error { ba <- append([]byte(nil), p...); return nil }
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case p := <-ab:
				b.Feed(p)
			case p := <-ba:
				a.Feed(p)
			case <-stop:
				return
			}
		}
	}()
}

func wait(t *testing.T, c *Conn) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("handshake timed out")
	}
}

func TestHandshake(t *testing.T) {
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	srv := New(Config{Cert: sc, PeerFingerprint: cc.Fingerprint}, nil)
	cli := New(Config{Cert: cc, Client: true, PeerFingerprint: sc.Fingerprint}, nil)
	pipe(t, cli, srv)
	cli.Start()
	wait(t, cli)
	wait(t, srv)
	if cli.Err() != nil || srv.Err() != nil {
		t.Fatalf("client %v server %v", cli.Err(), srv.Err())
	}
	ck, _ := cli.Keys()
	sk, _ := srv.Keys()
	if ck.Profile != SRTPAEADAES128GCM || !bytes.Equal(ck.LocalKey, sk.RemoteKey) || !bytes.Equal(ck.RemoteKey, sk.LocalKey) ||
		!bytes.Equal(ck.LocalSalt, sk.RemoteSalt) || bytes.Equal(ck.LocalKey, ck.RemoteKey) || len(ck.LocalSalt) != 12 {
		t.Fatalf("keys differ: %+v %+v", ck, sk)
	}
	// A certificate other than the fingerprint in SDP is refused.
	other, _ := NewCertificate()
	srv2 := New(Config{Cert: sc, PeerFingerprint: other.Fingerprint}, nil)
	cli2 := New(Config{Cert: cc, Client: true, PeerFingerprint: sc.Fingerprint}, nil)
	pipe(t, cli2, srv2)
	cli2.Start()
	wait(t, srv2)
	if !errors.Is(srv2.Err(), ErrHandshake) {
		t.Fatalf("a wrong certificate was accepted: %v", srv2.Err())
	}
}

// Interoperability with OpenSSL, an implementation written by others.

func openssl(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	return p
}

func writePEM(t *testing.T, dir string, c *Certificate) (string, string) {
	t.Helper()
	certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.TLS.Certificate[0]}), 0o600)
	kd, _ := x509.MarshalECPrivateKey(c.TLS.PrivateKey.(*ecdsa.PrivateKey))
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	return certPath, keyPath
}

var keyingRe = regexp.MustCompile(`Keying material: ([0-9A-Fa-f]+)`)

// udpConn serves a handshake on a UDP socket.
func udpConn(t *testing.T, c *Conn, conn *net.UDPConn, peer *netip.AddrPort, mu *sync.Mutex) {
	c.send = func(p []byte) error {
		mu.Lock()
		dst := *peer
		mu.Unlock()
		if !dst.IsValid() {
			return nil
		}
		_, err := conn.WriteToUDPAddrPort(p, dst)
		return err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			mu.Lock()
			*peer = src
			mu.Unlock()
			c.Feed(append([]byte(nil), buf[:n]...))
		}
	}()
}

func exportedKeys(k Keys, server bool) string {
	ck, sk, cs, ss := k.RemoteKey, k.LocalKey, k.RemoteSalt, k.LocalSalt
	if !server {
		ck, sk, cs, ss = k.LocalKey, k.RemoteKey, k.LocalSalt, k.RemoteSalt
	}
	return strings.ToUpper(hex.EncodeToString(append(append(append(append([]byte(nil), ck...), sk...), cs...), ss...)))
}

func TestOpenSSLClient(t *testing.T) {
	bin := openssl(t)
	dir := t.TempDir()
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	certPath, keyPath := writePEM(t, dir, cc)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	srv := New(Config{Cert: sc, PeerFingerprint: cc.Fingerprint, Profiles: []uint16{SRTPAES128CMSHA180}}, nil)
	var mu sync.Mutex
	var peer netip.AddrPort
	udpConn(t, srv, conn, &peer, &mu)
	cmd := exec.Command(bin, "s_client", "-dtls1_2", "-connect", conn.LocalAddr().String(), "-use_srtp", "SRTP_AES128_CM_SHA1_80",
		"-keymatexport", "EXTRACTOR-dtls_srtp", "-keymatexportlen", "60", "-cert", certPath, "-key", keyPath,
		"-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-no_ticket")
	stdin, _ := cmd.StdinPipe()
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	select {
	case <-srv.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("handshake with OpenSSL's client timed out:\n%s", out.String())
	}
	if srv.Err() != nil {
		t.Fatalf("handshake with OpenSSL: %v\n%s", srv.Err(), out.String())
	}
	time.Sleep(300 * time.Millisecond)
	stdin.Close()
	k, _ := srv.Keys()
	m := keyingRe.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("OpenSSL printed no keying material:\n%s", out.String())
	}
	if got := exportedKeys(k, true); !strings.EqualFold(m[1], got) {
		t.Fatalf("SRTP keys differ from OpenSSL's:\nopenssl %s\nours    %s", m[1], got)
	}
}

func TestOpenSSLServer(t *testing.T) {
	bin := openssl(t)
	dir := t.TempDir()
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	certPath, keyPath := writePEM(t, dir, sc)
	probe, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	cmd := exec.Command(bin, "s_server", "-dtls1_2", "-accept", "127.0.0.1:"+itoa(port), "-cert", certPath, "-key", keyPath,
		"-use_srtp", "SRTP_AES128_CM_SHA1_80", "-keymatexport", "EXTRACTOR-dtls_srtp", "-keymatexportlen", "60", "-verify", "1",
		"-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256")
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	keepOpen, _ := cmd.StdinPipe() // s_server stops when its input ends
	defer keepOpen.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(500 * time.Millisecond)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cli := New(Config{Cert: cc, Client: true, PeerFingerprint: sc.Fingerprint, Profiles: []uint16{SRTPAES128CMSHA180}}, nil)
	var mu sync.Mutex
	peer := netip.MustParseAddrPort("127.0.0.1:" + itoa(port))
	udpConn(t, cli, conn, &peer, &mu)
	cli.Start()
	select {
	case <-cli.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("handshake with OpenSSL's server timed out:\n%s", out.String())
	}
	if cli.Err() != nil {
		t.Fatalf("handshake with OpenSSL's server: %v\n%s", cli.Err(), out.String())
	}
	k, _ := cli.Keys()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && keyingRe.FindStringSubmatch(out.String()) == nil {
		time.Sleep(50 * time.Millisecond)
	}
	m := keyingRe.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("OpenSSL printed no keying material:\n%s", out.String())
	}
	if got := exportedKeys(k, false); !strings.EqualFold(m[1], got) {
		t.Fatalf("SRTP keys differ from OpenSSL's:\nopenssl %s\nours    %s", m[1], got)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func itoa(n int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + fmtInt(n)) }

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
