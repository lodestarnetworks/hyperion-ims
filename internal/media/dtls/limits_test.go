package dtls

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// handshakeRecord builds one epoch-0 handshake record carrying fragments.
func handshakeRecord(frags ...[]byte) []byte {
	var body []byte
	for _, f := range frags {
		body = append(body, f...)
	}
	hdr := make([]byte, 13)
	hdr[0] = ctHandshake
	binary.BigEndian.PutUint16(hdr[1:], version12)
	binary.BigEndian.PutUint16(hdr[11:], uint16(len(body)))
	return append(hdr, body...)
}

// fragment builds a handshake fragment: its header and payload.
func fragment(typ uint8, length int, seq uint16, off int, payload []byte) []byte {
	f := make([]byte, 12+len(payload))
	f[0] = typ
	putUint24(f[1:], length)
	binary.BigEndian.PutUint16(f[4:], seq)
	putUint24(f[6:], off)
	putUint24(f[9:], len(payload))
	copy(f[12:], payload)
	return f
}

func testServer(t testing.TB) *Conn {
	t.Helper()
	cert, err := NewCertificate()
	if err != nil {
		t.Fatal(err)
	}
	c := New(Config{Cert: cert, PeerFingerprint: "sha-256 00"}, func([]byte) error { return nil })
	t.Cleanup(c.Close)
	return c
}

// A second fragment of a message that gives the message a larger length
// than the first did must not be copied past the first one's buffer: one
// datagram used to crash the process.
func TestFeedIgnoresFragmentOfAnotherLength(t *testing.T) {
	c := testServer(t)
	c.Feed(handshakeRecord(
		fragment(hsClientHello, 4, 3, 0, nil),
		fragment(hsClientHello, 1000, 3, 500, []byte{1}),
	))
	c.Feed(handshakeRecord(fragment(hsCertificate, 4, 3, 0, []byte{1, 2, 3, 4})))
	r := c.frags[3]
	if r == nil || r.typ != hsClientHello || len(r.body) != 4 || r.got != 0 {
		t.Fatalf("the first fragment's message must stay as it was: %+v", r)
	}
	select {
	case <-c.Done():
		t.Fatalf("stray fragments ended the handshake: %v", c.Err())
	default:
	}
}

// Fragments of messages far ahead of the next expected one, each claiming
// the largest length, must not make a handshake hold much memory.
func TestFeedBoundsBufferedMessages(t *testing.T) {
	c := testServer(t)
	seq := uint16(1)
	for range 200 {
		var frags [][]byte
		for len(frags) < 160 && seq != 0 {
			frags = append(frags, fragment(hsCertificate, maxMessage, seq, 0, nil))
			seq++
		}
		c.Feed(handshakeRecord(frags...))
		c.Feed(handshakeRecord(fragment(hsCertificate, 1<<16, seq, 0, nil)))
	}
	if len(c.frags) > maxAhead+1 || c.buffered > maxBuffered {
		t.Fatalf("%d messages (%d bytes) held for a handshake that has not started", len(c.frags), c.buffered)
	}
	for _, r := range c.frags {
		if len(r.body) > maxMessage {
			t.Fatalf("a %d-byte message was kept", len(r.body))
		}
	}
}

// reorderPipe connects two handshakes, delivering each burst of datagrams
// in reverse order.
func reorderPipe(t *testing.T, a, b *Conn) {
	t.Helper()
	var mu sync.Mutex
	var ab, ba [][]byte
	a.send = func(p []byte) error { mu.Lock(); ab = append(ab, append([]byte(nil), p...)); mu.Unlock(); return nil }
	b.send = func(p []byte) error { mu.Lock(); ba = append(ba, append([]byte(nil), p...)); mu.Unlock(); return nil }
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			mu.Lock()
			toB, toA := ab, ba
			ab, ba = nil, nil
			mu.Unlock()
			for i := len(toB) - 1; i >= 0; i-- {
				b.Feed(toB[i])
			}
			for i := len(toA) - 1; i >= 0; i-- {
				a.Feed(toA[i])
			}
		}
	}()
}

// Flights cut into many small fragments and records, arriving in reverse
// order, are still put together.
func TestHandshakeFragmentedAndReordered(t *testing.T) {
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	srv := New(Config{Cert: sc, PeerFingerprint: cc.Fingerprint, MTU: 150}, nil)
	cli := New(Config{Cert: cc, Client: true, PeerFingerprint: sc.Fingerprint, MTU: 150}, nil)
	defer srv.Close()
	defer cli.Close()
	reorderPipe(t, cli, srv)
	cli.Start()
	wait(t, cli)
	wait(t, srv)
	if cli.Err() != nil || srv.Err() != nil {
		t.Fatalf("client %v server %v", cli.Err(), srv.Err())
	}
	if _, ok := srv.Keys(); !ok {
		t.Fatal("no keys")
	}
}

// lockstep runs a handshake by hand: each side's datagrams are delivered
// to the other in turn, and every one is kept.
type lockstep struct {
	mu                   sync.Mutex
	cli, srv             *Conn
	toSrv, toCli, all    [][]byte
	sentByCli, sentBySrv int
}

func newLockstep(sc, cc *Certificate) *lockstep {
	l := &lockstep{}
	l.cli = New(Config{Cert: cc, Client: true, PeerFingerprint: sc.Fingerprint, MTU: 300}, func(p []byte) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.sentByCli++
		l.toSrv = append(l.toSrv, append([]byte(nil), p...))
		return nil
	})
	l.srv = New(Config{Cert: sc, PeerFingerprint: cc.Fingerprint, MTU: 300}, func(p []byte) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.sentBySrv++
		l.toCli = append(l.toCli, append([]byte(nil), p...))
		return nil
	})
	return l
}

// step delivers what is queued; it reports whether anything was.
func (l *lockstep) step() bool {
	l.mu.Lock()
	a, b := l.toSrv, l.toCli
	l.toSrv, l.toCli = nil, nil
	l.all = append(append(l.all, a...), b...)
	l.mu.Unlock()
	for _, d := range a {
		l.srv.Feed(d)
	}
	for _, d := range b {
		l.cli.Feed(d)
	}
	return len(a)+len(b) > 0
}

func (l *lockstep) run() {
	for i := 0; i < 20 && l.step(); i++ {
	}
}

func (l *lockstep) sent() (cli, srv int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sentByCli, l.sentBySrv
}

// The server asks for a cookie before sending its certificate flight
// (RFC 6347 §4.2.1): its answer to a hello is a small HelloVerifyRequest.
func TestServerVerifiesHello(t *testing.T) {
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	l := newLockstep(sc, cc)
	defer l.cli.Close()
	defer l.srv.Close()
	l.cli.Start()
	l.mu.Lock()
	hello := l.toSrv
	l.toSrv = nil
	l.mu.Unlock()
	if len(hello) != 1 {
		t.Fatalf("%d hello datagrams", len(hello))
	}
	l.srv.Feed(hello[0])
	l.mu.Lock()
	answer := l.toCli
	l.mu.Unlock()
	if len(answer) != 1 || len(answer[0]) > len(hello[0]) || answer[0][13] != hsHelloVerifyRequest {
		t.Fatalf("the answer to a hello without a cookie: %d datagrams, %x", len(answer), answer)
	}
	l.run()
	if _, ok := l.srv.Keys(); !ok {
		t.Fatalf("server %v client %v", l.srv.Err(), l.cli.Err())
	}
	if _, ok := l.cli.Keys(); !ok {
		t.Fatalf("client %v", l.cli.Err())
	}
}

// An alert before the keys is not authenticated: it does not end the
// handshake.
func TestUnauthenticatedAlertIgnored(t *testing.T) {
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	l := newLockstep(sc, cc)
	defer l.cli.Close()
	defer l.srv.Close()
	alert := []byte{ctAlert, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40}
	l.srv.Feed(alert)
	l.cli.Start()
	l.step()
	l.cli.Feed(alert)
	l.srv.Feed(alert)
	l.run()
	if _, ok := l.srv.Keys(); !ok {
		t.Fatalf("a forged alert ended the server's handshake: %v", l.srv.Err())
	}
	if _, ok := l.cli.Keys(); !ok {
		t.Fatalf("a forged alert ended the client's handshake: %v", l.cli.Err())
	}
}

// Records the peer has had already make a flight go out again at most once
// per datagram, and not more often than every resendGap: a forged
// datagram must not draw many times its size.
func TestStaleRecordsResendOnce(t *testing.T) {
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	l := newLockstep(sc, cc)
	defer l.cli.Close()
	defer l.srv.Close()
	l.cli.Start()
	l.step() // the hello
	l.step() // the cookie request
	l.step() // the hello with the cookie: the server sends its flight
	l.mu.Lock()
	flight := len(l.srv.flight)
	l.toCli = nil
	l.mu.Unlock()
	var frags [][]byte
	for range 100 {
		frags = append(frags, fragment(hsClientHello, 0, 0, 0, nil))
	}
	var stale []byte
	for range 3 {
		stale = append(stale, handshakeRecord(frags...)...)
	}
	_, before := l.sent()
	l.srv.Feed(stale)
	if _, after := l.sent(); after != before {
		t.Fatalf("flight sent again %d datagrams right after it went out", after-before)
	}
	time.Sleep(resendGap + 50*time.Millisecond)
	l.srv.Feed(stale)
	l.srv.Feed(stale)
	if _, after := l.sent(); after-before != flight {
		t.Fatalf("stale records drew %d datagrams, want one flight of %d", after-before, flight)
	}
	// Once done, the server sends its last flight again for a client that
	// missed it, once.
	l.mu.Lock()
	l.toCli = nil
	l.mu.Unlock()
	l.cli.Close()
	l2 := newLockstep(sc, cc)
	defer l2.cli.Close()
	defer l2.srv.Close()
	l2.cli.Start()
	l2.run()
	if _, ok := l2.srv.Keys(); !ok {
		t.Fatalf("handshake: %v", l2.srv.Err())
	}
	var records []byte
	for range 50 {
		records = append(records, handshakeRecord(fragment(hsClientHello, 0, 0, 0, nil))...)
	}
	time.Sleep(resendGap + 50*time.Millisecond)
	_, before = l2.sent()
	l2.srv.Feed(records)
	l2.srv.Feed(records)
	if _, after := l2.sent(); after-before != len(l2.srv.flight) {
		t.Fatalf("records of the finished handshake drew %d datagrams, want %d", after-before, len(l2.srv.flight))
	}
}

// FuzzFeed: no datagram may crash a handshake, whichever side it is.
func FuzzFeed(f *testing.F) {
	sc, _ := NewCertificate()
	cc, _ := NewCertificate()
	// Every datagram of a real handshake.
	l := newLockstep(sc, cc)
	l.cli.Start()
	l.run()
	l.cli.Close()
	l.srv.Close()
	for _, d := range l.all {
		f.Add(d)
	}
	f.Add(handshakeRecord(fragment(hsClientHello, 4, 3, 0, nil), fragment(hsClientHello, 1000, 3, 500, []byte{1})))
	f.Add(handshakeRecord(fragment(hsClientHello, 0, 0, 0, nil)))
	f.Add([]byte{ctAlert, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, client := range []bool{false, true} {
			fp := cc.Fingerprint
			cert := sc
			if client {
				fp, cert = sc.Fingerprint, cc
			}
			c := New(Config{Cert: cert, Client: client, PeerFingerprint: fp}, func([]byte) error { return nil })
			if client {
				c.Start()
			}
			c.Feed(data)
			c.Feed(data)
			if len(data) > 13 {
				c.Feed(data[:len(data)/2])
			}
			if len(c.frags) > maxAhead+1 || c.buffered > maxBuffered {
				t.Fatalf("%d messages, %d bytes held", len(c.frags), c.buffered)
			}
			c.Close()
		}
	})
}
