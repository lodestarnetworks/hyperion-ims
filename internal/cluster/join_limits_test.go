package cluster

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// dialNoCert opens a TLS connection to a node without a client
// certificate, as a joining node (or anyone else reaching the port) does.
func dialNoCert(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"hyperion-cluster/1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// closedSoon reports whether the node closes the connection within d
// (rather than waiting for more from the client).
func closedSoon(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// TestJoinFrameLimit: a client without a certificate that announces a
// 64 MiB frame is turned away at once, before the node sets aside memory
// for it.
func TestJoinFrameLimit(t *testing.T) {
	da := filepath.Join(t.TempDir(), "a")
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for range maxJoining {
		c := dialNoCert(t, a.Addr())
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], maxFrame)
		if _, err := c.Write(hdr[:]); err != nil {
			t.Fatal(err)
		}
		if !closedSoon(c, 3*time.Second) {
			t.Fatal("the node waits for the body of an oversized join frame")
		}
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 32<<20 {
		t.Fatalf("%d MiB allocated for %d unauthenticated frame headers", grown>>20, maxJoining)
	}
	// A real join still fits.
	join(t, a, filepath.Join(t.TempDir(), "b"), "b")
}

// TestJoinSlots: connections without a certificate beyond maxJoining are
// closed at once, and joining works again when those in progress end.
func TestJoinSlots(t *testing.T) {
	da := filepath.Join(t.TempDir(), "a")
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	var holders []*tls.Conn
	for range maxJoining {
		holders = append(holders, dialNoCert(t, a.Addr()))
	}
	eventually(t, "every join slot taken", func() bool { return len(a.joinSlots) == maxJoining })
	extra := dialNoCert(t, a.Addr())
	if !closedSoon(extra, 3*time.Second) {
		t.Fatal("a connection beyond the join slots was kept open")
	}
	if a.Status().JoinsRefused == 0 {
		t.Fatal("the refusal was not counted")
	}
	for _, h := range holders {
		h.Close()
	}
	eventually(t, "join slots free again", func() bool { return len(a.joinSlots) == 0 })
	join(t, a, filepath.Join(t.TempDir(), "b"), "b")
}

// TestJoinRequestWait: a client that sends nothing gives its slot back
// after joinRequestWait.
func TestJoinRequestWait(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the join request timeout")
	}
	da := filepath.Join(t.TempDir(), "a")
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	c := dialNoCert(t, a.Addr())
	if !closedSoon(c, joinRequestWait+5*time.Second) {
		t.Fatal("a silent client kept its join slot")
	}
	eventually(t, "the slot given back", func() bool { return len(a.joinSlots) == 0 })
}

// FuzzReadFrame: the framer never panics, never returns a frame larger
// than its limit, and reads what writeFrame wrote.
func FuzzReadFrame(f *testing.F) {
	var buf bytes.Buffer
	_ = writeFrame(&buf, &Frame{T: "join", Body: []byte(`{"secret":"s","node":"n","csr":"AAAA"}`)})
	f.Add(buf.Bytes())
	buf.Reset()
	_ = writeFrame(&buf, &Frame{T: "items", Items: []Item{{NS: "reg", Key: "k", Rev: 1, Node: "a", Data: []byte(`{"x":1}`)}}})
	f.Add(buf.Bytes())
	f.Add([]byte{0x04, 0x00, 0x00, 0x00})      // 64 MiB announced, nothing sent
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, '{'}) // 4 GiB announced
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})      // empty body
	f.Add([]byte{0x00, 0x00, 0x00, 0x05, '{'}) // truncated
	f.Add([]byte{0x00, 0x00, 0x00, 0x02, '{', '}'})
	f.Add([]byte{0x00, 0x00, 0x00, 0x04, 'n', 'u', 'l', 'l'})
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, n, err := readFrameLimit(bytes.NewReader(data), maxJoinFrame)
		if err != nil {
			return
		}
		if n > maxJoinFrame || n > len(data)-4 {
			t.Fatalf("frame of %d bytes from %d bytes of input", n, len(data))
		}
		var out bytes.Buffer
		if err := writeFrame(&out, fr); err != nil {
			t.Fatal(err)
		}
		if _, err := readFrame(&out); err != nil {
			t.Fatalf("a frame read back does not read again: %v", err)
		}
	})
}

// TestReadBodyGrows: a body is read whole whatever its size, and a short
// one fails without returning partial data.
func TestReadBodyGrows(t *testing.T) {
	for _, n := range []int{0, 1, 1 << 20, 1<<20 + 1, 5<<20 + 3} {
		in := bytes.Repeat([]byte{'x'}, n)
		got, err := readBody(bytes.NewReader(in), n)
		if err != nil || !bytes.Equal(got, in) {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if n > 0 {
			if _, err := readBody(bytes.NewReader(in[:n-1]), n); !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
				t.Fatalf("%d bytes, one short: %v", n, err)
			}
		}
	}
}

// TestHandshakeLimits: connections whose peer has not finished its TLS
// handshake are served only so many at once, and fewer from one address:
// the others are closed at once, and counted. One that sends nothing is
// closed after handshakeWait, and its place is free again.
func TestHandshakeLimits(t *testing.T) {
	da := filepath.Join(t.TempDir(), "a")
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	dial := func(from string) net.Conn {
		t.Helper()
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", a.Addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	var silent []net.Conn
	for range maxUnverifiedFrom {
		silent = append(silent, dial("127.0.0.1"))
	}
	if !closedSoon(dial("127.0.0.1"), time.Second) {
		t.Fatal("one address held more handshakes than its share")
	}
	// Other addresses take the rest.
	for i := range maxUnverified - maxUnverifiedFrom {
		silent = append(silent, dial(fmt.Sprintf("127.0.0.%d", 2+i/maxUnverifiedFrom)))
	}
	if !closedSoon(dial("127.0.0.200"), time.Second) {
		t.Fatal("more handshakes held than the limit")
	}
	if n := a.Status().HandshakesRefused; n != 2 {
		t.Fatalf("%d connections refused, want 2", n)
	}
	if closedSoon(silent[0], 100*time.Millisecond) {
		t.Fatal("a connection within the limits closed before its time")
	}
	if testing.Short() {
		return
	}
	if !closedSoon(silent[0], handshakeWait+2*time.Second) {
		t.Fatal("a connection that sent nothing was kept past handshakeWait")
	}
	eventually(t, "the places freed", func() bool {
		return !closedSoon(dial("127.0.0.1"), 200*time.Millisecond)
	})
}
