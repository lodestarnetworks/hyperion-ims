package transport

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// sink is a connection that keeps what is written to it.
type sink struct {
	net.Conn
	out bytes.Buffer
}

func (s *sink) Write(b []byte) (int, error)      { return s.out.Write(b) }
func (s *sink) SetReadDeadline(time.Time) error  { return nil }
func (s *sink) SetWriteDeadline(time.Time) error { return nil }

// newSinkConn returns a WebSocket connection whose frames go to a sink.
func newSinkConn() (*Conn, *sink) {
	k := &sink{}
	return &Conn{mgr: NewManager(nil), nc: k, ws: true}, k
}

func wsMessage(c *Conn, in []byte) ([]byte, error) {
	return c.readWSMessage(bufio.NewReader(bytes.NewReader(in)))
}

// closeCode finds the status code of the close frame among the frames a
// server sent.
func closeCode(b []byte) (uint16, bool) {
	for len(b) >= 2 {
		op, n := b[0]&0x0f, int(b[1]&0x7f)
		b = b[2:]
		if n > len(b) {
			return 0, false
		}
		if op == 0x8 && n >= 2 {
			return binary.BigEndian.Uint16(b), true
		}
		b = b[n:]
	}
	return 0, false
}

// clientFrame builds a frame as a client sends it, masked unless told not
// to be.
func clientFrame(op byte, fin, masked bool, payload []byte) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	mask := byte(0)
	if masked {
		mask = 0x80
	}
	h := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		h = append(h, mask|byte(n))
	case n <= 0xffff:
		h = append(h, mask|126, byte(n>>8), byte(n))
	default:
		h = append(h, mask|127)
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	p := append([]byte(nil), payload...)
	if masked {
		key := []byte{1, 2, 3, 4}
		h = append(h, key...)
		for i := range p {
			p[i] ^= key[i&3]
		}
	}
	return append(h, p...)
}

// A message is limited as a whole, fragments together: one over the
// largest SIP message is refused with 1009 (RFC 6455 §7.4.1) however small
// its fragments.
func TestWSFragmentedMessageIsBounded(t *testing.T) {
	c, out := newSinkConn()
	chunk := bytes.Repeat([]byte("A"), 60000)
	var in bytes.Buffer
	in.Write(clientFrame(0x1, false, true, chunk))
	for i := 0; i < 300; i++ {
		in.Write(clientFrame(0x0, false, true, chunk))
	}
	in.Write(clientFrame(0x0, true, true, chunk))
	msg, err := wsMessage(c, in.Bytes())
	if !errors.Is(err, errTooLarge) {
		t.Fatalf("got a %d byte message, err %v; want errTooLarge", len(msg), err)
	}
	if code, ok := closeCode(out.out.Bytes()); !ok || code != wsTooBig {
		t.Fatalf("close code %d (sent %v), want %d", code, ok, wsTooBig)
	}
	// Up to the limit, fragments make a message as before.
	c, _ = newSinkConn()
	in.Reset()
	in.Write(clientFrame(0x1, false, true, chunk))
	in.Write(clientFrame(0x0, true, true, chunk[:c.mgr.maxSize-len(chunk)]))
	if msg, err := wsMessage(c, in.Bytes()); err != nil || len(msg) != c.mgr.maxSize {
		t.Fatalf("message of the largest size: %d bytes, %v", len(msg), err)
	}
}

// What RFC 6455 forbids a client to send ends the connection with 1002.
func TestWSProtocolViolations(t *testing.T) {
	ping := func(n int, fin bool) []byte { return clientFrame(0x9, fin, true, bytes.Repeat([]byte("p"), n)) }
	for name, in := range map[string][]byte{
		"unmasked frame":               clientFrame(0x1, true, false, []byte("OPTIONS")),
		"reserved bit":                 append([]byte{0x80 | 0x40 | 0x1, 0x80 | 1, 1, 2, 3, 4}, 'x'),
		"control frame over 125 bytes": ping(126, true),
		"fragmented control frame":     ping(4, false),
		"continuation of nothing":      clientFrame(0x0, true, true, []byte("x")),
		"message inside a message":     append(clientFrame(0x1, false, true, []byte("a")), clientFrame(0x1, true, true, []byte("b"))...),
		"reserved opcode":              clientFrame(0x3, true, true, []byte("x")),
	} {
		c, out := newSinkConn()
		if msg, err := wsMessage(c, in); !errors.Is(err, errWSProtocol) {
			t.Errorf("%s: got %q, %v; want a protocol error", name, msg, err)
			continue
		}
		if code, ok := closeCode(out.out.Bytes()); !ok || code != wsProtocolError {
			t.Errorf("%s: close code %d (sent %v), want %d", name, code, ok, wsProtocolError)
		}
	}
}

// Control frames may come between the fragments of a message (RFC 6455
// §5.4): a ping is answered and the message completes.
func TestWSPingInsideMessage(t *testing.T) {
	c, out := newSinkConn()
	var in bytes.Buffer
	in.Write(clientFrame(0x1, false, true, []byte("OPTIONS ")))
	in.Write(clientFrame(0x9, true, true, []byte("hi")))
	in.Write(clientFrame(0x0, true, true, []byte("sip:x SIP/2.0")))
	msg, err := wsMessage(c, in.Bytes())
	if err != nil || string(msg) != "OPTIONS sip:x SIP/2.0" {
		t.Fatalf("got %q, %v", msg, err)
	}
	if !bytes.Equal(out.out.Bytes(), []byte{0x80 | 0xA, 2, 'h', 'i'}) {
		t.Fatalf("pong: % x", out.out.Bytes())
	}
}

// wsDial opens a WebSocket to a listener with the given extra headers and
// returns the connection and the status line of the answer.
func wsDial(t *testing.T, addr netip.AddrPort, extra string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	nc, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Protocol: sip\r\n" + extra + "\r\n"
	if _, err := io.WriteString(nc, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(nc)
	status, err := br.ReadString('\n')
	if err != nil {
		return nc, br, ""
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	return nc, br, strings.TrimSpace(status)
}

// The handshake asks for version 13 and, where the listener names the web
// sites allowed, an Origin among them; a request with oversized headers
// is not answered at all.
func TestWSHandshakeChecks(t *testing.T) {
	m := NewManager(nil)
	defer m.Close()
	m.SetWebOrigins(func(listener string) []string {
		if listener == "ws" {
			return []string{"https://phone.example.com"}
		}
		return nil
	})
	l, err := m.Listen(ListenerConfig{Name: "ws", Proto: "WS", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(*sip.Message) {})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ extra, want string }{
		{"Sec-WebSocket-Version: 13\r\n", "HTTP/1.1 101 Switching Protocols"},
		{"Sec-WebSocket-Version: 13\r\nOrigin: https://phone.example.com\r\n", "HTTP/1.1 101 Switching Protocols"},
		{"Sec-WebSocket-Version: 13\r\nOrigin: https://evil.example.net\r\n", "HTTP/1.1 403 Forbidden"},
		{"Sec-WebSocket-Version: 8\r\n", "HTTP/1.1 426 Upgrade Required"},
		{"", "HTTP/1.1 426 Upgrade Required"},
		{"Sec-WebSocket-Version: 13\r\nX-Pad: " + strings.Repeat("a", 20000) + "\r\n", ""},
	} {
		if _, _, status := wsDial(t, l.LocalAddr(), tc.extra); status != tc.want {
			t.Errorf("headers %.60q: answer %q, want %q", tc.extra, status, tc.want)
		}
	}
}

// Over a real listener: a message over the limit never reaches the SIP
// handler, and the connection is closed with 1009.
func TestWSListenerRefusesOversizedMessage(t *testing.T) {
	m := NewManager(nil)
	defer m.Close()
	got := make(chan int, 1)
	l, err := m.Listen(ListenerConfig{Name: "ws", Proto: "WS", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(msg *sip.Message) {
		got <- len(msg.Body)
	})
	if err != nil {
		t.Fatal(err)
	}
	nc, br, status := wsDial(t, l.LocalAddr(), "Sec-WebSocket-Version: 13\r\n")
	if status != "HTTP/1.1 101 Switching Protocols" {
		t.Fatalf("handshake: %q", status)
	}
	head := "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/WS a.invalid;branch=z9hG4bKws1\r\nMax-Forwards: 70\r\nFrom: <sip:a@x>;tag=1\r\n" +
		"To: <sip:x@x>\r\nCall-ID: ws1\r\nCSeq: 1 OPTIONS\r\n\r\n"
	const frames, size = 3, 60000
	for i := 0; i < frames; i++ {
		op := byte(0x0)
		payload := []byte(strings.Repeat("A", size))
		if i == 0 {
			op = 0x1
			payload = append([]byte(head), payload[len(head):]...)
		}
		if _, err := nc.Write(clientFrame(op, i == frames-1, true, payload)); err != nil {
			break // the server has closed the connection
		}
	}
	// The server closes the connection (with 1009, which the client may
	// not get to read when the connection is reset under it).
	answer, err := io.ReadAll(br)
	if code, ok := closeCode(answer); ok && code != wsTooBig {
		t.Fatalf("close code %d, want %d", code, wsTooBig)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the connection was not closed")
	}
	select {
	case n := <-got:
		t.Fatalf("the handler received a message with a %d byte body", n)
	case <-time.After(200 * time.Millisecond):
	}
}

// A message that fits goes through, early bytes sent with the handshake
// included.
func TestWSMessageAfterHandshake(t *testing.T) {
	m := NewManager(nil)
	defer m.Close()
	got := make(chan *sip.Message, 1)
	l, err := m.Listen(ListenerConfig{Name: "ws", Proto: "WS", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(msg *sip.Message) { got <- msg })
	if err != nil {
		t.Fatal(err)
	}
	opts := "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/WS a.invalid;branch=z9hG4bKws2\r\nMax-Forwards: 70\r\nFrom: <sip:a@x>;tag=1\r\n" +
		"To: <sip:x@x>\r\nCall-ID: ws2\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	nc, err := net.Dial("tcp", l.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	req := "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sip\r\n\r\n"
	// The request and the first frame in one write.
	if _, err := nc.Write(append([]byte(req), clientFrame(0x1, true, true, []byte(opts))...)); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-got:
		if msg.CallID() != "ws2" || msg.Recv.Proto != "WS" {
			t.Fatalf("got %s over %s", msg.CallID(), msg.Recv.Proto)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no message")
	}
}
