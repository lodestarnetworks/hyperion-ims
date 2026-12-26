package transport

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A connection a peer opens and keeps with RFC 5626 keepalives before its
// first message (a liveness check, say) stays open while they come, well
// past the first-message time, and each is answered; a message after them
// is taken. One whose keepalives stop is closed once the first-message
// time has passed again.
func TestKeepalivesBeforeTheFirstMessage(t *testing.T) {
	m := NewManager(nil)
	defer m.Close()
	m.tmo = &streamTimeouts{dial: 2 * time.Second, handshake: 2 * time.Second, firstMessage: time.Second, message: 2 * time.Second}
	got := make(chan *sip.Message, 2)
	l, err := m.Listen(ListenerConfig{Name: "tcp", Proto: "TCP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(msg *sip.Message) { got <- msg })
	if err != nil {
		t.Fatal(err)
	}
	dial := func() net.Conn {
		c, err := net.Dial("tcp", l.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	ping := func(c net.Conn) error {
		if _, err := io.WriteString(c, "\r\n\r\n"); err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		pong := make([]byte, 2)
		if _, err := io.ReadFull(c, pong); err != nil {
			return err
		}
		if string(pong) != "\r\n" {
			return errors.New("pong " + string(pong))
		}
		return nil
	}
	kept := dial()
	start := time.Now()
	for time.Since(start) < 3*time.Second {
		if err := ping(kept); err != nil {
			t.Fatalf("after %v of keepalives: %v", time.Since(start).Round(time.Millisecond), err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	msg := "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKk1\r\nMax-Forwards: 70\r\n" +
		"From: <sip:a@x>;tag=1\r\nTo: <sip:x@x>\r\nCall-ID: k1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	if _, err := io.WriteString(kept, msg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("the message after keepalives did not arrive")
	}

	stopped := dial()
	if err := ping(stopped); err != nil {
		t.Fatal(err)
	}
	_ = stopped.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.ReadAll(stopped); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("a connection whose keepalives stopped before its first message is still open")
		}
	}
}

// The first-message time is a setting (StreamLimits.FirstMessage, 30s
// unless set), which applies to connections accepted afterwards.
func TestFirstMessageSetting(t *testing.T) {
	m := NewManager(nil)
	defer m.Close()
	if d := m.firstMessage(); d != 30*time.Second {
		t.Fatalf("default %v", d)
	}
	m.SetStreamLimits(StreamLimits{FirstMessage: 300 * time.Millisecond})
	if d := m.firstMessage(); d != 300*time.Millisecond {
		t.Fatalf("set %v", d)
	}
	l, err := m.Listen(ListenerConfig{Name: "tcp", Proto: "TCP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", l.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("a silent connection outlived the first-message time set")
		}
	}
}
