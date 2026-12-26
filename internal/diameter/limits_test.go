package diameter

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"testing/iotest"
	"time"
)

// TestReadMessageAllocatesAsBytesArrive: a header that announces a 1 MiB
// message, with nothing after it, does not make the reader set aside
// 1 MiB.
func TestReadMessageAllocatesAsBytesArrive(t *testing.T) {
	hdr := []byte{1, 0x10, 0, 0}
	const reads = 64
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range reads {
		if _, err := ReadMessage(bytes.NewReader(hdr)); err == nil {
			t.Fatal("a message cut short after its header was read")
		}
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / reads; per > 2*readChunk {
		t.Fatalf("%d bytes allocated for each header announcing 1 MiB", per)
	}
}

// TestReadMessageInPieces: messages of every size up to MaxMessageSize
// arrive whole however the reads are split, and one cut short is an error.
func TestReadMessageInPieces(t *testing.T) {
	for _, size := range []int{headerLen, readChunk - 4, readChunk, readChunk + 4, 300 << 10, MaxMessageSize} {
		msg := make([]byte, size)
		for i := range msg {
			msg[i] = byte(i * 7)
		}
		msg[0], msg[1], msg[2], msg[3] = 1, byte(size>>16), byte(size>>8), byte(size)
		got, err := ReadMessage(iotest.HalfReader(bytes.NewReader(msg)))
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("size %d: %d bytes, %v", size, len(got), err)
		}
		if _, err := ReadMessage(bytes.NewReader(msg[:size-1])); err == nil {
			t.Fatalf("size %d: a message one byte short was read", size)
		}
	}
	big := []byte{1, 0x10, 0, 1} // one byte over MaxMessageSize
	if _, err := ReadMessage(bytes.NewReader(big)); err == nil {
		t.Fatal("a message over MaxMessageSize was accepted")
	}
}

// closedSoon reports whether the far end closes c within d.
func closedSoon(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

// TestFirstMessageIsSmall: before the capabilities exchange a connection
// may not announce a message larger than a CER needs; it is closed at
// once. After the exchange, large messages are read as before.
func TestFirstMessageIsSmall(t *testing.T) {
	n := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	n.Handle(AppSpec{ID: AppCx, Vendor: Vendor3GPP}, CmdMultimediaAuth, func(_ context.Context, _ *Peer, req *Message) *Message {
		return req.Answer().Result(ResultSuccess)
	})
	addr := listenOn(t, n, "127.0.0.1")
	defer n.Close(t.Context())

	c := dialFrom(t, "127.0.0.1", addr)
	if _, err := c.Write([]byte{1, 0x10, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if !closedSoon(c, time.Second) {
		t.Fatal("a connection that announced a 1 MiB first message was kept open")
	}

	c = dialFrom(t, "127.0.0.1", addr)
	if code, err := capabilities(c, "scscf.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA %d, %v", code, err)
	}
	mar := NewRequest(CmdMultimediaAuth, AppCx)
	mar.HopByHop, mar.EndToEnd = 2, 2
	mar.Add(SessionID.Str("scscf.test;1;1"), OriginHost.Str("scscf.test"), OriginRealm.Str("test"), DestinationRealm.Str("test"),
		CxUserData.Raw(make([]byte, 300<<10)))
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(mar.Encode()); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadMessage(c)
	if err != nil {
		t.Fatal(err)
	}
	if ans, _ := Decode(raw); ans == nil || ans.U32(ResultCode) != ResultSuccess {
		t.Fatalf("answer to a 300 KiB request: %v", ans)
	}
}

// TestInboundConnectionLimits: the listeners keep at most MaxPendingCER
// connections that have not sent a CER, at most 8 of them from one
// address, and at most MaxConnections in all. A connection is counted
// until it closes, and as pending until its CER has been handled.
func TestInboundConnectionLimits(t *testing.T) {
	n := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog(),
		MaxConnections: 10, MaxPendingCER: 9})
	n.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	addr := listenOn(t, n, "127.0.0.1")
	defer n.Close(t.Context())
	open := func(src string) net.Conn {
		t.Helper()
		c := dialFrom(t, src, addr)
		if closedSoon(c, 300*time.Millisecond) {
			t.Fatalf("a connection from %s was refused", src)
		}
		return c
	}
	refused := func(src, why string) {
		t.Helper()
		if !closedSoon(dialFrom(t, src, addr), time.Second) {
			t.Fatalf("a connection from %s was kept open (%s)", src, why)
		}
	}

	var first []net.Conn
	for range maxPendingPerSource {
		first = append(first, open("127.0.0.1"))
	}
	refused("127.0.0.1", "a ninth from one address awaiting CER")
	open("127.0.0.2")
	refused("127.0.0.3", "a tenth awaiting CER")

	if code, err := capabilities(first[0], "scscf.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA %d, %v", code, err)
	}
	open("127.0.0.3")
	refused("127.0.0.4", "an eleventh connection")

	first[1].Close()
	time.Sleep(200 * time.Millisecond)
	open("127.0.0.4")
}
