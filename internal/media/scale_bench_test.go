package media

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// BenchmarkRelayRTP measures the steady-state UDP path, including both
// endpoints. Send a small burst and drain it every iteration to bound queues.
func BenchmarkRelayRTP(b *testing.B) {
	addr := netip.MustParseAddr("127.0.0.1")
	r, err := NewRelay([]Interface{{Bind: addr}}, 20000, 20999, time.Minute, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	endpoint := func() (*net.UDPConn, []byte) {
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { c.Close() })
		return c, []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", c.LocalAddr().(*net.UDPAddr).Port))
	}
	caller, first := endpoint()
	callee, second := endpoint()
	d := SDP{Key: "bench", FromCaller: true, Body: first}
	if _, err = r.Offer(b.Context(), d); err != nil {
		b.Fatal(err)
	}
	defer r.Delete(context.Background(), d.Key)
	d.Body, d.FromCaller = second, false
	answer, err := r.Answer(b.Context(), d)
	if err != nil {
		b.Fatal(err)
	}
	offer, err := sdp.Parse(answer)
	if err != nil {
		b.Fatal(err)
	}
	dst := netip.AddrPortFrom(addr, uint16(offer.Media[0].Port))
	packet := make([]byte, 172)
	packet[0] = 0x80
	recv := make([]byte, 2048)
	const burst = 16
	sequence := uint32(0)
	transfer := func() {
		if err := callee.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			b.Fatal(err)
		}
		for range burst {
			sequence++
			binary.BigEndian.PutUint16(packet[2:], uint16(sequence))
			binary.BigEndian.PutUint32(packet[4:], sequence*160)
			if _, err := caller.WriteToUDPAddrPort(packet, dst); err != nil {
				b.Fatal(err)
			}
		}
		for range burst {
			if n, _, err := callee.ReadFromUDPAddrPort(recv); err != nil || n != len(packet) {
				b.Fatalf("read %d: %v", n, err)
			}
		}
	}
	transfer()
	b.ReportAllocs()
	b.SetBytes(burst * int64(len(packet)))
	for b.Loop() {
		transfer()
	}
	b.ReportMetric(float64(b.N)*burst/b.Elapsed().Seconds(), "packets/s")
}

// BenchmarkRelayIdle10K covers the watchdog pass over active streams. No
// sockets are needed: the timestamps are what the pumps would have recorded.
func BenchmarkRelayIdle10K(b *testing.B) {
	r := capacityRelay(b)
	now := time.Now()
	for i := range 10000 {
		k := strconv.Itoa(i)
		s := &session{relay: r, key: k, created: now.Add(-time.Duration(i) * time.Second)}
		st := &stream{sess: s}
		st.fromA.last.Store(now.UnixNano())
		s.streams = []*stream{st}
		r.sessions[k] = s
	}
	b.ReportAllocs()
	for b.Loop() {
		if len(r.Idle(now, nil)) != 0 {
			b.Fatal("active media marked idle")
		}
	}
}
