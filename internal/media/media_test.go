package media

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// party is a handset's media socket.
type party struct {
	t         *testing.T
	conn      *net.UDPConn
	ssrc      uint32
	seq       uint16
	ts        uint32
	rtcpParty *party
}

func newParty(t *testing.T, ip string, ssrc uint32) *party {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &party{t: t, conn: c, ssrc: ssrc, seq: 1000, ts: 5000}
}

func (p *party) port() int { return int(p.conn.LocalAddr().(*net.UDPAddr).Port) }

func (p *party) sdp(dir string) []byte {
	ip := p.conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	fam := "IP4"
	if ip.Is6() {
		fam = "IP6"
	}
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN %s %s\r\ns=-\r\nc=IN %s %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\n"+
		"a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=candidate:1 1 UDP 2130706431 %s %d typ host\r\n"+
		"a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef01234567\r\na=%s\r\n", fam, ip, fam, ip, p.port(), ip, p.port(), dir))
}

// send writes one 20 ms PCMU packet (skip leaves a sequence gap).
func (p *party) send(to netip.AddrPort, skip bool) {
	p.t.Helper()
	if skip {
		p.seq++
		p.ts += 160
	}
	pkt := make([]byte, 12+160)
	pkt[0] = 0x80
	binary.BigEndian.PutUint16(pkt[2:], p.seq)
	binary.BigEndian.PutUint32(pkt[4:], p.ts)
	binary.BigEndian.PutUint32(pkt[8:], p.ssrc)
	p.seq++
	p.ts += 160
	if _, err := p.conn.WriteToUDPAddrPort(pkt, to); err != nil {
		p.t.Fatal(err)
	}
}

// recv waits for one RTP packet and returns its SSRC and sender.
func (p *party) recv() (uint32, netip.AddrPort, bool) {
	buf := make([]byte, 2048)
	_ = p.conn.SetReadDeadline(time.Now().Add(time.Second))
	n, from, err := p.conn.ReadFromUDPAddrPort(buf)
	if err != nil || n < 12 {
		return 0, netip.AddrPort{}, false
	}
	return binary.BigEndian.Uint32(buf[8:12]), from, true
}

// target is where an SDP says to send media.
func target(t *testing.T, body []byte) netip.AddrPort {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		t.Fatalf("bad SDP: %v\n%s", err, body)
	}
	a, ok := s.Addr(s.Media[0])
	if !ok {
		t.Fatalf("no address in SDP\n%s", body)
	}
	return netip.AddrPortFrom(a, uint16(s.Media[0].Port))
}

func relay(t *testing.T, ifaces ...Interface) *Relay {
	t.Helper()
	if len(ifaces) == 0 {
		ifaces = []Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}
	}
	r, err := NewRelay(ifaces, 41000, 41999, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, session := range r.Sessions() {
			if _, err := r.Delete(context.Background(), session.Key); err != nil {
				t.Errorf("clean up media session %q: %v", session.Key, err)
			}
		}
	})
	return r
}

// exchange sends n packets each way and checks they arrive from the relay.
func exchange(t *testing.T, caller, callee *party, toCallee, toCaller netip.AddrPort, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		caller.send(toCallee, i == 3) // one packet lost on the way
		if ssrc, _, ok := callee.recv(); !ok || ssrc != caller.ssrc {
			t.Fatalf("packet %d from the caller did not reach the callee", i)
		}
		callee.send(toCaller, false)
		if ssrc, _, ok := caller.recv(); !ok || ssrc != callee.ssrc {
			t.Fatalf("packet %d from the callee did not reach the caller", i)
		}
	}
}

func TestRelayOfferAnswerStatsAndRelease(t *testing.T) {
	r := relay(t)
	free := r.FreePorts()
	ctx := context.Background()
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	offer, err := r.Offer(ctx, SDP{Key: "k1", CallID: "c1", FromCaller: true, Body: caller.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(offer), "candidate") || strings.Contains(string(offer), "ice-ufrag") {
		t.Fatalf("ICE attributes must be removed:\n%s", offer)
	}
	answer, err := r.Answer(ctx, SDP{Key: "k1", CallID: "c1", FromCaller: false, Body: callee.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	toCallee, toCaller := target(t, offer), target(t, answer)
	if toCallee == toCaller || toCallee.Port() == uint16(callee.port()) {
		t.Fatalf("each party must send to its own relay port: %v %v", toCallee, toCaller)
	}
	exchange(t, caller, callee, toCaller, toCallee, 20)
	stats, err := r.Delete(ctx, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if stats.FromCaller.Packets != 20 || stats.FromCallee.Packets != 20 || stats.FromCaller.Lost != 1 || stats.FromCallee.Lost != 0 {
		t.Fatalf("stats %+v", stats)
	}
	if stats.FromCaller.JitterMs > 20 {
		t.Errorf("jitter of an even stream on loopback: %.1f ms", stats.FromCaller.JitterMs)
	}
	if stats.OneWay() != "" {
		t.Errorf("two-way call reported as one-way: %q", stats.OneWay())
	}
	if r.FreePorts() != free {
		t.Fatalf("ports not released: %d free, want %d", r.FreePorts(), free)
	}
}

// TestRelayCalleeReofferMovesAndHolds: the callee sends a re-INVITE from a
// new address putting the call on hold; media must follow it.
func TestRelayCalleeReofferMovesAndHolds(t *testing.T) {
	r := relay(t)
	ctx := context.Background()
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	offer, _ := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: caller.sdp("sendrecv")})
	answer, _ := r.Answer(ctx, SDP{Key: "k", FromCaller: false, Body: callee.sdp("sendrecv")})
	exchange(t, caller, callee, target(t, answer), target(t, offer), 3)

	moved := newParty(t, "127.0.0.1", 0xC) // the callee after a handover
	reoffer, err := r.Offer(ctx, SDP{Key: "k", FromCaller: false, Body: moved.sdp("sendonly")})
	if err != nil {
		t.Fatal(err)
	}
	if target(t, reoffer) != target(t, answer) {
		t.Fatalf("the caller keeps sending to the same relay port: %v then %v", target(t, answer), target(t, reoffer))
	}
	if _, err := r.Answer(ctx, SDP{Key: "k", FromCaller: true, Body: caller.sdp("recvonly")}); err != nil {
		t.Fatal(err)
	}
	if s := r.Sessions(); len(s) != 1 || !s[0].Held {
		t.Fatalf("the call must show as held: %+v", s)
	}
	caller.send(target(t, reoffer), false)
	if ssrc, _, ok := moved.recv(); !ok || ssrc != caller.ssrc {
		t.Fatal("media did not follow the callee to its new address")
	}
	moved.send(target(t, offer), false)
	if ssrc, _, ok := caller.recv(); !ok || ssrc != moved.ssrc {
		t.Fatal("media from the callee's new address did not reach the caller")
	}
	_, _ = r.Delete(ctx, "k")
}

// TestRelayTwoLegsOneCallID: both legs of an on-net call through one
// P-CSCF share the Call-ID and are anchored twice on the same relay.
func TestRelayTwoLegsOneCallID(t *testing.T) {
	r := relay(t)
	ctx := context.Background()
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	o1, _ := r.Offer(ctx, SDP{Key: "pcscf|c|orig", CallID: "c", FromCaller: true, Body: caller.sdp("sendrecv")})
	o2, _ := r.Offer(ctx, SDP{Key: "pcscf|c|term", CallID: "c", FromCaller: true, Body: o1})
	a2, _ := r.Answer(ctx, SDP{Key: "pcscf|c|term", CallID: "c", FromCaller: false, Body: callee.sdp("sendrecv")})
	a1, _ := r.Answer(ctx, SDP{Key: "pcscf|c|orig", CallID: "c", FromCaller: false, Body: a2})
	exchange(t, caller, callee, target(t, a1), target(t, o2), 5)
	if len(r.Sessions()) != 2 {
		t.Fatalf("two anchorings expected, have %d", len(r.Sessions()))
	}
	for _, k := range []string{"pcscf|c|orig", "pcscf|c|term"} {
		if st, _ := r.Delete(ctx, k); st.FromCaller.Packets != 5 || st.FromCallee.Packets != 5 {
			t.Fatalf("%s: %+v", k, st)
		}
	}
}

// TestRelayBridgesIPv6AndIPv4: handsets on IPv6 ("access"), the other side
// on IPv4 (default interface).
func TestRelayBridgesIPv6AndIPv4(t *testing.T) {
	if c, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}); err != nil {
		t.Skip("no IPv6 loopback")
	} else {
		c.Close()
	}
	r := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.1")}, Interface{Name: "access", Bind: netip.MustParseAddr("::1")})
	ctx := context.Background()
	caller, callee := newParty(t, "::1", 0xA), newParty(t, "127.0.0.1", 0xB)
	offer, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, CallerIface: "access", Body: caller.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.Answer(ctx, SDP{Key: "k", FromCaller: false, Body: callee.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(offer), "c=IN IP4 127.0.0.1") || !strings.Contains(string(answer), "c=IN IP6 ::1") {
		t.Fatalf("each party must see the relay in its own family:\n%s\n%s", offer, answer)
	}
	exchange(t, caller, callee, target(t, answer), target(t, offer), 3)
	_, _ = r.Delete(ctx, "k")
}

func TestRelayIdle(t *testing.T) {
	r := relay(t)
	r.SetTimeouts(50*time.Millisecond, time.Hour)
	ctx := context.Background()
	caller := newParty(t, "127.0.0.1", 0xA)
	if _, err := r.Offer(ctx, SDP{Key: "quiet", FromCaller: true, Body: caller.sdp("sendrecv")}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if q := r.Idle(time.Now(), nil); len(q) != 1 || q[0].Key != "quiet" {
		t.Fatalf("a silent anchoring must be reported: %+v", q)
	}
	if q := r.Idle(time.Now(), func(string) time.Time { return time.Now() }); len(q) != 0 {
		t.Fatalf("the silence is counted from the answer: %+v", q)
	}
	_, _ = r.Delete(ctx, "quiet")
}
