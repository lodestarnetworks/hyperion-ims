package mrf

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// TestLatchRules: which sources are taken as the party, and when.
func TestLatchRules(t *testing.T) {
	s := &Server{bind: netip.MustParseAddr("127.0.0.1"), adv: netip.MustParseAddr("127.0.0.1")}
	ap := netip.MustParseAddrPort
	t0 := time.Now()
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	type step struct {
		from string
		at   time.Duration
		ok   bool
		to   string // where media goes after it ("" for the SDP's address)
	}
	run := func(name, sdp string, steps []step) {
		t.Helper()
		var l latch
		l.set(s, ap(sdp), t0)
		for i, st := range steps {
			if got := l.take(s, ap(st.from), at(st.at)); got != st.ok {
				t.Errorf("%s, step %d: a packet from %s at %v taken: %v", name, i, st.from, st.at, got)
			}
			want := st.to
			if want == "" {
				want = sdp
			}
			if l.to() != ap(want) {
				t.Errorf("%s, step %d: media goes to %s, want %s", name, i, l.to(), want)
			}
		}
	}
	run("a party sending from its SDP's address", "192.0.2.10:4000", []step{
		{"198.51.100.7:4000", 10 * time.Millisecond, false, ""}, // another address first
		{"192.0.2.10:5000", 10 * time.Millisecond, false, ""},   // the SDP's IP address, another port
		{"192.0.2.10:4000", 20 * time.Millisecond, true, ""},
		{"192.0.2.10:5000", 5 * time.Second, false, ""}, // nothing else is the party now
		{"198.51.100.7:4000", 5 * time.Second, false, ""},
		{"192.0.2.10:4000", 6 * time.Second, true, ""},
	})
	run("a NAT changing the port", "192.0.2.20:4000", []step{
		{"192.0.2.20:6000", 100 * time.Millisecond, false, ""}, // the SDP's port has its chance
		{"192.0.2.20:6000", 1100 * time.Millisecond, true, "192.0.2.20:6000"},
		{"192.0.2.20:7000", 1200 * time.Millisecond, false, "192.0.2.20:6000"}, // the source taken is live
		{"192.0.2.20:7000", 3300 * time.Millisecond, true, "192.0.2.20:7000"},  // quiet for 2 s: the NAT moved
		{"192.0.2.20:4000", 3400 * time.Millisecond, true, ""},                 // the SDP's address wins
		{"192.0.2.20:7000", 9 * time.Second, false, ""},
	})
	run("another address, by default", "10.1.1.1:4000", []step{
		{"203.0.113.5:30000", 2 * time.Second, false, ""},
		{"203.0.113.5:30000", 9 * time.Second, false, ""},
	})
	// A local source for a party elsewhere: the relay sending what one of
	// its parties pointed at this port.
	run("this host's address for a party elsewhere", "192.0.2.30:4000", []step{
		{"127.0.0.1:4000", 2 * time.Second, false, ""},
	})
	SetRelayAddresses([]netip.Addr{netip.MustParseAddr("203.0.113.50")})
	defer SetRelayAddresses(nil)
	// The relay advertises its NAT's address and sends from its own.
	run("the relay behind NAT", "203.0.113.50:4000", []step{
		{"127.0.0.1:4000", 10 * time.Millisecond, true, "127.0.0.1:4000"},
		{"127.0.0.1:4002", 5 * time.Second, false, "127.0.0.1:4000"},
		{"198.51.100.7:4000", 5 * time.Second, false, "127.0.0.1:4000"},
	})
	// Another port of this deployment's addresses is another call's leg
	// or another process: never the party, however long it waits.
	run("another port of this deployment's addresses", "203.0.113.50:4000", []step{
		{"127.0.0.1:4002", 2 * time.Second, false, ""},
		{"203.0.113.50:4002", 3 * time.Second, false, ""},
		{"127.0.0.1:4000", 4 * time.Second, true, "127.0.0.1:4000"},
		{"127.0.0.1:4002", 9 * time.Second, false, "127.0.0.1:4000"},
	})
	SetNATLatch(true)
	defer SetNATLatch(false)
	run("another address, with nat_latch", "10.1.1.1:4000", []step{
		{"203.0.113.5:30000", 500 * time.Millisecond, false, ""}, // the SDP's address has its chance
		{"203.0.113.5:30000", 1500 * time.Millisecond, true, "203.0.113.5:30000"},
		{"203.0.113.9:30000", 1600 * time.Millisecond, false, "203.0.113.5:30000"}, // the source taken is live
		{"10.1.1.1:5000", 1700 * time.Millisecond, true, "10.1.1.1:5000"},          // the SDP's IP address wins
		{"203.0.113.5:30000", 9 * time.Second, false, "10.1.1.1:5000"},             // and then no other address
	})
	run("another address, with nat_latch, after the SDP's", "10.1.1.2:4000", []step{
		{"10.1.1.2:4000", 10 * time.Millisecond, true, ""},
		{"203.0.113.5:30000", 9 * time.Second, false, ""},
	})
	var none latch
	if none.take(s, ap("192.0.2.10:4000"), t0) || none.related(s, netip.MustParseAddr("192.0.2.10")) {
		t.Error("a packet was the party's before its SDP")
	}
	var l latch
	l.set(s, ap("192.0.2.10:4000"), t0)
	if !l.related(s, netip.MustParseAddr("192.0.2.10")) || l.related(s, netip.MustParseAddr("198.51.100.7")) {
		t.Error("RTCP before the party's media: only from its SDP's address")
	}
	l.set(s, ap("192.0.2.20:4000"), t0)
	l.take(s, ap("192.0.2.20:6000"), at(2*time.Second))
	if !l.related(s, netip.MustParseAddr("192.0.2.20")) || l.related(s, netip.MustParseAddr("198.51.100.7")) {
		t.Error("RTCP after the party's media: only from where it comes from")
	}
}

// TestEndpointIgnoresOtherSources: a packet sent first to an endpoint's
// port, before the party's, used to take the stream: the MRF's audio went
// to the sender, and its digits were taken as the party's (voicemail
// commands) before and after.
func TestEndpointIgnoresOtherSources(t *testing.T) {
	s, err := NewServer("127.0.0.1", "", 45720, 45739)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCodecs([]string{"PCMA"})
	e, err := s.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	listen := func(a string) *net.UDPConn {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(a)))
		if err != nil {
			t.Skipf("%s: %v", a, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	party := listen("127.0.0.1:45786")
	samePort := listen("127.0.0.1:45788")
	elsewhere := listen("127.0.0.3:45786")
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(e.Port()))
	seq := uint16(0)
	rtp := func(c *net.UDPConn, pt byte, ts uint32, payload []byte) {
		seq++
		p := []byte{0x80, pt, byte(seq >> 8), byte(seq), byte(ts >> 24), byte(ts >> 16), byte(ts >> 8), byte(ts), 1, 2, 3, 4}
		if _, err := c.WriteToUDPAddrPort(append(p, payload...), to); err != nil {
			t.Fatal(err)
		}
	}
	digit := func(c *net.UDPConn, ev byte, ts uint32) {
		rtp(c, 101, ts, []byte{ev, 0x8a, 0, 160})
	}
	// Nothing is the party's before its SDP.
	digit(elsewhere, 1, 100)
	time.Sleep(30 * time.Millisecond)
	offer := "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" +
		"m=audio 45786 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
	if _, err := e.Answer([]byte(offer)); err != nil {
		t.Fatal(err)
	}
	// Others first: the same address from another port, and another
	// address.
	digit(samePort, 2, 200)
	digit(elsewhere, 3, 300)
	time.Sleep(30 * time.Millisecond)
	if rx, _ := e.Packets(); rx != 0 || e.Remote() != netip.MustParseAddrPort("127.0.0.1:45786") {
		t.Fatalf("before the party sent: %d packets taken, media to %s", rx, e.Remote())
	}
	rtp(party, 8, 160, make([]byte, 160))
	digit(party, 4, 400)
	time.Sleep(30 * time.Millisecond)
	// Others again, after the party.
	digit(samePort, 5, 500)
	digit(elsewhere, 6, 600)
	time.Sleep(30 * time.Millisecond)
	var got []rune
	for len(got) < 5 {
		select {
		case d := <-e.Digits():
			got = append(got, d)
			continue
		case <-time.After(200 * time.Millisecond):
		}
		break
	}
	if string(got) != "4" {
		t.Fatalf("digits %q, want only the party's 4", string(got))
	}
	// The MRF's audio goes to the party only.
	party.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := party.Read(make([]byte, 1500)); err != nil {
		t.Fatalf("the party got no audio: %v", err)
	}
	for _, c := range []*net.UDPConn{samePort, elsewhere} {
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := c.Read(make([]byte, 1500)); err == nil {
			t.Fatalf("%s got %d bytes of the party's audio", c.LocalAddr(), n)
		}
	}
}

// TestPortsAreRandom: an endpoint's ports cannot be told from those of
// the endpoints before it.
func TestPortsAreRandom(t *testing.T) {
	s, err := NewServer("127.0.0.1", "", 45740, 45779)
	if err != nil {
		t.Fatal(err)
	}
	var ports []int
	for range 8 {
		rtp, rtcp, p, err := s.alloc()
		if err != nil {
			t.Fatal(err)
		}
		rtp.Close()
		rtcp.Close()
		ports = append(ports, p)
	}
	inOrder := true
	for i := 1; i < len(ports); i++ {
		inOrder = inOrder && ports[i] == ports[i-1]+2
	}
	if inOrder {
		t.Fatalf("ports in order: %v", ports)
	}
	for _, p := range ports {
		s.release(p)
	}
	if s.FreePorts() != 20 {
		t.Fatalf("%d free ports, want 20", s.FreePorts())
	}
}

// TestEndpointPace: an endpoint decodes what plays in real time (after a
// burst), however fast the party's packets come.
func TestEndpointPace(t *testing.T) {
	s, err := NewServer("127.0.0.1", "", 45720, 45739)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCodecs([]string{"PCMA"})
	e, err := s.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	party, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:45784")))
	if err != nil {
		t.Fatal(err)
	}
	defer party.Close()
	offer := "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" +
		"m=audio 45784 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"
	if _, err := e.Answer([]byte(offer)); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	samples := 0
	e.SetSink(func(pcm []int16) {
		mu.Lock()
		samples += len(pcm)
		mu.Unlock()
	})
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(e.Port()))
	start := time.Now()
	for i := range 300 {
		p := make([]byte, 12+1400) // 175 ms each
		p[0], p[1], p[2], p[3] = 0x80, 8, byte(i>>8), byte(i)
		if _, err := party.WriteToUDPAddrPort(p, to); err != nil {
			t.Fatal(err)
		}
		if i%50 == 49 {
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	got := time.Duration(samples) * time.Second / 8000
	mu.Unlock()
	if limit := 2*time.Second + time.Since(start)*5/4 + 175*time.Millisecond; got > limit || got == 0 {
		t.Fatalf("decoded %v of 52 s sent in %v (at most %v)", got, time.Since(start), limit)
	}
}

// TestHostAddressesNeverWait: looking up a packet's source among this
// host's addresses, which endpoints do under their lock, never reads them
// on the caller's goroutine: an address not known yet has them read in
// the background, and counts once they have been. An SDP's address has
// them read at once.
func TestHostAddressesNeverWait(t *testing.T) {
	var h hostAddrs
	lo := netip.MustParseAddr("127.0.0.1")
	if h.has(lo, false) {
		t.Fatal("an address known before any were read")
	}
	deadline := time.Now().Add(3 * time.Second)
	for !h.has(lo, false) {
		if time.Now().After(deadline) {
			t.Fatal("the addresses were never read")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.has(netip.MustParseAddr("192.0.2.1"), false) {
		t.Fatal("an address that is not this host's")
	}
	var fresh hostAddrs
	if !fresh.has(lo, true) {
		t.Fatal("an SDP's address of this host's was not found")
	}
}

// TestRawStreamWithoutAddress: a T.38 SDP that gives no address to send to
// (none, or 0.0.0.0) leaves the party where its audio is: its UDPTL is
// taken from there and sent there, and nobody else's is. A re-offer that
// gives none keeps it. The stream used to take nothing at all.
func TestRawStreamWithoutAddress(t *testing.T) {
	s, err := NewServer("127.0.0.1", "", 45800, 45819)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCodecs([]string{"PCMA"})
	listen := func(a string) *net.UDPConn {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(a)))
		if err != nil {
			t.Skipf("%s: %v", a, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	party := listen("127.0.0.1:0")
	stranger := listen("127.0.0.3:0")
	for _, remote := range []netip.AddrPort{{}, netip.MustParseAddrPort("0.0.0.0:45900")} {
		e, err := s.NewEndpoint()
		if err != nil {
			t.Fatal(err)
		}
		to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(e.Port()))
		offer := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
			"m=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n", party.LocalAddr().(*net.UDPAddr).Port)
		if _, err := e.Answer([]byte(offer)); err != nil {
			t.Fatal(err)
		}
		rtp := append([]byte{0x80, 8, 0, 1, 0, 0, 0, 160, 1, 2, 3, 4}, make([]byte, 160)...)
		if _, err := party.WriteToUDPAddrPort(rtp, to); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
		got := make(chan []byte, 8)
		e.SetRaw(remote, func(p []byte) { got <- append([]byte(nil), p...) })
		e.SetRawRemote(netip.AddrPort{}) // a re-offer with no address
		udptl := []byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x00}
		if _, err := stranger.WriteToUDPAddrPort(udptl, to); err != nil {
			t.Fatal(err)
		}
		if _, err := party.WriteToUDPAddrPort(udptl, to); err != nil {
			t.Fatal(err)
		}
		select {
		case p := <-got:
			if string(p) != string(udptl) {
				t.Fatalf("raw packet % x", p)
			}
		case <-time.After(time.Second):
			t.Fatalf("remote %v: the party's UDPTL was not taken", remote)
		}
		select {
		case p := <-got:
			t.Fatalf("remote %v: a second packet % x was taken", remote, p)
		case <-time.After(100 * time.Millisecond):
		}
		e.SendRaw([]byte{0x00, 0x02, 0x01, 0x00, 0x00, 0x00})
		_ = party.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1500)
		for {
			// Audio sent before the switch may still be queued.
			n, err := party.Read(buf)
			if err != nil {
				t.Fatalf("remote %v: the party got no UDPTL: %v", remote, err)
			}
			if n == 6 && buf[1] == 0x02 {
				break
			}
		}
		e.Close()
	}
}
