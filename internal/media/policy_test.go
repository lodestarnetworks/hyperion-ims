package media

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// quiet reports whether nothing reaches a party for a while.
func quiet(p *party, d time.Duration) bool {
	buf := make([]byte, 2048)
	_ = p.conn.SetReadDeadline(time.Now().Add(d))
	_, _, err := p.conn.ReadFromUDPAddrPort(buf)
	return err != nil
}

func sourceDrops(r *Relay) uint64 {
	var n uint64
	for _, p := range r.Traffic() {
		n += p.SourceDrops
	}
	return n
}

// setUp sets up a call between two parties through the relay and returns
// where each sends to reach the other.
func setUp(t *testing.T, r *Relay, key string, caller, callee []byte) (toCallee, toCaller netip.AddrPort) {
	t.Helper()
	ctx := context.Background()
	offer, err := r.Offer(ctx, SDP{Key: key, FromCaller: true, Body: caller})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.Answer(ctx, SDP{Key: key, FromCaller: false, Body: callee})
	if err != nil {
		t.Fatal(err)
	}
	return target(t, answer), target(t, offer)
}

// RTP Bleed: packets reaching a call's relay ports before its parties
// speak, from somewhere their SDP does not name, must neither be relayed
// nor take the parties' media.
func TestRelayTakesMediaOnlyFromTheParties(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	stranger := newParty(t, "127.0.0.2", 0xE)
	toCallee, toCaller := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	for range 3 {
		stranger.send(toCallee, false)
		stranger.send(toCaller, false)
	}
	if !quiet(callee, 200*time.Millisecond) || !quiet(caller, 200*time.Millisecond) {
		t.Fatal("a stranger's packets were relayed to a party")
	}
	exchange(t, caller, callee, toCallee, toCaller, 3)
	if !quiet(stranger, 200*time.Millisecond) {
		t.Fatal("the stranger received the call's media")
	}
	if n := sourceDrops(r); n < 6 {
		t.Fatalf("%d packets counted as from the wrong source, want 6", n)
	}
}

// A party sending from another port of the address its SDP gives
// (symmetric RTP, RFC 4961, or a phone that sends from another socket) is
// learnt there.
func TestRelayLearnsPartyFromAnotherPort(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	toCallee, toCaller := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	sender := newParty(t, "127.0.0.1", 0xA)
	sender.send(toCallee, false)
	if ssrc, _, ok := callee.recv(); !ok || ssrc != 0xA {
		t.Fatal("the caller's packets from another port were not relayed")
	}
	callee.send(toCaller, false)
	if ssrc, _, ok := sender.recv(); !ok || ssrc != 0xB {
		t.Fatal("the callee's packets did not go where the caller sends from")
	}
}

// LearnAny is the explicit opt-out: the first packet teaches the relay
// where a party is, wherever it comes from.
func TestRelayLearnAnyTakesFirstSource(t *testing.T) {
	r := relay(t)
	r.SetPolicy(Policy{Learn: LearnAny})
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	elsewhere := newParty(t, "127.0.0.2", 0xA)
	toCallee, toCaller := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	elsewhere.send(toCallee, false)
	if ssrc, _, ok := callee.recv(); !ok || ssrc != 0xA {
		t.Fatal("learn any: a party sending from elsewhere was not learnt")
	}
	callee.send(toCaller, false)
	if _, _, ok := elsewhere.recv(); !ok {
		t.Fatal("learn any: the media did not go where the party was learnt")
	}
}

// sdpAt is a party's offer or answer giving another address than the one
// it sends from (a phone behind NAT writes its private address).
func sdpAt(ip netip.Addr, port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n"+
		"a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n", ip, ip, port))
}

// LearnNAT learns a party whose SDP gives a private address while the
// relay faces it on a public one, from wherever it sends; a party whose
// SDP gives a public address is still taken only from there.
func TestRelayLearnNAT(t *testing.T) {
	for _, mode := range []string{LearnSDP, LearnNAT} {
		t.Run(mode, func(t *testing.T) {
			r := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.1"), Advertise: netip.MustParseAddr("203.0.113.10")})
			r.SetPolicy(Policy{Learn: mode})
			natted, public := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
			toPublic, toNatted := setUp(t, r, "k", sdpAt(netip.MustParseAddr("192.168.1.20"), natted.port()),
				sdpAt(netip.MustParseAddr("198.51.100.20"), public.port()))
			// The relay advertises its public address; the test reaches it
			// on loopback.
			lo := netip.MustParseAddr("127.0.0.1")
			natted.send(netip.AddrPortFrom(lo, toPublic.Port()), false)
			public.send(netip.AddrPortFrom(lo, toNatted.Port()), false)
			r.mu.Lock()
			st := r.sessions["k"].streams[0]
			r.mu.Unlock()
			drops := uint64(2)
			if mode == LearnNAT {
				drops = 1
			}
			deadline := time.Now().Add(2 * time.Second)
			for sourceDrops(r) < drops && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			got, nattedLearnt := st.a[0].latched()
			if nattedLearnt != (mode == LearnNAT) || nattedLearnt && got.Port() != uint16(natted.port()) {
				t.Fatalf("%s: party behind NAT learnt %v at %v", mode, nattedLearnt, got)
			}
			if _, ok := st.b[0].latched(); ok {
				t.Fatalf("%s: a party with a public address was learnt from elsewhere", mode)
			}
		})
	}
}

// Ports are handed out unpredictably, and one just given back is not
// handed out again at once.
func TestAllocPairUnpredictable(t *testing.T) {
	r := relay(t)
	f := r.iface("")
	var ports []int
	for range 8 {
		p, err := r.allocPair(f)
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, p[0].port)
		p[0].conn.Close()
		p[1].conn.Close()
		r.release(p[0].pool, p[0].port)
	}
	if slices.IsSorted(ports) {
		t.Fatalf("ports handed out in order: %v", ports)
	}
	for i := 1; i < len(ports); i++ {
		if ports[i] == ports[i-1] {
			t.Fatalf("port %d handed out again at once: %v", ports[i], ports)
		}
	}
}

func TestDestinationAndSource(t *testing.T) {
	r := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.1"), Advertise: netip.MustParseAddr("198.51.100.7")},
		Interface{Name: "pub", Bind: netip.MustParseAddr("198.51.100.8")})
	r.SetPolicy(Policy{Local: []PortRange{{Addr: netip.MustParseAddr("198.51.100.7"), Min: 40000, Max: 40999}},
		Deny: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("::ffff:10.30.0.0/112")}})
	lo, pub := r.iface(""), r.iface("pub")
	for _, c := range []struct {
		f         Interface
		ap        string
		ok, exact bool
	}{
		{pub, "192.0.2.10:4000", true, false},
		{pub, "[2001:db8::1]:4000", true, false},
		{pub, "[::ffff:192.0.2.10]:4000", true, false},
		{pub, "192.0.2.10:1023", false, false}, // well-known ports
		{pub, "192.0.2.10:0", false, false},
		{pub, "127.0.0.1:4000", false, false}, // loopback, from a relay that does not face it
		{lo, "127.0.0.1:4000", true, false},   // a lab on one host
		{pub, "[::1]:4000", false, false},
		{pub, "[::ffff:127.0.0.1]:4000", false, false},
		{pub, "0.0.0.0:4000", false, false},
		{pub, "0.1.2.3:4000", false, false},
		{pub, "169.254.169.254:4000", false, false}, // link-local: cloud metadata
		{pub, "[fe80::1]:4000", false, false},
		{pub, "224.0.0.1:4000", false, false},
		{pub, "[ff02::1]:4000", false, false},
		{pub, "255.255.255.255:4000", false, false},
		{pub, "240.0.0.1:4000", false, false},
		{pub, "10.20.1.1:4000", false, false}, // denied
		{pub, "10.30.0.5:4000", false, false},
		{pub, "198.51.100.7:41002", true, true}, // the relay's own legs
		{pub, "198.51.100.8:41999", true, true},
		{pub, "198.51.100.7:40500", true, true}, // the node's other media
		{pub, "198.51.100.8:40500", false, false},
		{pub, "198.51.100.7:5060", false, false}, // the node's other services
		{pub, "198.51.100.8:22000", false, false},
		// IPv6 addresses that lead to IPv4 ones.
		{pub, "[64:ff9b::c000:20a]:4000", true, false},   // NAT64 of 192.0.2.10
		{pub, "[64:ff9b::7f00:1]:4000", false, false},    // of loopback
		{pub, "[64:ff9b::a00:5]:4000", false, false},     // of a private address
		{pub, "[64:ff9b::c633:6407]:4000", false, false}, // of this node
		{pub, "[2002:a14:101::1]:4000", false, false},    // 6to4 of a denied network
		{pub, "[::a00:5]:4000", false, false},
		{pub, "[::ffff:0:7f00:1]:4000", false, false},
	} {
		exact, ok := r.destination(c.f, netip.MustParseAddrPort(c.ap))
		if ok != c.ok || exact != c.exact {
			t.Errorf("%s from %q: ok %v exact %v, want %v %v", c.ap, c.f.Name, ok, exact, c.ok, c.exact)
		}
	}
	// A refused address is neither sent to nor taken packets from.
	l := &leg{}
	r.setPeer(pub, l, netip.MustParseAddr("198.51.100.7"), 5060, netip.Addr{})
	if l.peer.Load() != nil || r.admits(pub, l, netip.MustParseAddrPort("198.51.100.7:5060")) {
		t.Fatal("a refused address is used")
	}
	// An RTCP port past the last one is no port.
	r.setPeer(pub, l, netip.MustParseAddr("192.0.2.10"), 65536, netip.Addr{})
	if l.peer.Load() != nil {
		t.Fatalf("RTCP port 65536 became %v", l.peer.Load())
	}
	// The node's own media is taken only from exactly its port.
	r.setPeer(pub, l, netip.MustParseAddr("198.51.100.7"), 41002, netip.Addr{})
	for src, want := range map[string]bool{"198.51.100.7:41002": true, "198.51.100.8:41002": true, "198.51.100.7:49160": false, "192.0.2.10:41002": false} {
		if got := r.admits(pub, l, netip.MustParseAddrPort(src)); got != want {
			t.Errorf("own media from %s: admitted %v, want %v", src, got, want)
		}
	}
	// A party elsewhere is taken from any port of its address.
	r.setPeer(pub, l, netip.MustParseAddr("192.0.2.10"), 4000, netip.Addr{})
	for src, want := range map[string]bool{"192.0.2.10:4000": true, "192.0.2.10:4002": true, "192.0.2.11:4000": false} {
		if got := r.admits(pub, l, netip.MustParseAddrPort(src)); got != want {
			t.Errorf("party from %s: admitted %v, want %v", src, got, want)
		}
	}
}

// A phone behind NAT gives a private address in its SDP and sends from
// its NAT's, the one it signals from: the relay takes its media from
// there, and still not from anyone else.
func TestRelayLearnsFromSignallingAddress(t *testing.T) {
	r := relay(t)
	ctx := context.Background()
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	stranger := newParty(t, "127.0.0.2", 0xC)
	offer, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: sdpAt(netip.MustParseAddr("192.168.1.20"), caller.port()),
		Signal: netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.Answer(ctx, SDP{Key: "k", Body: callee.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	toCallee, toCaller := target(t, answer), target(t, offer)
	stranger.send(toCallee, false)
	if !quiet(callee, 300*time.Millisecond) {
		t.Fatal("a stranger's packet was relayed")
	}
	caller.send(toCallee, false)
	if ssrc, _, ok := callee.recv(); !ok || ssrc != 0xA {
		t.Fatal("the phone's media from its signalling address was not relayed")
	}
	callee.send(toCaller, false)
	if ssrc, _, ok := caller.recv(); !ok || ssrc != 0xB {
		t.Fatal("the phone behind NAT gets no media")
	}
}
