package guard

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// in6 returns address i of an IPv6 /64.
func in6(prefix string, i uint32) netip.Addr {
	a := netip.MustParseAddr(prefix).As16()
	a[12], a[13], a[14], a[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
	return netip.AddrFrom16(a)
}

// in4 returns address i of 100.64.0.0/10.
func in4(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{100, 64 + byte(i>>16), byte(i >> 8), byte(i)})
}

func from(ip netip.Addr, ua string) *sip.Message {
	m := req("192.0.2.1:5060", ua)
	m.Recv.Src = netip.AddrPortFrom(ip, 5060)
	return m
}

func remembered(g *Guard) int {
	n := 0
	for i := range g.shards {
		s := &g.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

// TestIPv6SenderIsItsPrefix: a host with a /64 (a handset on the IMS APN
// has one) that sends each request from another address of it is limited
// and banned as one sender, and remembered once.
func TestIPv6SenderIsItsPrefix(t *testing.T) {
	g := New(Config{Rate: 50, Burst: 200, Ban: 10 * time.Minute, MaxBan: 24 * time.Hour})
	var bans []string
	g.OnBan = func(ip netip.Addr, _ time.Time, reason string) { bans = append(bans, ip.String()+" "+reason) }
	const n = 200000
	allowed := 0
	for i := uint32(0); i < n; i++ {
		if g.Allow(from(in6("2001:db8:1:2::", i), "")) {
			allowed++
		}
	}
	// The burst, and what the rate adds while it is sent.
	if allowed < 200 || allowed > 210 {
		t.Errorf("%d of %d requests from one /64 allowed, want the burst of 200", allowed, n)
	}
	if len(bans) != 1 || bans[0] != "2001:db8:1:2:: rate" {
		t.Errorf("bans %v, want one of 2001:db8:1:2::", bans)
	}
	if got := remembered(g); got != 1 {
		t.Errorf("%d senders remembered, want 1", got)
	}
	if !g.Banned(in6("2001:db8:1:2::", 0xfffffff0)) {
		t.Error("another address of the /64 is not banned")
	}
	// The /64 next to it is another sender.
	if g.Banned(in6("2001:db8:1:3::", 1)) || !g.Allow(from(in6("2001:db8:1:3::", 1), "")) {
		t.Error("the next /64 was held back")
	}
	// An IPv4 address written as IPv6 is the IPv4 address.
	for g.Allow(req("192.0.2.7:5060", "")) {
	}
	if !g.Banned(netip.MustParseAddr("::ffff:192.0.2.7")) || g.Allow(from(netip.MustParseAddr("::ffff:192.0.2.7"), "")) {
		t.Error("an IPv4-mapped address got around the ban of its IPv4 address")
	}
}

// TestBanFloodIsAnnouncedSparingly: a scanner that sends each request
// from another address is banned at every one, but only the first bans
// are announced (OnBan writes a log line and an event, and tells the other
// nodes of a cluster); one that moves around its /64 is banned once.
func TestBanFloodIsAnnouncedSparingly(t *testing.T) {
	g := New(Config{Rate: 50, Burst: 200, Ban: 10 * time.Minute, MaxBan: 24 * time.Hour, BlockAgents: []string{"friendly-scanner"}})
	announced := 0
	g.OnBan = func(netip.Addr, time.Time, string) { announced++ }
	for i := uint32(0); i < 1000; i++ {
		if g.Allow(from(in6("2001:db8:1:2::", i), "friendly-scanner")) {
			t.Fatal("a scanner got through")
		}
	}
	if announced != 1 {
		t.Errorf("a scanner moving around its /64 was announced %d times, want once", announced)
	}
	announced = 0
	for i := 0; i < 1000; i++ {
		g.Allow(from(in4(i), "friendly-scanner"))
	}
	if announced > announceBurst+10 {
		t.Errorf("1000 bans at once were announced %d times", announced)
	}
	for i := 0; i < 1000; i++ {
		if !g.Banned(in4(i)) {
			t.Fatalf("%v is not banned", in4(i))
		}
	}
}

// TestSendersAreBounded: the guard forgets the senders it heard from least
// recently once it remembers DefaultMaxSources, and a banned sender that
// keeps sending stays banned meanwhile.
func TestSendersAreBounded(t *testing.T) {
	g := New(Config{Rate: 50, Burst: 2, Ban: 10 * time.Minute})
	flooder := netip.MustParseAddr("203.0.113.66")
	for g.Allow(from(flooder, "")) {
	}
	for i := 0; i < 100000; i++ {
		g.Allow(from(in4(i), ""))
		if i%1000 == 0 && g.Allow(from(flooder, "")) {
			t.Fatalf("the flooder got through after %d other senders", i)
		}
	}
	if got := remembered(g); got > 65536 {
		t.Errorf("%d senders remembered", got)
	}
	if !g.Banned(flooder) {
		t.Error("the flooder was forgotten while it was sending")
	}
}

// TestResponsesFromBannedSenders: a banned sender's responses are dropped
// like its requests, and responses are never counted against the rate of
// one that is not banned.
func TestResponsesFromBannedSenders(t *testing.T) {
	g := New(Config{Rate: 10, Burst: 5, Ban: time.Minute})
	resp := func(src string) *sip.Message {
		m := req(src, "")
		m.Method, m.StatusCode = "", 200
		return m
	}
	for g.Allow(req("192.0.2.7:5060", "")) {
	}
	if g.Allow(resp("192.0.2.7:5060")) {
		t.Error("a response from a banned address went on")
	}
	for i := 0; i < 50; i++ {
		if !g.Allow(resp("192.0.2.9:5060")) {
			t.Fatal("a response was counted against the rate")
		}
	}
	if g.Banned(netip.MustParseAddr("192.0.2.9")) || !g.Allow(req("192.0.2.9:5060", "")) {
		t.Error("responses banned their sender")
	}
}
