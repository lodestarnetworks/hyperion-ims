package guard

import (
	"net/netip"
	"testing"
	"time"
)

// TestIPv6PrefixSetting: how much of an IPv6 address names a sender is
// configurable, 128 counting every address apart.
func TestIPv6PrefixSetting(t *testing.T) {
	apart := New(Config{Rate: 1, Burst: 1, Ban: time.Minute, IPv6Prefix: 128})
	for i := uint32(0); i < 1000; i++ {
		if !apart.Allow(from(in6("2001:db8:1:2::", i), "")) {
			t.Fatalf("address %d of a /64 was limited with IPv6Prefix 128", i)
		}
	}
	wide := New(Config{Rate: 1, Burst: 1, Ban: time.Minute, IPv6Prefix: 56})
	if !wide.Allow(from(netip.MustParseAddr("2001:db8:1:200::1"), "")) || wide.Allow(from(netip.MustParseAddr("2001:db8:1:2ff::1"), "")) {
		t.Fatal("two /64s of one /56 were not one sender with IPv6Prefix 56")
	}
	for _, bits := range []int{0, -1, 129} {
		g := New(Config{IPv6Prefix: bits})
		if got := g.Sender(in6("2001:db8:1:2::", 7)); got != netip.MustParsePrefix("2001:db8:1:2::/64") {
			t.Errorf("IPv6Prefix %d: sender %v, want the /64", bits, got)
		}
	}
	g := New(Config{})
	if got := g.Sender(netip.MustParseAddr("::ffff:192.0.2.7")); got != netip.MustParsePrefix("192.0.2.7/32") {
		t.Errorf("an IPv4-mapped address is sender %v", got)
	}
}

// TestMaxSources: the guard remembers at most MaxSources senders.
func TestMaxSources(t *testing.T) {
	g := New(Config{Rate: 50, Burst: 10, Ban: time.Minute, MaxSources: 128})
	for i := 0; i < 10000; i++ {
		g.Allow(from(in4(i), ""))
		g.Strike(in4(i+20000), 1, "challenge")
		g.BanUntil(in4(i+40000), time.Now().Add(time.Minute), "rate at york")
	}
	if n := g.Sources(); n > 128 || n != remembered(g) {
		t.Fatalf("%d senders remembered (%d counted), want at most 128", n, remembered(g))
	}
}

// TestQuietBans: bans past the announcement budget take effect and are
// counted (OnQuietBan); the budget refills at announceRate a second.
func TestQuietBans(t *testing.T) {
	g := New(Config{Ban: time.Minute, BlockAgents: []string{"sipvicious"}})
	announced, quiet := 0, 0
	g.OnBan = func(netip.Addr, time.Time, string) { announced++ }
	g.OnQuietBan = func(reason string) {
		if reason != "scanner" {
			t.Errorf("quiet ban for %q", reason)
		}
		quiet++
	}
	for i := 0; i < 200; i++ {
		g.Allow(from(in4(i), "sipvicious"))
	}
	if announced+quiet != 200 || announced < announceBurst || announced > announceBurst+5 {
		t.Fatalf("200 bans: %d announced, %d quiet", announced, quiet)
	}
	if n := g.NumBanned(); n != 200 || len(g.Bans()) != n {
		t.Fatalf("%d banned, %d listed", n, len(g.Bans()))
	}
	g.annMu.Lock()
	g.annLast = g.annLast.Add(-time.Second)
	g.annMu.Unlock()
	before := announced
	for i := 200; i < 230; i++ {
		g.Allow(from(in4(i), "sipvicious"))
	}
	if got := announced - before; got < announceRate || got > announceRate+2 {
		t.Fatalf("a second later %d more were announced, want %d", got, announceRate)
	}
}

// TestIPv6Bans: an IPv6 ban names its prefix, and every address of the
// prefix lifts it, extends it (a ban from another node of a cluster) and
// earns strikes toward it.
func TestIPv6Bans(t *testing.T) {
	g := New(Config{Ban: time.Minute, Strikes: 4, StrikeWindow: time.Minute, MaxBan: time.Hour})
	var announced []netip.Addr
	g.OnBan = func(ip netip.Addr, _ time.Time, _ string) { announced = append(announced, ip) }
	for i := uint32(1); i <= 4; i++ {
		if banned := g.Strike(in6("2001:db8:1:2::", i), 1, "challenge"); banned != (i == 4) {
			t.Fatalf("strike %d from another address of the /64: banned %v", i, banned)
		}
	}
	bans := g.Bans()
	if len(bans) != 1 || bans[0].Address != "2001:db8:1:2::" || bans[0].Prefix != "2001:db8:1:2::/64" || bans[0].Reason != "challenge" {
		t.Fatalf("bans %+v", bans)
	}
	if len(announced) != 1 || announced[0] != netip.MustParseAddr("2001:db8:1:2::") {
		t.Fatalf("announced %v", announced)
	}
	// What a cluster replicates (the announced address) bans the same /64.
	until := time.Now().Add(time.Hour)
	g.BanUntil(in6("2001:db8:1:2::", 99), until, "rate at york")
	if bans := g.Bans(); len(bans) != 1 || !bans[0].Until.Equal(until) || g.Sources() != 1 {
		t.Fatalf("after a ban from another node: %+v", bans)
	}
	if !g.Unban(in6("2001:db8:1:2::", 12345)) || g.Banned(in6("2001:db8:1:2::", 1)) || g.NumBanned() != 0 {
		t.Fatal("lifting the ban by another address of the /64 did not lift it")
	}
	// IPv4 bans name no prefix.
	g.BanUntil(netip.MustParseAddr("192.0.2.66"), until, "rate at york")
	if bans := g.Bans(); len(bans) != 1 || bans[0].Address != "192.0.2.66" || bans[0].Prefix != "" {
		t.Fatalf("IPv4 bans %+v", bans)
	}
}
