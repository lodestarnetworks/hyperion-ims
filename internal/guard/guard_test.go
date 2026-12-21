package guard

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func req(src, ua string) *sip.Message {
	m := &sip.Message{Method: sip.MethodOptions, RequestURI: "sip:x@y"}
	if ua != "" {
		m.Headers = []sip.Header{{Name: sip.HdrUserAgent, Value: ua}}
	}
	m.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src)}
	return m
}

func TestFloodBanAndTrust(t *testing.T) {
	g := New(Config{Rate: 10, Burst: 5, Ban: time.Minute, Trusted: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")},
		BlockAgents: []string{"Friendly-Scanner"}})
	var banned []string
	g.OnBan = func(ip netip.Addr, until time.Time, reason string) { banned = append(banned, ip.String()+" "+reason) }
	allowed := 0
	for i := 0; i < 20; i++ {
		if g.Allow(req("192.0.2.7:5060", "")) {
			allowed++
		}
	}
	if allowed != 5 || len(banned) != 1 || banned[0] != "192.0.2.7 rate" {
		t.Fatalf("allowed %d, bans %v", allowed, banned)
	}
	if g.Allow(req("192.0.2.7:5060", "")) {
		t.Fatal("a banned address got through")
	}
	if !g.Allow(req("192.0.2.8:5060", "")) {
		t.Fatal("another address was held back")
	}
	for i := 0; i < 100; i++ {
		if !g.Allow(req("10.1.2.3:5060", "")) {
			t.Fatal("a trusted network was limited")
		}
		if !g.Allow(req("127.0.0.1:5060", "")) {
			t.Fatal("loopback was limited")
		}
	}
	if g.Allow(req("198.51.100.1:5060", "friendly-scanner 1.0")) || g.Allow(req("198.51.100.1:5060", "")) {
		t.Fatal("a scanner got through, or its address was not banned")
	}
	if len(g.Bans()) != 2 || !g.Unban(netip.MustParseAddr("192.0.2.7")) || len(g.Bans()) != 1 {
		t.Fatalf("bans: %+v", g.Bans())
	}
	// Responses are never held back.
	resp := req("192.0.2.9:5060", "")
	resp.Method, resp.StatusCode = "", 200
	for i := 0; i < 50; i++ {
		if !g.Allow(resp) {
			t.Fatal("a response was dropped")
		}
	}
}

// TestStrikesAndLongerBans: an address that keeps being challenged and
// never answers is banned, one that answers is not, and a ban is longer
// each time the same address earns one.
func TestStrikesAndLongerBans(t *testing.T) {
	g := New(Config{Rate: 1000, Burst: 1000, Ban: time.Minute, Strikes: 4, StrikeWindow: time.Minute, MaxBan: 5 * time.Minute,
		Trusted: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}})
	type ban struct {
		ip     string
		length time.Duration
		reason string
	}
	var bans []ban
	g.OnBan = func(ip netip.Addr, until time.Time, reason string) {
		bans = append(bans, ban{ip.String(), time.Until(until).Round(time.Second), reason})
	}
	scanner, phone := netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("192.0.2.20")

	// A phone is challenged once for every registration, and answers.
	for i := 0; i < 50; i++ {
		if g.Strike(phone, 1, "challenge") {
			t.Fatal("a phone that answers its challenges was banned")
		}
		g.Pardon(phone)
	}
	// A scanner never answers: the fourth unanswered challenge bans it.
	for i := 1; i <= 4; i++ {
		if banned := g.Strike(scanner, 1, "challenge"); banned != (i == 4) {
			t.Fatalf("challenge %d: banned %v", i, banned)
		}
	}
	if !g.Banned(scanner) || g.Banned(phone) || g.Allow(req(scanner.String()+":5060", "")) {
		t.Fatal("the scanner is not banned, or the phone is")
	}
	if len(bans) != 1 || bans[0] != (ban{"198.51.100.9", time.Minute, "challenge"}) {
		t.Fatalf("bans: %+v", bans)
	}
	// A wrong password weighs more: two of them are four strikes.
	guesser := netip.MustParseAddr("203.0.113.5")
	if g.Strike(guesser, 2, "password") || !g.Strike(guesser, 2, "password") {
		t.Fatal("two wrong passwords did not ban")
	}
	// Banned again once its ban has run out, the scanner is away twice as
	// long, then four times, up to the longest ban.
	expire := func(ip netip.Addr) {
		sh := g.shard(ip)
		sh.mu.Lock()
		sh.m[ip].banned = time.Now().Add(-time.Second)
		sh.mu.Unlock()
	}
	again := func() time.Duration {
		for j := 0; j < 4; j++ {
			g.Strike(scanner, 1, "challenge")
		}
		return bans[len(bans)-1].length
	}
	for i, want := range []time.Duration{2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		expire(scanner)
		if got := again(); got != want {
			t.Fatalf("ban %d: for %v, want %v", i+2, got, want)
		}
	}
	// It is remembered between bans: a sweep does not make it a stranger.
	expire(scanner)
	g.Sweep(0)
	if got := again(); got != 5*time.Minute {
		t.Fatalf("after a sweep the scanner was banned for %v, want the longest ban", got)
	}
	// An operator who lifts the ban forgives it: a first ban again.
	if !g.Unban(scanner) {
		t.Fatal("the scanner was not banned")
	}
	if got := again(); got != time.Minute {
		t.Fatalf("after the ban was lifted the scanner was banned for %v, want a first ban", got)
	}
	// One that stays away longer than the longest ban starts again too.
	sh := g.shard(scanner)
	sh.mu.Lock()
	sh.m[scanner].banned = time.Now().Add(-6 * time.Minute)
	sh.mu.Unlock()
	if got := again(); got != time.Minute {
		t.Fatalf("after staying away the scanner was banned for %v, want a first ban", got)
	}
	// Trusted addresses are never counted, and strikes are off without a count.
	for i := 0; i < 20; i++ {
		if g.Strike(netip.MustParseAddr("10.1.2.3"), 5, "password") {
			t.Fatal("a trusted address was banned")
		}
	}
	off := New(Config{Ban: time.Minute})
	for i := 0; i < 20; i++ {
		if off.Strike(scanner, 1, "challenge") {
			t.Fatal("strikes banned although none are configured")
		}
	}
}
