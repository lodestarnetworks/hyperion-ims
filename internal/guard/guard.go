// Package guard protects SIP listeners from floods and scanners (what
// Kamailio's pike and htable bans do): a token bucket per source address,
// a temporary ban for an address that empties it, and refusal of the
// User-Agents of known scanning tools. Trusted networks (this node, other
// nodes of the network, carriers) are never limited.
//
// It also keeps count of what an address does wrong at a slower pace than
// a flood: requests it is challenged for and never answers, passwords it
// gets wrong (Strike). An address that collects enough of those in a while
// is banned too, as fail2ban would, and one that succeeds is forgiven
// (Pardon). A ban is longer each time the same address earns one.
package guard

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Config is the guard's policy.
type Config struct {
	Rate        float64       // requests per second an address may sustain (0: no limit)
	Burst       int           // requests it may send at once
	Ban         time.Duration // how long an address that floods is ignored
	Trusted     []netip.Prefix
	BlockAgents []string // lower-case User-Agent substrings of scanning tools
	// Strikes is how many offences within StrikeWindow ban an address
	// (0: offences are not counted).
	Strikes      int
	StrikeWindow time.Duration
	// MaxBan is the longest ban. An address banned again while it is
	// remembered is banned for twice as long as the last time, up to
	// this; it is remembered for MaxBan after its ban ends (0: every ban
	// lasts Ban).
	MaxBan time.Duration
	// UntrustLoopback counts loopback addresses like any other. What the
	// functions of one process send each other is never limited either
	// way; this is for a node whose outside world is on loopback (tests).
	UntrustLoopback bool
}

// Guard decides which requests are let in.
type Guard struct {
	cfg    atomic.Pointer[Config]
	shards [64]shard
	// OnBan runs when an address is banned; OnDrop for each dropped
	// request with the reason (rate, banned, scanner).
	OnBan  func(ip netip.Addr, until time.Time, reason string)
	OnDrop func(reason string)
}

type shard struct {
	mu sync.Mutex
	m  map[netip.Addr]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
	banned time.Time // banned until
	reason string
	// Offences counted since strikeAt, and how many bans the address has
	// earned while remembered.
	strikes  float64
	strikeAt time.Time
	level    int
}

// length is how long the address's next ban lasts, and counts it.
func (b *bucket) length(cfg *Config, now time.Time) time.Duration {
	if cfg.MaxBan > 0 && !b.banned.IsZero() && now.Sub(b.banned) > cfg.MaxBan {
		b.level = 0 // long enough ago to start again
	}
	d := cfg.Ban
	for i := 0; i < b.level && cfg.MaxBan > 0 && d < cfg.MaxBan; i++ {
		d *= 2
	}
	if cfg.MaxBan > 0 && d > cfg.MaxBan {
		d = cfg.MaxBan
	}
	b.level++
	return d
}

// New creates a guard with a policy.
func New(c Config) *Guard {
	g := &Guard{}
	g.Set(c)
	for i := range g.shards {
		g.shards[i].m = map[netip.Addr]*bucket{}
	}
	return g
}

// Set replaces the policy.
func (g *Guard) Set(c Config) {
	for i := range c.BlockAgents {
		c.BlockAgents[i] = strings.ToLower(c.BlockAgents[i])
	}
	g.cfg.Store(&c)
}

func (g *Guard) shard(ip netip.Addr) *shard {
	b := ip.As16()
	return &g.shards[(b[15]^b[14]^b[13]^b[12])&63]
}

func (c *Config) trusted(ip netip.Addr) bool {
	if ip.IsLoopback() && !c.UntrustLoopback {
		return true
	}
	for _, p := range c.Trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Allow tells whether a received request goes on. Responses always do.
// Trusted reports whether an address is one the guard never limits: this
// node's own, a trunk's, another node of the network.
func (g *Guard) Trusted(ip netip.Addr) bool { return g.cfg.Load().trusted(ip.Unmap()) }

func (g *Guard) Allow(m *sip.Message) bool {
	if m == nil || m.Recv == nil || m.Recv.Loopback || !m.IsRequest() {
		return true // responses, and requests from functions of this process
	}
	cfg := g.cfg.Load()
	ip := m.Recv.Src.Addr().Unmap()
	if cfg.trusted(ip) {
		return true
	}
	if ua := strings.ToLower(m.Get(sip.HdrUserAgent)); ua != "" {
		for _, bad := range cfg.BlockAgents {
			if bad != "" && strings.Contains(ua, bad) {
				g.ban(ip, cfg, "scanner")
				g.drop("scanner")
				return false
			}
		}
	}
	if cfg.Rate <= 0 {
		return g.notBanned(ip)
	}
	now := time.Now()
	s := g.shard(ip)
	s.mu.Lock()
	b := s.m[ip]
	if b == nil {
		b = &bucket{tokens: float64(cfg.Burst), last: now}
		s.m[ip] = b
	}
	if now.Before(b.banned) {
		s.mu.Unlock()
		g.drop("banned")
		return false
	}
	b.tokens += now.Sub(b.last).Seconds() * cfg.Rate
	if b.tokens > float64(cfg.Burst) {
		b.tokens = float64(cfg.Burst)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		s.mu.Unlock()
		return true
	}
	b.banned, b.reason = now.Add(b.length(cfg, now)), "rate"
	until := b.banned
	s.mu.Unlock()
	if g.OnBan != nil {
		g.OnBan(ip, until, "rate")
	}
	g.drop("rate")
	return false
}

// Strike counts an offence by an address: a request it was challenged for
// (weight 1: every phone earns one before it answers, and Pardon takes it
// away when it does), a wrong password (heavier). When the address has
// Strikes of them within StrikeWindow it is banned, and true is returned.
// Trusted addresses are never counted.
func (g *Guard) Strike(ip netip.Addr, weight float64, reason string) bool {
	cfg := g.cfg.Load()
	ip = ip.Unmap()
	if cfg.Strikes <= 0 || cfg.Ban <= 0 || !ip.IsValid() || cfg.trusted(ip) {
		return false
	}
	now := time.Now()
	s := g.shard(ip)
	s.mu.Lock()
	b := s.m[ip]
	if b == nil {
		b = &bucket{tokens: float64(cfg.Burst), last: now}
		s.m[ip] = b
	}
	b.last = now
	if now.Before(b.banned) {
		s.mu.Unlock()
		return true
	}
	if b.strikeAt.IsZero() || now.Sub(b.strikeAt) > cfg.StrikeWindow {
		b.strikes, b.strikeAt = 0, now
	}
	b.strikes += weight
	if b.strikes < float64(cfg.Strikes) {
		s.mu.Unlock()
		return false
	}
	b.strikes, b.strikeAt = 0, time.Time{}
	b.banned, b.reason = now.Add(b.length(cfg, now)), reason
	until := b.banned
	s.mu.Unlock()
	if g.OnBan != nil {
		g.OnBan(ip, until, reason)
	}
	return true
}

// Pardon forgets an address's offences: it has just proved who it is.
// What it was banned for before is still remembered.
func (g *Guard) Pardon(ip netip.Addr) {
	ip = ip.Unmap()
	s := g.shard(ip)
	s.mu.Lock()
	if b := s.m[ip]; b != nil {
		b.strikes, b.strikeAt = 0, time.Time{}
	}
	s.mu.Unlock()
}

// Banned tells whether an address is banned now, without counting
// anything.
func (g *Guard) Banned(ip netip.Addr) bool {
	ip = ip.Unmap()
	s := g.shard(ip)
	s.mu.Lock()
	b := s.m[ip]
	banned := b != nil && time.Now().Before(b.banned)
	s.mu.Unlock()
	return banned
}

func (g *Guard) notBanned(ip netip.Addr) bool {
	s := g.shard(ip)
	s.mu.Lock()
	b := s.m[ip]
	banned := b != nil && time.Now().Before(b.banned)
	s.mu.Unlock()
	if banned {
		g.drop("banned")
	}
	return !banned
}

func (g *Guard) ban(ip netip.Addr, cfg *Config, reason string) {
	if cfg.Ban <= 0 {
		return
	}
	s := g.shard(ip)
	s.mu.Lock()
	b := s.m[ip]
	if b == nil {
		b = &bucket{last: time.Now()}
		s.m[ip] = b
	}
	now := time.Now()
	fresh := !now.Before(b.banned)
	if fresh {
		b.banned = now.Add(b.length(cfg, now))
	}
	b.reason = reason
	until := b.banned
	s.mu.Unlock()
	if fresh && g.OnBan != nil {
		g.OnBan(ip, until, reason)
	}
}

func (g *Guard) drop(reason string) {
	if g.OnDrop != nil {
		g.OnDrop(reason)
	}
}

// Ban is a banned address.
type Ban struct {
	Address string    `json:"address"`
	Until   time.Time `json:"until"`
	Reason  string    `json:"reason"`
}

// Bans lists the addresses banned now.
func (g *Guard) Bans() []Ban {
	now := time.Now()
	var out []Ban
	for i := range g.shards {
		s := &g.shards[i]
		s.mu.Lock()
		for ip, b := range s.m {
			if now.Before(b.banned) {
				out = append(out, Ban{Address: ip.String(), Until: b.banned, Reason: b.reason})
			}
		}
		s.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.After(out[j].Until) })
	return out
}

// BanUntil bans an address until a time without announcing it (a ban
// made by another node of a cluster). A trusted address is never banned.
func (g *Guard) BanUntil(ip netip.Addr, until time.Time, reason string) {
	ip = ip.Unmap()
	if g.cfg.Load().trusted(ip) || !time.Now().Before(until) {
		return
	}
	s := g.shard(ip)
	s.mu.Lock()
	b := s.m[ip]
	if b == nil {
		b = &bucket{last: time.Now()}
		s.m[ip] = b
	}
	if until.After(b.banned) {
		b.banned, b.reason = until, reason
	}
	s.mu.Unlock()
}

// Unban lifts a ban, and forgives the address what earned it: its next
// ban, if it earns one, is a first ban again.
func (g *Guard) Unban(ip netip.Addr) bool {
	s := g.shard(ip.Unmap())
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.m[ip.Unmap()]; b != nil && time.Now().Before(b.banned) {
		b.banned = time.Time{}
		b.tokens = 0
		b.level, b.strikes, b.strikeAt = 0, 0, time.Time{}
		return true
	}
	return false
}

// Sweep forgets addresses that are neither banned nor recently active.
func (g *Guard) Sweep(idle time.Duration) {
	now := time.Now()
	for i := range g.shards {
		s := &g.shards[i]
		s.mu.Lock()
		remember := g.cfg.Load().MaxBan
		for ip, b := range s.m {
			if now.After(b.banned) && now.Sub(b.last) > idle && (b.level == 0 || now.Sub(b.banned) > remember) {
				delete(s.m, ip)
			}
		}
		s.mu.Unlock()
	}
}
