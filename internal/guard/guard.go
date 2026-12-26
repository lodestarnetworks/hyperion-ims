// Package guard protects SIP listeners from floods and scanners (what
// Kamailio's pike and htable bans do): a token bucket per sender, a
// temporary ban for a sender that empties it, and refusal of the
// User-Agents of known scanning tools. Trusted networks (this node, other
// nodes of the network, carriers) are never limited.
//
// A sender is an IPv4 address, or an IPv6 prefix (a /64 unless
// configured): a handset on the IMS APN, like any host on a LAN, has a
// /64 of its own and can send from any address in it, so counting IPv6
// addresses one by one would let it step around its limit and its ban.
// The guard remembers a bounded number of senders and forgets the one
// heard from least recently when it is full.
//
// It also keeps count of what a sender does wrong at a slower pace than
// a flood: requests it is challenged for and never answers, passwords it
// gets wrong (Strike). A sender that collects enough of those in a while
// is banned too, as fail2ban would, and one that succeeds is forgiven
// (Pardon). A ban is longer each time the same sender earns one.
package guard

import (
	"hash/maphash"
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
	Rate        float64       // requests per second a sender may sustain (0: no limit)
	Burst       int           // requests it may send at once
	Ban         time.Duration // how long a sender that floods is ignored
	Trusted     []netip.Prefix
	BlockAgents []string // lower-case User-Agent substrings of scanning tools
	// Strikes is how many offences within StrikeWindow ban a sender
	// (0: offences are not counted).
	Strikes      int
	StrikeWindow time.Duration
	// MaxBan is the longest ban. A sender banned again while it is
	// remembered is banned for twice as long as the last time, up to
	// this; it is remembered for MaxBan after its ban ends (0: every ban
	// lasts Ban).
	MaxBan time.Duration
	// UntrustLoopback counts loopback addresses like any other. What the
	// functions of one process send each other is never limited either
	// way; this is for a node whose outside world is on loopback (tests).
	UntrustLoopback bool
	// IPv6Prefix is how many leading bits of an IPv6 address name one
	// sender (DefaultIPv6Prefix when 0 or out of range). 128 counts every
	// address apart, which lets a host with a /64 send past its limit.
	IPv6Prefix int
	// MaxSources is how many senders the guard remembers at most
	// (DefaultMaxSources when 0).
	MaxSources int
}

// Defaults for Config.
const (
	DefaultIPv6Prefix = 64
	DefaultMaxSources = 65536
)

// nShards is how many parts the senders are kept in, each with a lock.
const nShards = 64

// A ban is announced (OnBan) at most announceBurst at once and
// announceRate a second: an announcement is a log line, an event and a
// write to the other nodes of a cluster, and a flood from many new senders
// must not become as many of each.
const (
	announceRate  = 10
	announceBurst = 50
)

// Guard decides which requests are let in.
type Guard struct {
	cfg    atomic.Pointer[Config]
	seed   maphash.Seed
	shards [nShards]shard
	// OnBan runs when a sender is banned, with the address the guard
	// counts it under (an IPv6 sender's prefix, as its first address).
	// During a flood of bans only the first are announced (see
	// announceRate); OnQuietBan runs for the others, which take effect
	// all the same. OnDrop runs for each dropped message with the reason
	// (rate, banned, scanner).
	OnBan      func(ip netip.Addr, until time.Time, reason string)
	OnQuietBan func(reason string)
	OnDrop     func(reason string)

	annMu     sync.Mutex
	annTokens float64
	annLast   time.Time
}

type shard struct {
	mu sync.Mutex
	m  map[netip.Addr]*bucket
	// lru links the buckets of the shard, the sender heard from most
	// recently first (lru.next) and least recently last (lru.prev).
	lru bucket
}

type bucket struct {
	key        netip.Addr
	prev, next *bucket

	tokens float64
	last   time.Time
	banned time.Time // banned until
	reason string
	// Offences counted since strikeAt, and how many bans the sender has
	// earned while remembered.
	strikes  float64
	strikeAt time.Time
	level    int
}

// length is how long the sender's next ban lasts, and counts it.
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
	g := &Guard{seed: maphash.MakeSeed(), annTokens: announceBurst, annLast: time.Now()}
	g.Set(c)
	for i := range g.shards {
		s := &g.shards[i]
		s.m = map[netip.Addr]*bucket{}
		s.lru.next, s.lru.prev = &s.lru, &s.lru
	}
	return g
}

// Set replaces the policy. Senders already remembered under another IPv6
// prefix length are forgotten as they age (Sweep, or when the guard is
// full).
func (g *Guard) Set(c Config) {
	for i := range c.BlockAgents {
		c.BlockAgents[i] = strings.ToLower(c.BlockAgents[i])
	}
	if c.IPv6Prefix <= 0 || c.IPv6Prefix > 128 {
		c.IPv6Prefix = DefaultIPv6Prefix
	}
	if c.MaxSources <= 0 {
		c.MaxSources = DefaultMaxSources
	}
	g.cfg.Store(&c)
}

// sender returns the address a sender is counted under: an IPv4 address
// itself, an IPv6 address's first IPv6Prefix bits.
func (c *Config) sender(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.Prefix(c.IPv6Prefix); err == nil {
			return p.Addr()
		}
	}
	return ip
}

// Sender returns the network the guard counts ip under: the address
// itself for IPv4, its prefix (IPv6Prefix bits) for IPv6. Bans name it by
// its first address.
func (g *Guard) Sender(ip netip.Addr) netip.Prefix {
	cfg := g.cfg.Load()
	k := cfg.sender(ip)
	if k.Is6() {
		return netip.PrefixFrom(k, cfg.IPv6Prefix)
	}
	return netip.PrefixFrom(k, k.BitLen())
}

// shard picks a sender's shard by a seeded hash of its address: the low
// bytes of every IPv6 prefix are zero, and a sender must not be able to
// choose its shard to crowd others out of it.
func (g *Guard) shard(key netip.Addr) *shard {
	a := key.As16()
	return &g.shards[maphash.Bytes(g.seed, a[:])%nShards]
}

// get returns the bucket of key, making one with mk when there is none:
// when the shard is full, the sender heard from least recently is
// forgotten. The bucket becomes the most recent. Caller holds s.mu.
func (s *shard) get(key netip.Addr, cfg *Config, mk func() *bucket) *bucket {
	if b := s.m[key]; b != nil {
		s.touch(b)
		return b
	}
	if len(s.m) >= (cfg.MaxSources+nShards-1)/nShards {
		old := s.lru.prev
		s.unlink(old)
		delete(s.m, old.key)
	}
	b := mk()
	b.key = key
	s.m[key] = b
	s.pushFront(b)
	return b
}

// lookup returns the bucket of key, or nil, without making one. Caller
// holds s.mu.
func (s *shard) lookup(key netip.Addr) *bucket { return s.m[key] }

func (s *shard) touch(b *bucket) {
	if s.lru.next != b {
		s.unlink(b)
		s.pushFront(b)
	}
}

func (s *shard) unlink(b *bucket) {
	b.prev.next, b.next.prev = b.next, b.prev
	b.prev, b.next = nil, nil
}

func (s *shard) pushFront(b *bucket) {
	b.prev, b.next = &s.lru, s.lru.next
	s.lru.next.prev = b
	s.lru.next = b
}

func (s *shard) remove(b *bucket) {
	s.unlink(b)
	delete(s.m, b.key)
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

// Trusted reports whether an address is one the guard never limits: this
// node's own, a trunk's, another node of the network.
func (g *Guard) Trusted(ip netip.Addr) bool { return g.cfg.Load().trusted(ip.Unmap()) }

// Allow tells whether a received message goes on. A response from a
// banned sender is dropped like its requests, but responses are not
// counted against the rate: a carrier or another network that is not
// listed as trusted can answer many calls a second.
func (g *Guard) Allow(m *sip.Message) bool {
	if m == nil || m.Recv == nil || m.Recv.Loopback {
		return true // what the functions of this process send each other
	}
	cfg := g.cfg.Load()
	ip := m.Recv.Src.Addr().Unmap()
	if cfg.trusted(ip) {
		return true
	}
	key := cfg.sender(ip)
	if !m.IsRequest() {
		return g.notBanned(key)
	}
	if ua := strings.ToLower(m.Get(sip.HdrUserAgent)); ua != "" {
		for _, bad := range cfg.BlockAgents {
			if bad != "" && strings.Contains(ua, bad) {
				g.ban(key, cfg, "scanner")
				g.drop("scanner")
				return false
			}
		}
	}
	if cfg.Rate <= 0 {
		return g.notBanned(key)
	}
	now := time.Now()
	s := g.shard(key)
	s.mu.Lock()
	b := s.get(key, cfg, func() *bucket { return &bucket{tokens: float64(cfg.Burst), last: now} })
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
	g.announce(key, until, "rate", now)
	g.drop("rate")
	return false
}

// Strike counts an offence by an address's sender: a request it was
// challenged for (weight 1: every phone earns one before it answers, and
// Pardon takes it away when it does), a wrong password (heavier). When the
// sender has Strikes of them within StrikeWindow it is banned, and true
// is returned. Trusted addresses are never counted.
func (g *Guard) Strike(ip netip.Addr, weight float64, reason string) bool {
	cfg := g.cfg.Load()
	ip = ip.Unmap()
	if cfg.Strikes <= 0 || cfg.Ban <= 0 || !ip.IsValid() || cfg.trusted(ip) {
		return false
	}
	key := cfg.sender(ip)
	now := time.Now()
	s := g.shard(key)
	s.mu.Lock()
	b := s.get(key, cfg, func() *bucket { return &bucket{tokens: float64(cfg.Burst), last: now} })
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
	g.announce(key, until, reason, now)
	return true
}

// Pardon forgets the offences of an address's sender: it has just proved
// who it is. What it was banned for before is still remembered.
func (g *Guard) Pardon(ip netip.Addr) {
	key := g.cfg.Load().sender(ip)
	s := g.shard(key)
	s.mu.Lock()
	if b := s.lookup(key); b != nil {
		b.strikes, b.strikeAt = 0, time.Time{}
	}
	s.mu.Unlock()
}

// Banned tells whether an address's sender is banned now, without
// counting anything.
func (g *Guard) Banned(ip netip.Addr) bool {
	key := g.cfg.Load().sender(ip)
	s := g.shard(key)
	s.mu.Lock()
	b := s.lookup(key)
	banned := b != nil && time.Now().Before(b.banned)
	s.mu.Unlock()
	return banned
}

func (g *Guard) notBanned(key netip.Addr) bool {
	s := g.shard(key)
	s.mu.Lock()
	b := s.lookup(key)
	banned := b != nil && time.Now().Before(b.banned)
	if banned {
		s.touch(b) // a banned sender that keeps sending stays remembered
	}
	s.mu.Unlock()
	if banned {
		g.drop("banned")
	}
	return !banned
}

func (g *Guard) ban(key netip.Addr, cfg *Config, reason string) {
	if cfg.Ban <= 0 {
		return
	}
	now := time.Now()
	s := g.shard(key)
	s.mu.Lock()
	b := s.get(key, cfg, func() *bucket { return &bucket{last: now} })
	fresh := !now.Before(b.banned)
	if fresh {
		b.banned = now.Add(b.length(cfg, now))
	}
	b.reason = reason
	until := b.banned
	s.mu.Unlock()
	if fresh {
		g.announce(key, until, reason, now)
	}
}

// announce runs OnBan for a new ban, or OnQuietBan when too many have been
// announced lately (announceRate).
func (g *Guard) announce(key netip.Addr, until time.Time, reason string, now time.Time) {
	g.annMu.Lock()
	g.annTokens = min(g.annTokens+now.Sub(g.annLast).Seconds()*announceRate, announceBurst)
	g.annLast = now
	loud := g.annTokens >= 1
	if loud {
		g.annTokens--
	}
	g.annMu.Unlock()
	switch {
	case loud && g.OnBan != nil:
		g.OnBan(key, until, reason)
	case !loud && g.OnQuietBan != nil:
		g.OnQuietBan(reason)
	}
}

func (g *Guard) drop(reason string) {
	if g.OnDrop != nil {
		g.OnDrop(reason)
	}
}

// Ban is a banned sender.
type Ban struct {
	Address string    `json:"address"`
	Until   time.Time `json:"until"`
	Reason  string    `json:"reason"`
	// Prefix is the network an IPv6 sender is banned as, Address being
	// its first address.
	Prefix string `json:"prefix,omitempty"`
}

// Bans lists the senders banned now.
func (g *Guard) Bans() []Ban {
	now := time.Now()
	bits := g.cfg.Load().IPv6Prefix
	var out []Ban
	for i := range g.shards {
		s := &g.shards[i]
		s.mu.Lock()
		for key, b := range s.m {
			if now.Before(b.banned) {
				ban := Ban{Address: key.String(), Until: b.banned, Reason: b.reason}
				if key.Is6() && bits < 128 {
					ban.Prefix = netip.PrefixFrom(key, bits).Masked().String()
				}
				out = append(out, ban)
			}
		}
		s.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.After(out[j].Until) })
	return out
}

// NumBanned counts the senders banned now, without listing them (for a
// gauge read on every metrics scrape).
func (g *Guard) NumBanned() int {
	now := time.Now()
	n := 0
	for i := range g.shards {
		s := &g.shards[i]
		s.mu.Lock()
		for b := s.lru.next; b != &s.lru; b = b.next {
			if now.Before(b.banned) {
				n++
			}
		}
		s.mu.Unlock()
	}
	return n
}

// Sources counts the senders the guard remembers.
func (g *Guard) Sources() int {
	n := 0
	for i := range g.shards {
		s := &g.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

// BanUntil bans an address's sender until a time without announcing it (a
// ban made by another node of a cluster). A trusted address is never
// banned.
func (g *Guard) BanUntil(ip netip.Addr, until time.Time, reason string) {
	cfg := g.cfg.Load()
	ip = ip.Unmap()
	if cfg.trusted(ip) || !time.Now().Before(until) {
		return
	}
	key := cfg.sender(ip)
	s := g.shard(key)
	s.mu.Lock()
	b := s.get(key, cfg, func() *bucket { return &bucket{last: time.Now()} })
	if until.After(b.banned) {
		b.banned, b.reason = until, reason
	}
	s.mu.Unlock()
}

// Unban lifts the ban on an address's sender, and forgives it what earned
// the ban: its next ban, if it earns one, is a first ban again.
func (g *Guard) Unban(ip netip.Addr) bool {
	key := g.cfg.Load().sender(ip)
	s := g.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.lookup(key); b != nil && time.Now().Before(b.banned) {
		b.banned = time.Time{}
		b.tokens = 0
		b.level, b.strikes, b.strikeAt = 0, 0, time.Time{}
		return true
	}
	return false
}

// Sweep forgets senders that are neither banned nor recently active.
func (g *Guard) Sweep(idle time.Duration) {
	now := time.Now()
	remember := g.cfg.Load().MaxBan
	for i := range g.shards {
		s := &g.shards[i]
		s.mu.Lock()
		for _, b := range s.m {
			if now.After(b.banned) && now.Sub(b.last) > idle && (b.level == 0 || now.Sub(b.banned) > remember) {
				s.remove(b)
			}
		}
		s.mu.Unlock()
	}
}
