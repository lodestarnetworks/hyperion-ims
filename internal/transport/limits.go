package transport

import (
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Stream connections cost a file descriptor, a goroutine and buffers, and
// the process shares its descriptors with Diameter, the cluster, media and
// the console. The connections peers open are therefore bounded in total
// and per source, counted from accept to close.

// StreamLimits bounds the stream connections (TCP, TLS, WebSocket, SCTP)
// that peers open to this node.
type StreamLimits struct {
	// Total is the most inbound stream connections at once
	// (0: DefaultMaxStreams).
	Total int
	// PerSource is the most from one source, an IPv4 address or an IPv6
	// /64, the block one subscriber line gets (0: DefaultMaxStreamsPerSource).
	PerSource int
	// Exempt, when set, names sources that neither limit applies to: the
	// network's own nodes, which carry many users' traffic. Loopback
	// addresses are always exempt.
	Exempt func(netip.Addr) bool
	// FirstMessage is how long a connection a peer opens (other than a
	// WebSocket) has to deliver a complete first message before it is
	// closed (0: DefaultFirstMessage). Each RFC 5626 keepalive before it
	// starts the time again.
	FirstMessage time.Duration
}

// Defaults of StreamLimits.
const (
	DefaultMaxStreams          = 65536
	DefaultMaxStreamsPerSource = 256
	DefaultFirstMessage        = 30 * time.Second
)

type connLimits struct {
	cfg     atomic.Pointer[StreamLimits]
	mu      sync.Mutex
	total   int
	bySrc   map[netip.Prefix]int
	refused atomic.Uint64
	warned  atomic.Int64 // unix nanoseconds of the last warning
}

// limitSlot is an inbound connection's place in the counts.
type limitSlot struct {
	src netip.Prefix
	ok  bool
}

func (c *connLimits) init() {
	c.cfg.Store(&StreamLimits{})
}

// SetStreamLimits replaces the limits on inbound stream connections. They
// apply to connections accepted afterwards (the first-message time also to
// connections waiting for theirs, from their next keepalive).
func (m *Manager) SetStreamLimits(s StreamLimits) { m.limits.cfg.Store(&s) }

// RefusedStreams is the number of stream connections refused at accept
// because of the limits.
func (m *Manager) RefusedStreams() uint64 { return m.limits.refused.Load() }

// sourceOf groups addresses as one subscriber's: an IPv6 /64 is one line.
func sourceOf(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	p, err := ip.Prefix(64)
	if err != nil {
		return netip.PrefixFrom(ip, ip.BitLen())
	}
	return p
}

// admit counts a new inbound connection from ip, or refuses it.
func (c *connLimits) admit(log *slog.Logger, ip netip.Addr) limitSlot {
	cfg := c.cfg.Load()
	if cfg == nil {
		cfg = &StreamLimits{}
	}
	total, per := cfg.Total, cfg.PerSource
	if total <= 0 {
		total = DefaultMaxStreams
	}
	if per <= 0 {
		per = DefaultMaxStreamsPerSource
	}
	ip = ip.Unmap()
	exempt := ip.IsLoopback() || cfg.Exempt != nil && cfg.Exempt(ip)
	src := sourceOf(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bySrc == nil {
		c.bySrc = map[netip.Prefix]int{}
	}
	if !exempt && (c.total >= total || c.bySrc[src] >= per) {
		c.refused.Add(1)
		now := time.Now().UnixNano()
		if last := c.warned.Load(); now-last > int64(10*time.Second) && c.warned.CompareAndSwap(last, now) {
			log.Warn("stream connection refused: too many open", "source", src.String(), "from_source", c.bySrc[src],
				"total", c.total, "limit_total", total, "limit_per_source", per)
		}
		return limitSlot{}
	}
	c.total++
	c.bySrc[src]++
	return limitSlot{src: src, ok: true}
}

// release gives back an admitted connection's place.
func (c *connLimits) release(s limitSlot) {
	if !s.ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total--
	if n := c.bySrc[s.src] - 1; n > 0 {
		c.bySrc[s.src] = n
	} else {
		delete(c.bySrc, s.src)
	}
}

// acceptBackoff paces a listener whose Accept fails (out of file
// descriptors, say): it waits longer after each failure, up to a second,
// and warns at most every ten seconds.
type acceptBackoff struct {
	delay  time.Duration
	warned time.Time
}

func (b *acceptBackoff) wait(log *slog.Logger, listener string, err error) {
	if b.delay == 0 {
		b.delay = 5 * time.Millisecond
	} else if b.delay *= 2; b.delay > time.Second {
		b.delay = time.Second
	}
	if time.Since(b.warned) > 10*time.Second {
		b.warned = time.Now()
		log.Warn("accept", "listener", listener, "err", err)
	}
	time.Sleep(b.delay)
}

func (b *acceptBackoff) reset() { b.delay = 0 }
