package media

// Where the relay takes a party's media from and sends it to. A party's
// SDP says where it receives; the relay checks that address before
// sending to it, and until a leg has learnt its party from its packets
// (latched) it takes packets only from that address. Otherwise anyone who
// reaches a relay port before the party speaks takes the call's media
// (RTP Bleed), and an SDP can point the relay at this node itself or the
// networks behind it.

import (
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// How the relay learns where a party's media comes from (Policy.Learn).
const (
	// LearnSDP takes a party's packets only from the address its SDP
	// gives, from any port (phones often send from another port than the
	// one they receive on, RFC 4961), and those of this node's own media
	// (another anchoring of this relay, the application server's media)
	// only from exactly the port its SDP gives.
	LearnSDP = "sdp"
	// LearnNAT is LearnSDP, and learns a party whose SDP gives a private,
	// shared or loopback address while the relay faces it on a public
	// one (a phone behind NAT) from the first packet reaching its port,
	// from anywhere: those parties' calls stay open to RTP Bleed.
	LearnNAT = "nat"
	// LearnAny learns every party from the first packet reaching its
	// port, from anywhere, as the relay did before: anyone who can reach
	// the relay can take a call's media.
	LearnAny = "any"
)

// Policy says what the relay takes as a party's media address.
type Policy struct {
	// Learn is LearnSDP (the default), LearnNAT or LearnAny.
	Learn string
	// Local are this node's media endpoints besides the relay (the
	// application server's announcements, voicemail and conferences): an
	// SDP may give these of the node's addresses and ports. The address
	// may be unspecified: any of the node's addresses.
	Local []PortRange
	// Deny are networks media is never sent to (the core, management).
	Deny []netip.Prefix
	// Signalling are other hosts' signalling endpoints: the trunks' and
	// the other cluster nodes' SIP ports. Media is never sent there, nor
	// a party learnt there, unless Local names that address and port.
	// The rest of such an address stays open: some carriers send and
	// receive media on their signalling address.
	Signalling []Endpoint
	// Peers, when set, gives more of them that change while the relay
	// runs (the cluster's other nodes). The relay asks again every few
	// seconds (Idle), never while it handles SDP or packets.
	Peers func() []Endpoint

	sig *endpoints // Signalling, for lookups
}

// PortRange is a span of UDP ports on an address.
type PortRange struct {
	Addr     netip.Addr
	Min, Max int
}

// SetPolicy sets what the relay takes as parties' media addresses, for the
// SDP it relays from now on and for the packets of legs not yet latched.
func (r *Relay) SetPolicy(p Policy) {
	cp := Policy{Learn: p.Learn}
	switch p.Learn {
	case LearnNAT, LearnAny:
	default:
		cp.Learn = LearnSDP
	}
	for _, l := range p.Local {
		if l.Addr.IsValid() && l.Min > 0 && l.Max >= l.Min {
			cp.Local = append(cp.Local, PortRange{Addr: l.Addr.Unmap(), Min: l.Min, Max: l.Max})
		}
	}
	for _, d := range p.Deny {
		if d.IsValid() {
			if a := d.Addr(); a.Is4In6() && d.Bits() >= 96 {
				d = netip.PrefixFrom(a.Unmap(), d.Bits()-96)
			}
			cp.Deny = append(cp.Deny, d.Masked())
		}
	}
	cp.Signalling = slices.Clone(p.Signalling)
	cp.sig = newEndpoints(cp.Signalling)
	cp.Peers = p.Peers
	r.policy.Store(&cp)
}

func (r *Relay) currentPolicy() *Policy {
	if p := r.policy.Load(); p != nil {
		return p
	}
	return &defaultPolicy
}

var defaultPolicy = Policy{Learn: LearnSDP}

// source is where an unlatched leg's packets may come from.
type source struct {
	ap netip.AddrPort // the party's address as its SDP gives it
	// exact: this node's own media, whose packets come from exactly that
	// port (of one of the node's addresses: a relay bound to every
	// address sends from the one the kernel picks).
	exact bool
	// nat: a party evidently behind NAT, learnt from anywhere under
	// LearnNAT.
	nat bool
	// signal: where the party signals from (SDP.Signal), which its
	// media may come from too.
	signal netip.Addr
}

// setPeer records where a party receives media as its SDP gives it (addr
// and port), and where it signals from (when known), on the leg facing it
// through interface f. A party that announces a new address (a re-INVITE
// after a handover) is learnt again from its packets.
func (r *Relay) setPeer(f Interface, l *leg, addr netip.Addr, port int, signal netip.Addr) {
	if port < 0 || port > 65535 {
		port = 0 // not a port: never sent to
	}
	ap := netip.AddrPortFrom(addr.Unmap(), uint16(port))
	signal = signal.Unmap()
	if cur, src := l.sdp.Load(), l.from.Load(); cur != nil && *cur == ap && src != nil && src.signal == signal {
		return
	}
	if why := r.expect(f, l, ap, signal); why != "" {
		r.refused(l, ap, why)
	}
}

// expect points a leg at its party's address as SDP gives it, to be
// learnt from the party's packets. An address media must not go to
// (destination) is neither sent to nor taken packets from: expect says
// why.
func (r *Relay) expect(f Interface, l *leg, ap netip.AddrPort, signal netip.Addr) (why string) {
	l.sdp.Store(&ap)
	src := &source{ap: ap, nat: behindNAT(f, ap.Addr()), signal: signal}
	exact, why := r.vet(f, ap)
	if why == "" {
		src.exact = exact
		l.peer.Store(&ap)
	} else {
		l.peer.Store(nil)
		src.ap = netip.AddrPort{}
	}
	l.from.Store(src)
	l.latch.Store(false)
	return why
}

// refusedLogEvery is how often at most the relay logs a refused address.
const refusedLogEvery = 10 * time.Second

// refused counts a media address an SDP gives that the relay does not
// send to, on a leg that relays (not a re-offer's draft, nor a standby
// copy brought up to date), and logs it now and then: a media service of
// this node that media.policy.local does not name otherwise just stops
// working, with nothing to say why.
func (r *Relay) refused(l *leg, ap netip.AddrPort, why string) {
	if l.traffic == nil {
		return
	}
	l.traffic.destinationRefused.Add(1)
	now := time.Now().UnixNano()
	last := r.refusedLog.Load()
	if now-last < int64(refusedLogEvery) || !r.refusedLog.CompareAndSwap(last, now) {
		r.refusedQuiet.Add(1)
		return
	}
	slog.Warn("media relay: media is not sent to an address an SDP gives", "address", ap.String(), "reason", why,
		"refused_since_last_logged", r.refusedQuiet.Swap(0))
}

// admits reports whether a packet from src may teach an unlatched leg
// facing interface f where its party is.
func (r *Relay) admits(f Interface, l *leg, src netip.AddrPort) bool {
	s := l.from.Load()
	if s != nil && s.ap.IsValid() {
		if s.exact {
			if src.Port() == s.ap.Port() && (src.Addr() == s.ap.Addr() || r.own(src.Addr())) {
				return true
			}
		} else if src.Addr() == s.ap.Addr() {
			// From any port of the SDP's address that media may go to
			// (the relay sends back there): not a signalling port.
			_, ok := r.destination(f, src)
			return ok
		}
	}
	if s != nil && s.signal.IsValid() && src.Addr() == s.signal {
		// A phone behind NAT: its media comes from its signalling
		// address (the NAT's), from any port.
		_, ok := r.destination(f, src)
		return ok
	}
	switch r.currentPolicy().Learn {
	case LearnAny:
	case LearnNAT:
		if s == nil || !s.nat {
			return false
		}
	default:
		return false
	}
	// Learnt from anywhere, but never an address media must not go to.
	_, ok := r.destination(f, src)
	return ok
}

// behindNAT reports whether a party whose SDP gives address a, facing the
// relay's interface f, is evidently behind NAT: its address is private
// while the relay faces it on a public one.
func behindNAT(f Interface, a netip.Addr) bool {
	return public(f.Advertise.Unmap()) && (a.IsPrivate() || shared.Contains(a) || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified())
}

var shared = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598, carrier-grade NAT

// public reports whether a is a global unicast address that is not
// private or shared.
func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

// facesLoopback reports whether an interface's parties are on this host:
// the relay listens or is reached on a loopback address (a lab, a test).
func facesLoopback(f Interface) bool {
	return f.Bind.IsLoopback() || f.Bind.IsUnspecified() && f.Advertise.IsLoopback()
}

// destination says whether the relay may send media to ap, a party's
// address as its SDP gives it, through interface f, and whether that is
// this node's own media (exact). Media never goes to unspecified,
// multicast, broadcast or reserved addresses, link-local or zoned ones,
// well-known ports (below 1024), loopback unless the relay faces
// loopback itself, denied networks, other hosts' signalling endpoints
// (Policy.Signalling), or this node's own addresses outside the relay's
// port ranges and the node's other media (Policy.Local).
func (r *Relay) destination(f Interface, ap netip.AddrPort) (exact, ok bool) {
	exact, why := r.vet(f, ap)
	return exact, why == ""
}

// Why destination refuses an address.
const (
	refusedUnusable = "not an address or port media goes to"
	refusedDenied   = "in a network media.policy.deny lists"
	refusedSignal   = "another host's signalling port (a trunk's or a cluster node's)"
	refusedLoopback = "loopback, which this relay does not face"
	refusedEmbedded = "an IPv6 address leading to an IPv4 address media does not go to"
	refusedOwnOther = "this node's own address outside its media ports (a media service of this node goes in media.policy.local)"
)

// vet is destination, giving why it refuses an address ("" when it does
// not).
func (r *Relay) vet(f Interface, ap netip.AddrPort) (exact bool, why string) {
	a := ap.Addr()
	if !a.IsValid() || a.Zone() != "" || ap.Port() < 1024 {
		return false, refusedUnusable
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Is4() && (a.As4()[0] == 0 || a.As4()[0] >= 240) {
		return false, refusedUnusable
	}
	pol := r.currentPolicy()
	for _, d := range pol.Deny {
		if d.Contains(a) {
			return false, refusedDenied
		}
	}
	if r.signalling(pol, netip.AddrPortFrom(a, ap.Port())) {
		return false, refusedSignal
	}
	if a.IsLoopback() {
		if facesLoopback(f) {
			return false, ""
		}
		return false, refusedLoopback
	}
	if v4, ok := embedded(a); ok {
		// Reached through a translator, the IPv4 address must be one
		// on the internet (RFC 6052 §3.1) and not this node's.
		if !public(v4) || r.own(v4) || v4.As4()[0] == 0 || v4.As4()[0] >= 240 || r.signalling(pol, netip.AddrPortFrom(v4, ap.Port())) {
			return false, refusedEmbedded
		}
		for _, d := range pol.Deny {
			if d.Contains(v4) {
				return false, refusedEmbedded
			}
		}
	}
	if !r.own(a) {
		return false, ""
	}
	port := int(ap.Port())
	for _, p := range r.ranges {
		if port >= p[0] && port <= p[1] {
			return true, ""
		}
	}
	for _, l := range pol.Local {
		if (l.Addr == a || l.Addr.IsUnspecified() && l.Addr.Is4() == a.Is4()) && port >= l.Min && port <= l.Max {
			return true, ""
		}
	}
	return false, refusedOwnOther
}

var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	compatible = netip.MustParsePrefix("::/96")
	translated = netip.MustParsePrefix("::ffff:0:0:0/96")
)

// embedded finds the IPv4 address an IPv6 one leads to: NAT64's
// well-known prefix (RFC 6052), 6to4 (RFC 3056), and the deprecated
// IPv4-compatible and IPv4-translated forms.
func embedded(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() || a.Is4In6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case nat64.Contains(a), compatible.Contains(a), translated.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// own reports whether a is one of this node's addresses: one the relay
// listens on or advertises, or an interface's.
func (r *Relay) own(a netip.Addr) bool {
	for _, f := range r.ifaces {
		if a == f.Bind || a == f.Advertise {
			return true
		}
	}
	return nodeAddrs.has(a)
}

// addrSet is this node's interface addresses, looked up again now and
// then: addresses come and go (DHCP, floating addresses).
type addrSet struct {
	mu    sync.Mutex
	cur   atomic.Pointer[map[netip.Addr]bool]
	until atomic.Int64 // when to look again (Unix nanoseconds)
}

var nodeAddrs addrSet

func (s *addrSet) has(a netip.Addr) bool {
	now := time.Now().UnixNano()
	if m := s.cur.Load(); m != nil && now < s.until.Load() {
		return (*m)[a]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.cur.Load(); m != nil && now < s.until.Load() {
		return (*m)[a]
	}
	m := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, x := range addrs {
			if n, ok := x.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					m[ip.Unmap()] = true
				}
			}
		}
	} else if old := s.cur.Load(); old != nil {
		m = *old
	}
	s.cur.Store(&m)
	s.until.Store(now + int64(10*time.Second))
	return m[a]
}
