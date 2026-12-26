package mrf

import (
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Symmetric RTP (RFC 4961) has a party's media come from the address its
// media is sent to, which its SDP gives; behind NAT the two can differ.
// Taking the first source that sent, as endpoints once did, gave a stream
// to whoever sent to its port first: another subscriber's voicemail, and
// digits typed into it. A packet is now the party's only when it comes
// from:
//
//   - the SDP's address and port: always, and from then on only it;
//   - the SDP's IP address from another port (a NAT that changes ports):
//     once the SDP's own address has had natGrace to send, and when a
//     source taken before from that IP address has sent nothing for
//     quietFor;
//   - another address, only when the operator allows it (SetNATLatch) for
//     phones behind NAT that send to this server directly: by the same
//     timing, and only while nothing has come from the SDP's IP address.
//
// When the SDP's address is one of this deployment's own (the relay
// anchoring the call, which may advertise a NAT's address while it sends
// from its own), any of this host's or the relay's addresses counts as it,
// from the SDP's port only: the relay sends from the port it gave, and
// another port of these addresses is another call's leg or another
// process, never a NAT.
const (
	natGrace = time.Second
	quietFor = 2 * time.Second
)

var (
	natLatch   atomic.Bool
	relayAddrs atomic.Pointer[map[netip.Addr]bool]
)

// SetNATLatch lets endpoints take a party's media from an address other
// than the one its SDP gave, while nothing comes from that one: for phones
// behind NAT that send their media to this server directly rather than
// through a relay that anchors it. Whoever reaches the media ports first
// can then take the stream of such a party, so it is off by default.
func SetNATLatch(on bool) {
	if natLatch.Swap(on) != on && on {
		slog.Warn("mrf: media is taken from addresses other than the SDP's when nothing comes from it (tas.media.nat_latch); a party behind NAT can have its stream taken by whoever sends to its port first")
	}
}

// SetRelayAddresses gives the media relay's addresses (bound and
// advertised): a call the relay anchors has one of them in its SDP and
// can send from another.
func SetRelayAddresses(addrs []netip.Addr) {
	m := map[netip.Addr]bool{}
	for _, a := range addrs {
		if a.IsValid() && !a.IsUnspecified() {
			m[plainAddr(a)] = true
		}
	}
	relayAddrs.Store(&m)
}

// own reports whether an address is this deployment's: this server's,
// the relay's, or one of this host's. sdp says it is an SDP's address
// (host.has).
func (s *Server) own(a netip.Addr, sdp bool) bool {
	if a == plainAddr(s.bind) || a == plainAddr(s.adv) {
		return true
	}
	if m := relayAddrs.Load(); m != nil && (*m)[a] {
		return true
	}
	return host.has(a, sdp)
}

// host is this host's addresses as last read. An address not among them
// has them read again, at most once a second, since a floating address
// can move here. For a packet's source, which endpoints look up under
// their lock, that happens in the background and the lookup never waits;
// an SDP's address, which comes once an offer, waits for them, so that a
// floating address that has just moved here counts for the call naming
// it.
var host hostAddrs

type hostAddrs struct {
	set  atomic.Pointer[map[netip.Addr]bool]
	next atomic.Int64 // when they may be read again (Unix nanoseconds)
}

func (h *hostAddrs) has(a netip.Addr, wait bool) bool {
	if m := h.set.Load(); m != nil && (*m)[a] {
		return true
	}
	now := time.Now().UnixNano()
	next := h.next.Load()
	if now < next || !h.next.CompareAndSwap(next, now+int64(time.Second)) {
		return false
	}
	if !wait {
		safe.Go(nil, "mrf: host addresses", h.read)
		return false
	}
	h.read()
	m := h.set.Load()
	return m != nil && (*m)[a]
}

// read reads the addresses again; a failure keeps those known.
func (h *hostAddrs) read() {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	set := map[netip.Addr]bool{}
	for _, ia := range addrs {
		if p, err := netip.ParsePrefix(ia.String()); err == nil {
			set[plainAddr(p.Addr())] = true
		}
	}
	h.set.Store(&set)
}

func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

func plain(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(plainAddr(ap.Addr()), ap.Port())
}

// latch is where a party's packets come from, for one stream.
type latch struct {
	sdp    netip.AddrPort // the address the party's SDP gave
	sdpOwn bool           // which is one of this deployment's
	since  time.Time      // when the SDP gave it
	cur    netip.AddrPort // the source taken (none yet: not valid)
	last   time.Time      // when it last sent
	heard  bool           // something came from the SDP's IP address
	warned bool
}

// set takes the address an SDP gave; it reports whether the address is
// new, and with a new one the party's source is looked for again.
func (l *latch) set(s *Server, sdp netip.AddrPort, now time.Time) bool {
	sdp = plain(sdp)
	if sdp == l.sdp {
		return false
	}
	*l = latch{sdp: sdp, sdpOwn: s.own(sdp.Addr(), true), since: now}
	return true
}

// to is where the party's media goes: where it sends from, else where
// its SDP said.
func (l *latch) to() netip.AddrPort {
	if l.cur.IsValid() {
		return l.cur
	}
	return l.sdp
}

// fromSDP reports whether an address is the SDP's IP address (or, for
// an SDP naming one of this deployment's addresses, another of them).
func (l *latch) fromSDP(s *Server, a netip.Addr) bool {
	return a == l.sdp.Addr() || (l.sdpOwn && s.own(a, false))
}

// related reports whether a packet of the stream's RTCP from a is the
// party's: from the address its media comes from, or before any has
// come, from its SDP's.
func (l *latch) related(s *Server, a netip.Addr) bool {
	switch {
	case !l.sdp.IsValid():
		return false
	case l.cur.IsValid():
		return plainAddr(a) == l.cur.Addr()
	}
	return l.fromSDP(s, plainAddr(a))
}

// take reports whether a packet from src is the party's (taking src as
// the party's address when it is a new one).
func (l *latch) take(s *Server, src netip.AddrPort, now time.Time) bool {
	src = plain(src)
	if !l.sdp.IsValid() || !src.IsValid() {
		return false // nothing is the party's before its SDP
	}
	if src == l.cur {
		l.last = now
		return true
	}
	sameIP := l.fromSDP(s, src.Addr())
	exact := sameIP && src.Port() == l.sdp.Port()
	curExact := l.cur.IsValid() && l.fromSDP(s, l.cur.Addr()) && l.cur.Port() == l.sdp.Port()
	live := l.cur.IsValid() && now.Sub(l.last) < quietFor
	early := !l.cur.IsValid() && now.Sub(l.since) < natGrace
	switch {
	case exact:
	case curExact:
		return false // the party sends from the address its SDP gave
	case sameIP:
		l.heard = true
		if l.sdpOwn || early || (live && l.fromSDP(s, l.cur.Addr())) {
			return false
		}
	default:
		if !natLatch.Load() {
			if !l.heard && !early && !l.warned {
				l.warned = true
				slog.Warn("mrf: media ignored from an address the SDP did not give", "from", src, "sdp", l.sdp,
					"hint", "set tas.media.nat_latch if phones behind NAT send their media to the application server directly")
			}
			return false
		}
		if l.heard || early || live {
			return false
		}
	}
	if sameIP {
		l.heard = true
	}
	l.cur, l.last = src, now
	return true
}
