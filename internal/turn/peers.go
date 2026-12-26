package turn

import (
	"net"
	"net/netip"
	"time"
)

// A TURN server must not let its clients reach what they could not reach
// without it (RFC 8656 security considerations): its relayed packets come
// from this node, which other elements may trust, and from inside the
// network.

// PeerRange is an address prefix and port range that may be relayed to
// although private or this node's own: the media relay's and the
// application server's media ports.
type PeerRange struct {
	Prefix   netip.Prefix
	Min, Max int
}

func (r PeerRange) contains(ap netip.AddrPort) bool {
	p := int(ap.Port())
	return r.Prefix.Contains(ap.Addr()) && p >= r.Min && p <= r.Max
}

// peerAllowed reports whether a client may exchange packets with a peer:
// in one of PeerRanges, or at an address that is not this node's, not
// denied, and public unless AllowedPeers lists it.
func (s *Server) peerAllowed(ap netip.AddrPort) bool {
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	for _, r := range s.cfg.PeerRanges {
		if r.contains(ap) {
			return true
		}
	}
	return ap.Port() != 0 && s.hostAllowed(ap.Addr())
}

// permissionAllowed reports whether a permission can lead anywhere: it
// names an address alone (RFC 8656 §9: permissions ignore the port), and
// each packet's port is checked when it is relayed.
func (s *Server) permissionAllowed(a netip.Addr) bool {
	a = a.Unmap()
	for _, r := range s.cfg.PeerRanges {
		if r.Prefix.Contains(a) {
			return true
		}
	}
	return s.hostAllowed(a)
}

func (s *Server) hostAllowed(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" || s.own(a) {
		return false
	}
	for _, p := range s.cfg.DeniedPeers {
		if p.Contains(a) {
			return false
		}
	}
	// An IPv6 address that carries an IPv4 one reaches that address.
	for _, v4 := range embedded(a) {
		if !s.hostAllowed(v4) {
			return false
		}
	}
	for _, p := range s.cfg.AllowedPeers {
		if p.Contains(a) {
			return true
		}
	}
	return public(a)
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Addresses that are not on the internet, besides private, loopback,
// link-local, multicast and unspecified ones.
var special = mustPrefixes(
	"0.0.0.0/8",      // this network
	"100.64.0.0/10",  // shared address space (carrier-grade NAT, RFC 6598)
	"192.0.0.0/24",   // IETF protocol assignments
	"198.18.0.0/15",  // benchmarking
	"240.0.0.0/4",    // reserved, and the broadcast address
	"100::/64",       // discard-only
	"fec0::/10",      // site-local
	"64:ff9b:1::/48", // local-use NAT64 (RFC 8215)
)

var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	teredo     = netip.MustParsePrefix("2001::/32")
	compatible = netip.MustParsePrefix("::/96")
	translated = netip.MustParsePrefix("::ffff:0:0:0/96")
)

func public(a netip.Addr) bool {
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// embedded finds the IPv4 addresses an IPv6 address reaches: NAT64's
// well-known prefix (RFC 6052), 6to4 (RFC 3056), Teredo's server and
// client (RFC 4380, the client's inverted), and the deprecated
// IPv4-compatible and IPv4-translated forms.
func embedded(a netip.Addr) []netip.Addr {
	if !a.Is6() || a.Is4In6() {
		return nil
	}
	b := a.As16()
	v4 := func(p []byte) netip.Addr { return netip.AddrFrom4([4]byte(p)) }
	switch {
	case nat64.Contains(a), compatible.Contains(a), translated.Contains(a):
		return []netip.Addr{v4(b[12:16])}
	case sixToFour.Contains(a):
		return []netip.Addr{v4(b[2:6])}
	case teredo.Contains(a):
		var c [4]byte
		for i := range c {
			c[i] = b[12+i] ^ 0xff
		}
		return []netip.Addr{v4(b[4:8]), netip.AddrFrom4(c)}
	}
	return nil
}

// own reports whether an address is this node's: any loopback address,
// its interfaces' addresses (looked up again every 10 s) and the
// configured ones (Relay, Advertise, Own, the single addresses of
// PeerRanges), which include addresses behind NAT that lead back here.
func (s *Server) own(a netip.Addr) bool {
	if a.IsLoopback() || s.ownCfg[a] {
		return true
	}
	snap := s.ifaces.Load()
	if snap == nil || time.Since(snap.at) > 10*time.Second {
		s.ifMu.Lock()
		if snap = s.ifaces.Load(); snap == nil || time.Since(snap.at) > 10*time.Second {
			snap = &addrSet{at: time.Now(), set: interfaceAddrs()}
			s.ifaces.Store(snap)
		}
		s.ifMu.Unlock()
	}
	return snap.set[a]
}

type addrSet struct {
	at  time.Time
	set map[netip.Addr]bool
}

func interfaceAddrs() map[netip.Addr]bool {
	set := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return set
	}
	for _, x := range addrs {
		if pn, ok := x.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(pn.IP); ok {
				set[ip.Unmap()] = true
			}
		}
	}
	return set
}

// ownAddrs collects the configured addresses of this node.
func ownAddrs(cfg Config) map[netip.Addr]bool {
	set := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		if a.IsValid() {
			set[a.Unmap().WithZone("")] = true
		}
	}
	add(cfg.Relay)
	add(cfg.Advertise)
	for _, a := range cfg.Own {
		add(a)
	}
	for _, r := range cfg.PeerRanges {
		if r.Prefix.IsSingleIP() {
			add(r.Prefix.Addr())
		}
	}
	return set
}
