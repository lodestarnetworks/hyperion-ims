// Package hostaddr identifies destinations that cannot serve a relayed
// SIP request (NoServer) and addresses that belong to this host (Host.Has).
// The proxy checks these before sending to avoid reaching unrelated local
// services. See CONTRIBUTING.md for the trust boundaries.
package hostaddr

import (
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

var (
	v4Compatible   = netip.MustParsePrefix("::/96")           // RFC 4291 §2.5.5.1, deprecated
	v4Translated   = netip.MustParsePrefix("::ffff:0:0:0/96") // SIIT, RFC 2765
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215
	sixToFour      = netip.MustParsePrefix("2002::/16")       // RFC 3056
	sharedSpace    = netip.MustParsePrefix("100.64.0.0/10")   // RFC 6598, carrier-grade NAT
)

// NoServer reports whether an address is no SIP server's: no one host's
// (unspecified, multicast, a broadcast address of this host's networks, or
// reserved: 0.0.0.0/8, and 240.0.0.0/4 with 255.255.255.255), one reached
// on a single link only (link-local, or zoned), or an IPv6 address standing
// for an IPv4 one that cannot be checked: the deprecated IPv4-compatible
// and IPv4-translated forms (::/96 but "::" and "::1", and
// ::ffff:0:0:0/96), which a host may take to its own IPv4 stack, and
// NAT64's local-use prefix (RFC 8215), where only the translator knows
// which bits are the IPv4 address. Through NAT64's well-known prefix (RFC
// 6052) or 6to4 (RFC 3056) a request reaches the IPv4 address in the IPv6
// one (Translated), which must then be on the internet (RFC 6052 §3.1)
// and no SIP server's address either. Go sends UDP to a broadcast
// address, which every host of the link takes, this one too. A zone
// scopes link-local and multicast addresses, and would get past the
// checks that compare addresses, zones included: "::" with a zone is no
// unspecified address to them, yet the kernel connects to it on loopback.
// An IPv4-mapped address is checked as the IPv4 address it maps, and its
// zone, which unmapping drops, refuses it first. A nil Host knows no
// broadcast address.
func (h *Host) NoServer(a netip.Addr) bool {
	if a.Zone() != "" {
		return true
	}
	a = a.Unmap()
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsMulticast(), a.IsLinkLocalUnicast():
		return true
	case a.Is4():
		b := a.As4()
		return b[0] == 0 || b[0] >= 240 || h != nil && h.Broadcast(a)
	case v4Compatible.Contains(a) && !a.IsLoopback(), v4Translated.Contains(a), nat64LocalUse.Contains(a):
		return true
	}
	if v4, ok := Translated(a); ok {
		return !Public(v4) || h.NoServer(v4)
	}
	return false
}

// Translated is the IPv4 address an IPv6 one leads to through a translator
// or a tunnel that takes it from the address itself: NAT64's well-known
// prefix (RFC 6052 §2.2) and 6to4 (RFC 3056 §2).
func Translated(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() || a.Is4In6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case nat64WellKnown.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// Public reports whether an IPv4 address is one on the internet: global
// unicast, and neither private nor shared (RFC 6598).
func Public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !sharedSpace.Contains(a)
}

// Listens reports whether a listener of one transport takes the requests
// sent to its port over another: UDP over UDP, plain TCP over any listener
// on a TCP port (TLS and WebSocket ones run over TCP as well), and TLS, WS
// and WSS over their own only.
func Listens(listener, target string) bool {
	l, t := strings.ToUpper(listener), strings.ToUpper(target)
	switch t {
	case "":
		t = "UDP"
	case "TCP":
		return L4(l) == "TCP"
	}
	return l == t
}

// L4 is the transport protocol a SIP transport runs over: TLS and
// WebSockets over TCP.
func L4(proto string) string {
	switch p := strings.ToUpper(proto); p {
	case "TCP", "TLS", "WS", "WSS":
		return "TCP"
	case "":
		return "UDP"
	default:
		return p
	}
}

// Host is this host's interface addresses, and the broadcast addresses of
// its IPv4 networks, read again every ten seconds since addresses come and
// go (DHCP, a floating address). A failed read keeps those known. Requests
// read them from a snapshot: the first read is waited for, as its callers
// need it, and then the one request that finds the snapshot old reads them
// again while the others use it as it is, so no request waits on another's
// read (two netlink dumps), and no lock is held while reading. The zero
// value is ready to use.
type Host struct {
	cur     atomic.Pointer[snapshot]
	reading atomic.Bool
	lookup  atomic.Pointer[func() ([]net.Addr, error)] // net.InterfaceAddrs when nil (SetLookup)
}

// snapshot is what one read of the interfaces found, and until when it is
// current.
type snapshot struct {
	set, bcast map[netip.Addr]bool
	until      time.Time
}

// Has reports whether an address (unmapped) is one of this host's
// interface addresses.
func (h *Host) Has(a netip.Addr) bool { return h.current().set[a.Unmap()] }

// Broadcast reports whether an IPv4 address is a broadcast address of a
// network of this host: the last address of one of /30 or wider, as Linux
// takes it, and its first address, which Linux before 5.14 takes as a
// broadcast address too (later ones let it be a host's, which in practice
// none is).
func (h *Host) Broadcast(a netip.Addr) bool { return h.current().bcast[a.Unmap()] }

// SetLookup replaces how the addresses are read (nil: the interfaces'),
// and forgets those known, so that the next check reads them that way.
// Tests use it to give the host addresses it does not have.
func (h *Host) SetLookup(lookup func() ([]net.Addr, error)) {
	if lookup == nil {
		h.lookup.Store(nil)
	} else {
		h.lookup.Store(&lookup)
	}
	h.cur.Store(nil)
}

// current is the snapshot to use: read now when there is none, read again
// by this caller when it is old and no other caller is reading it.
func (h *Host) current() *snapshot {
	cur := h.cur.Load()
	if cur == nil {
		next := h.read(nil)
		if h.cur.CompareAndSwap(nil, next) {
			return next
		}
		if cur = h.cur.Load(); cur == nil {
			return next // forgotten again meanwhile (SetLookup)
		}
		return cur
	}
	if time.Now().After(cur.until) && h.reading.CompareAndSwap(false, true) {
		defer h.reading.Store(false)
		next := h.read(cur)
		// Unless SetLookup forgot the snapshot meanwhile.
		if h.cur.CompareAndSwap(cur, next) {
			return next
		}
	}
	return cur
}

// read reads the addresses; when that fails, those of prev stay current.
func (h *Host) read(prev *snapshot) *snapshot {
	lookup := net.InterfaceAddrs
	if f := h.lookup.Load(); f != nil {
		lookup = *f
	}
	until := time.Now().Add(10 * time.Second)
	addrs, err := lookup()
	if err != nil && prev != nil {
		return &snapshot{set: prev.set, bcast: prev.bcast, until: until}
	}
	next := &snapshot{set: map[netip.Addr]bool{}, bcast: map[netip.Addr]bool{}, until: until}
	for _, x := range addrs {
		p, ok := x.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(p.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		next.set[ip] = true
		ones, bits := p.Mask.Size()
		if bits == 128 && ip.Is4() {
			ones -= 96 // an IPv4 address in its IPv6 form
		}
		if ip.Is4() && bits != 0 && ones >= 0 && ones <= 30 {
			b := ip.As4()
			host := uint32(1)<<(32-ones) - 1
			v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			for _, w := range []uint32{v | host, v &^ host} {
				next.bcast[netip.AddrFrom4([4]byte{byte(w >> 24), byte(w >> 16), byte(w >> 8), byte(w)})] = true
			}
		}
	}
	return next
}
