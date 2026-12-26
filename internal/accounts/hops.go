package accounts

import (
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Where this function sends a subsequent request to a next hop it resolves
// itself (the first entry of a dialog's route set, or the remote target of
// a party reached with none), the address is checked first, as the S-CSCF
// checks the remote targets it relays to: relayed traffic never goes to an
// address no SIP server has, nor to loopback or this node's own addresses
// but at its SIP listeners, where the host's other services listen (a
// database, Diameter, HTTP, SSH). A node whose every listener is on
// loopback is a lab or a test, where every party runs on this host, so
// loopback stays reachable there. The request is then pinned to the
// addresses so checked, so the address checked is the address used.

var (
	v4Compatible   = netip.MustParsePrefix("::/96")           // RFC 4291 §2.5.5.1, deprecated
	v4Translated   = netip.MustParsePrefix("::ffff:0:0:0/96") // SIIT, RFC 2765
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215
	sixToFour      = netip.MustParsePrefix("2002::/16")       // RFC 3056
	sharedSpace    = netip.MustParsePrefix("100.64.0.0/10")   // RFC 6598, carrier-grade NAT
)

// hopRefused says why a request may not go to a resolved next hop, or
// returns "".
func (a *Accounts) hopRefused(d transport.Target) string {
	ap := netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
	if a.noServer(ap.Addr()) {
		return "no SIP server's address"
	}
	return a.hostAddr(ap, d.Proto)
}

// noServer reports whether an address (unmapped) is no SIP server's: no
// one host's (unspecified, multicast, a broadcast address, or reserved:
// 0.0.0.0/8, and 240.0.0.0/4 with 255.255.255.255), one reached on a
// single link only (link-local, or zoned), or an IPv6 address standing for
// an IPv4 one that cannot be checked: the deprecated IPv4-compatible and
// IPv4-translated forms, which a host may take to its own IPv4 stack, and
// NAT64's local-use prefix (RFC 8215), where only the translator knows
// which bits are the IPv4 address. Through NAT64's well-known prefix (RFC
// 6052) or 6to4 (RFC 3056) a request reaches the IPv4 address in the IPv6
// one (translated), which must then be on the internet and no SIP server's
// address either. A zone would get past the checks that compare
// addresses, so a zoned address is refused outright.
func (a *Accounts) noServer(ip netip.Addr) bool {
	switch {
	case !ip.IsValid(), ip.Zone() != "", ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalUnicast():
		return true
	case ip.Is4():
		b := ip.As4()
		return b[0] == 0 || b[0] >= 240 || a.hostAddrs.broadcast(ip)
	case v4Compatible.Contains(ip) && !ip.IsLoopback(), v4Translated.Contains(ip), nat64LocalUse.Contains(ip):
		return true
	}
	if v4, ok := translated(ip); ok {
		return !public(v4) || a.noServer(v4)
	}
	return false
}

// translated is the IPv4 address an IPv6 one leads to through a translator
// or a tunnel that takes it from the address itself: NAT64's well-known
// prefix (RFC 6052 §2.2) and 6to4 (RFC 3056 §2).
func translated(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() || ip.Is4In6() {
		return netip.Addr{}, false
	}
	b := ip.As16()
	switch {
	case nat64WellKnown.Contains(ip):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(ip):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// public reports whether an IPv4 address is one on the internet: global
// unicast, and neither private nor shared (RFC 6598).
func public(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedSpace.Contains(ip)
}

// hostAddr says why a relayed request may not go to an address of this
// host (unmapped) over a transport, or returns "". This node's SIP
// listeners stay reachable over their own transport: a dialog's next hop
// is often the S-CSCF beside this function. An IPv6 address leading to an
// IPv4 one (translated) is checked as that IPv4 address too.
func (a *Accounts) hostAddr(ap netip.AddrPort, proto string) string {
	if v4, ok := translated(ap.Addr()); ok {
		if why := a.hostAddr(netip.AddrPortFrom(v4, ap.Port()), proto); why != "" {
			return why
		}
	}
	h := a.listenersAt(ap, proto)
	switch {
	case h.sip:
		return ""
	case ap.Addr().IsLoopback():
		if h.lab {
			return ""
		}
		return "a loopback address"
	case h.own:
		return "this node's address outside its SIP listeners"
	}
	return ""
}

// listenedAt is what this node's SIP listeners say of an address.
type listenedAt struct {
	sip bool // one of them takes requests there
	own bool // it is an address of this node
	lab bool // every one is bound to loopback, and advertises no other address
}

// listenersAt looks at the listeners of every function of this node (they
// share its engine) for an address (unmapped) that a request goes to over
// a transport. This node's addresses are those its listeners are bound to
// or advertise, and every other address of this host, where the host's
// services bound to every address listen as well. A listener bound to an
// unspecified address takes requests at every address of this host of its
// family, or of both for "::", which Go opens dual-stack. A listener takes
// only requests of its transport (listens): another service may have its
// port over the other protocol.
func (a *Accounts) listenersAt(ap netip.AddrPort, proto string) listenedAt {
	ip, port := ap.Addr(), ap.Port()
	h := listenedAt{lab: true}
	n := 0
	var nodes []*proxy.Node
	if a.Node != nil && a.Node.E != nil {
		nodes = a.Node.E.Nodes()
	}
	for _, node := range nodes {
		for _, l := range node.Listeners() {
			n++
			b := l.Cfg.Addr.Addr().Unmap()
			adv, err := netip.ParseAddr(strings.Trim(l.Cfg.Advertise, "[]"))
			advertised := err == nil
			adv = adv.Unmap()
			h.lab = h.lab && b.IsLoopback() && (l.Cfg.Advertise == "" || advertised && adv.IsLoopback())
			ours := listens(l.Cfg.Proto, proto)
			switch {
			case b.IsUnspecified():
				h.sip = h.sip || ours && l.Cfg.Addr.Port() == port && (ip.Is4() || b.Is6())
			case b == ip:
				h.own = true
				h.sip = h.sip || ours && l.Cfg.Addr.Port() == port
			}
			if advertised && adv == ip {
				h.own = true
				h.sip = h.sip || ours && l.Port() == int(port)
			}
		}
	}
	h.lab = h.lab && n > 0
	if !h.own && !ip.IsLoopback() {
		h.own = a.hostAddrs.has(ip)
	}
	return h
}

// listens reports whether a listener of one transport takes the requests
// sent to its port over another: UDP over UDP, plain TCP over any listener
// on a TCP port (TLS and WebSocket ones run over TCP as well), and TLS, WS
// and WSS over their own only.
func listens(listener, target string) bool {
	l, t := strings.ToUpper(listener), strings.ToUpper(target)
	switch t {
	case "":
		t = "UDP"
	case "TCP":
		return l4(l) == "TCP"
	}
	return l == t
}

// l4 is the transport protocol a SIP transport runs over: TLS and
// WebSockets over TCP.
func l4(proto string) string {
	switch p := strings.ToUpper(proto); p {
	case "TCP", "TLS", "WS", "WSS":
		return "TCP"
	case "":
		return "UDP"
	default:
		return p
	}
}

// hostAddrs are this host's interface addresses, and the broadcast
// addresses of its IPv4 networks, read again every ten seconds since
// addresses come and go (DHCP, a floating address). A failed read keeps
// those known. Requests read them from a snapshot: the first read is
// waited for, as its callers need it, and then the one request that finds
// the snapshot old reads them again while the others use it as it is, so
// no request waits on another's read, and no lock is held while reading.
type hostAddrs struct {
	cur     atomic.Pointer[addrSnapshot]
	reading atomic.Bool
	lookup  func() ([]net.Addr, error) // net.InterfaceAddrs when nil (setLookup)
}

// addrSnapshot is what one read of the interfaces found, and until when it
// is current.
type addrSnapshot struct {
	set, bcast map[netip.Addr]bool
	until      time.Time
}

func (h *hostAddrs) has(ip netip.Addr) bool { return h.current().set[ip] }

// broadcast reports whether an IPv4 address is a broadcast address of a
// network of this host: the last address of one of /30 or wider, as Linux
// takes it, and its first address, which Linux before 5.14 takes as a
// broadcast address too.
func (h *hostAddrs) broadcast(ip netip.Addr) bool { return h.current().bcast[ip] }

// setLookup replaces how the addresses are read, and forgets those known,
// so that the next request reads them that way.
func (h *hostAddrs) setLookup(lookup func() ([]net.Addr, error)) {
	h.lookup = lookup
	h.cur.Store(nil)
}

// current is the snapshot to use: read now when there is none, read again
// by this caller when it is old and no other caller is reading it.
func (h *hostAddrs) current() *addrSnapshot {
	cur := h.cur.Load()
	if cur == nil {
		next := h.read(nil)
		if h.cur.CompareAndSwap(nil, next) {
			return next
		}
		if cur = h.cur.Load(); cur == nil {
			return next // forgotten again meanwhile (setLookup)
		}
		return cur
	}
	if time.Now().After(cur.until) && h.reading.CompareAndSwap(false, true) {
		defer h.reading.Store(false)
		next := h.read(cur)
		// Unless setLookup forgot the snapshot meanwhile.
		if h.cur.CompareAndSwap(cur, next) {
			return next
		}
	}
	return cur
}

// read reads the addresses; when that fails, those of prev stay current.
func (h *hostAddrs) read(prev *addrSnapshot) *addrSnapshot {
	lookup := h.lookup
	if lookup == nil {
		lookup = net.InterfaceAddrs
	}
	until := time.Now().Add(10 * time.Second)
	addrs, err := lookup()
	if err != nil && prev != nil {
		return &addrSnapshot{set: prev.set, bcast: prev.bcast, until: until}
	}
	next := &addrSnapshot{set: map[netip.Addr]bool{}, bcast: map[netip.Addr]bool{}, until: until}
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
