package scscf

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Originating requests to a SIP URI of another domain (TS 24.229
// §5.4.3.2). Where such a request goes is the sender's choice, so it never
// goes to a carrier, which takes calls from this network's address on trust
// and is reached only through the routing rules (with their barring and
// charging). The network's own nodes stay reachable this way: a handset
// sends to the URI an application server gave it, such as a conference
// focus (RFC 4579), at that server's address. This host is reachable only
// at this node's SIP listeners, and loopback only in a lab (hostAddr).

// globalNumber is the number in a SIP URI whose user part is a global
// number (RFC 3966 §5.1.4: '+' and digits, visual separators allowed), in
// E.164 without the '+', or "". Any other user part names a user of that
// domain, not a number.
func globalNumber(u *sip.URI, nums routing.Numbers) string {
	n := u.Number()
	if len(n) < 2 || n[0] != '+' || strings.ContainsAny(n, "*#") {
		return ""
	}
	return nums.E164(n)
}

// offnetHop resolves the next hop of a request about to be routed by DNS
// (its topmost Route, else its Request-URI: RFC 3261 §16.6 steps 6 and 7)
// and checks every address it may go to. It returns the destinations to pin
// the request to (pin), so that the addresses checked are the addresses
// used, or the final response to send instead.
func (s *SCSCF) offnetHop(ctx context.Context, m *sip.Message) ([]transport.Target, int, string) {
	hop := m.RequestURI
	if top := m.First(sip.HdrRoute); top != "" {
		a, err := sip.ParseAddr(top)
		if err != nil {
			return nil, 400, "Bad Request (Route)"
		}
		hop = a.URI.String()
	}
	u, err := sip.ParseURI(sip.StripAngle(hop))
	if err != nil || !u.IsSIP() {
		return nil, 416, "Unsupported URI Scheme"
	}
	return s.offnetTargets(ctx, m, &u, s.asEnds(ctx, &u, m))
}

// offnetTargets resolves a URI that a request goes to as a party wrote it
// (by DNS, or as a remote target a party gave) and checks every address
// it may go to (offnetAddr): one refused refuses the URI, whose name is
// then no server's this request may go to. as are the endpoints of the
// application servers whose host the URI names (asEnds).
func (s *SCSCF) offnetTargets(ctx context.Context, m *sip.Message, u *sip.URI, as *endpoints) ([]transport.Target, int, string) {
	if !u.IsSIP() {
		return nil, 416, "Unsupported URI Scheme"
	}
	if s.carrierHost(u.Host) {
		return nil, 403, "Forbidden (carriers are reached through the routing rules)"
	}
	dsts, err := s.Node.E.Res.ResolveKey(ctx, u, "UDP", m.CallID())
	if err != nil || len(dsts) == 0 {
		return nil, 503, "Service Unavailable (next hop does not resolve)"
	}
	for _, d := range dsts {
		if why := s.offnetAddr(ctx, d, as); why != "" {
			return nil, 403, "Forbidden (" + why + ")"
		}
	}
	return dsts, 0, ""
}

// offnetAddr says why a request routed by DNS may not go to a target, or
// returns "". An address of this host that hostAddr refuses is still one
// where an application server the URI names takes its initial requests
// from this node (as: asEnds), at exactly that endpoint.
func (s *SCSCF) offnetAddr(ctx context.Context, d transport.Target, as *endpoints) string {
	ap := netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
	switch {
	case s.noServer(ap.Addr()):
		return "no SIP server's address"
	case s.carrierAddr(ctx, ap):
		return "carriers are reached through the routing rules"
	}
	if why := s.hostAddr(ap, d.Proto); why != "" && !as.has(d) {
		return why
	}
	return ""
}

var (
	v4Compatible   = netip.MustParsePrefix("::/96")           // RFC 4291 §2.5.5.1, deprecated
	v4Translated   = netip.MustParsePrefix("::ffff:0:0:0/96") // SIIT, RFC 2765
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215
	sixToFour      = netip.MustParsePrefix("2002::/16")       // RFC 3056
	sharedSpace    = netip.MustParsePrefix("100.64.0.0/10")   // RFC 6598, carrier-grade NAT
)

// noServer reports whether an address (unmapped) is no SIP server's: no
// one host's (unspecified, multicast, a broadcast address, or reserved:
// 0.0.0.0/8, and 240.0.0.0/4 with 255.255.255.255), one reached on a
// single link only (link-local, or zoned), or an IPv6 address standing for
// an IPv4 one that cannot be checked: the deprecated IPv4-compatible and
// IPv4-translated forms (::/96 but "::" and "::1", and ::ffff:0:0:0/96),
// which a host may take to its own IPv4 stack, and NAT64's local-use
// prefix (RFC 8215), where only the translator knows which bits are the
// IPv4 address. Through NAT64's well-known prefix (RFC 6052) or 6to4 (RFC
// 3056) a request reaches the IPv4 address in the IPv6 one (translated),
// which must then be on the internet (RFC 6052 §3.1), as media's check has
// it, and no SIP server's address either; hostAddr checks it as an address
// of this host. Go sends UDP to a broadcast address, which every host of
// the link takes, this one too. A zone scopes link-local and multicast
// addresses, and would get past the checks that compare addresses, zones
// included: "::" with a zone is no unspecified address to them, yet the
// kernel connects to it on loopback. An IPv4-mapped address loses its zone
// when it is unmapped, here and in the resolver alike, so the address
// checked is still the one used.
func (s *SCSCF) noServer(a netip.Addr) bool {
	switch {
	case !a.IsValid(), a.Zone() != "", a.IsUnspecified(), a.IsMulticast(), a.IsLinkLocalUnicast():
		return true
	case a.Is4():
		b := a.As4()
		return b[0] == 0 || b[0] >= 240 || s.hostAddrs.broadcast(a)
	case v4Compatible.Contains(a) && !a.IsLoopback(), v4Translated.Contains(a), nat64LocalUse.Contains(a):
		return true
	}
	if v4, ok := translated(a); ok {
		return !public(v4) || s.noServer(v4)
	}
	return false
}

// translated is the IPv4 address an IPv6 one leads to through a translator
// or a tunnel that takes it from the address itself: NAT64's well-known
// prefix (RFC 6052 §2.2) and 6to4 (RFC 3056 §2).
func translated(a netip.Addr) (netip.Addr, bool) {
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

// reached is the address a request to an address (unmapped) reaches: the
// IPv4 address an IPv6 one leads to through a translator or a tunnel
// (translated), else the address itself.
func reached(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if v4, ok := translated(a); ok {
		return v4
	}
	return a
}

// public reports whether an IPv4 address is one on the internet: global
// unicast, and neither private nor shared (RFC 6598).
func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !sharedSpace.Contains(a)
}

// hostAddr says why a request routed by DNS may not go to an address of
// this host (unmapped) over a transport, or returns "". Such a request is
// relayed traffic, which never goes to loopback or to this node's own
// addresses, where the host's other services listen: a
// database, Diameter, HTTP, SSH. This node's SIP listeners stay reachable,
// over their own transport, since an untracked dialog's remote target is
// often the Contact of its application server, SMS server or SIP accounts.
// A node whose every listener is on loopback is a lab or a test, where
// every party runs on this host already, so loopback stays reachable
// there. An IPv6 address leading to an IPv4 one (translated) is checked as
// that IPv4 address too.
func (s *SCSCF) hostAddr(ap netip.AddrPort, proto string) string {
	if v4, ok := translated(ap.Addr()); ok {
		if why := s.hostAddr(netip.AddrPortFrom(v4, ap.Port()), proto); why != "" {
			return why
		}
	}
	h := s.listenersAt(ap, proto)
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

// lanHost reports whether an address (unmapped) that a request from outside
// the core (carrierSent) goes to over a transport is a host of the core's
// networks that is not the core's: a private (RFC 1918), shared (RFC 6598)
// or unique local (RFC 4193) address, or one of a network this host is on,
// where the core's own servers are (an HSS, a database, a gateway), which
// take what comes from this node on trust. Such an address is the core's
// when it is a signalling node's (proxy.Engine.CoreAddr: this node's
// listeners, its cluster peers, sip_guard.trusted), a carrier's
// (carrierAddr), or one of this node's SIP listeners; loopback and this
// node's other addresses are hostAddr's. An IPv6 address leading to an
// IPv4 one (translated) is checked as that IPv4 address. The core's other
// nodes are not held to their SIP ports: which ports those are is not
// known here (a cluster peer publishes some of its listeners only, and an
// earlier version others), and a request across a trunk reaches the core's
// servers at their own SIP ports, whatever they are.
func (s *SCSCF) lanHost(ctx context.Context, ap netip.AddrPort, proto string) bool {
	a := reached(ap.Addr())
	switch {
	case a.IsLoopback(), public(a) && !s.hostAddrs.onLink(a):
		return false
	case s.Node.E.CoreAddr(a), s.listenersAt(netip.AddrPortFrom(a, ap.Port()), proto).sip, s.carrierAddr(ctx, ap):
		return false
	}
	return true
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
// or advertise, and every other address of this host (a tunnel's, another
// network's), where the host's services bound to every address listen as
// well. A listener bound to an unspecified address takes requests at every
// address of this host of its family, or of both for "::", which Go opens
// dual-stack. A listener takes only requests of its transport (listens):
// another service may have its port over the other protocol.
func (s *SCSCF) listenersAt(ap netip.AddrPort, proto string) listenedAt {
	a, port := ap.Addr(), ap.Port()
	h := listenedAt{lab: true}
	n := 0
	for _, node := range s.Node.E.Nodes() {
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
				h.sip = h.sip || ours && l.Cfg.Addr.Port() == port && (a.Is4() || b.Is6())
			case b == a:
				h.own = true
				h.sip = h.sip || ours && l.Cfg.Addr.Port() == port
			}
			if advertised && adv == a {
				h.own = true
				h.sip = h.sip || ours && l.Port() == int(port)
			}
		}
	}
	h.lab = h.lab && n > 0
	if !h.own && !a.IsLoopback() {
		h.own = s.hostAddrs.has(a)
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

// hostAddrs are this host's interface addresses, the networks they are on
// and the broadcast addresses of its IPv4 networks, read again every ten
// seconds since addresses come and go (DHCP, a floating address). A failed
// read keeps those known. Requests read them from a snapshot: the first
// read is waited for, as its callers need it, and then the one request
// that finds the snapshot old reads them again while the others use it as
// it is, so no request waits on another's read (two netlink dumps), and no
// lock is held while reading.
type hostAddrs struct {
	cur     atomic.Pointer[addrSnapshot]
	reading atomic.Bool
	lookup  func() ([]net.Addr, error) // net.InterfaceAddrs when nil (setLookup)
}

// addrSnapshot is what one read of the interfaces found, and until when it
// is current.
type addrSnapshot struct {
	set, bcast map[netip.Addr]bool
	nets       []netip.Prefix
	until      time.Time
}

func (h *hostAddrs) has(a netip.Addr) bool { return h.current().set[a] }

// onLink reports whether an address is on a network of this host's
// interfaces (linkNet).
func (h *hostAddrs) onLink(a netip.Addr) bool {
	for _, n := range h.current().nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// linkNet is the network of an interface address with a prefix of ones
// bits, when other hosts are on it: not for loopback or link-local
// addresses (noServer refuses those), nor an address alone (/32, /128).
// A network wider than a /16 of IPv4 or a /48 of IPv6 is taken for none:
// that is more likely a mask written wrong than hosts this one shares a
// link with.
func linkNet(ip netip.Addr, ones int) (netip.Prefix, bool) {
	least := 16
	if ip.Is6() {
		least = 48
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ones < least || ones >= ip.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, ones).Masked(), true
}

// broadcast reports whether an IPv4 address is a broadcast address of a
// network of this host: the last address of one of /30 or wider, as Linux
// takes it, and its first address, which Linux before 5.14 takes as a
// broadcast address too (later ones let it be a host's, which in practice
// none is).
func (h *hostAddrs) broadcast(a netip.Addr) bool { return h.current().bcast[a] }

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
		return &addrSnapshot{set: prev.set, bcast: prev.bcast, nets: prev.nets, until: until}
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
		if n, ok := linkNet(ip, ones); ok && bits != 0 {
			next.nets = append(next.nets, n)
		}
	}
	return next
}

// carrierHost reports whether host (as a URI writes it) is the name of a
// trunk's address, enabled or not. An address that is an IP literal is
// matched with its port, by carrierAddr.
func (s *SCSCF) carrierHost(host string) bool {
	h := dnsName(host)
	for _, t := range s.Cfg().Routing.Trunks {
		if n := trunkName(t); n != "" && n == h {
			return true
		}
	}
	return false
}

// trunkName is the host of a trunk's address when it is a name, as DNS
// compares names (dnsName), or "" when it is an IP literal. Such a host is
// not all the carrier's when the trunk shares it (trunkHasAddr): only some
// of its ports are, so it is matched by address and port, never by name.
func trunkName(t config.Trunk) string {
	if _, isIP := trunkIP(t); isIP {
		return ""
	}
	return dnsName(trunkDomain(t))
}

// dnsName is a host name as DNS compares names: case does not matter (RFC
// 4343), and a trailing dot only says that the name is fully qualified
// (RFC 1034 §3.1), so "sbc.carrier.example." is the carrier's name too.
func dnsName(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// carrierAddr reports whether a trunk, enabled or not, has this address
// (trunkHas): as its own address, or one its name resolves to, every port
// of it unless the trunk shares the host, or among its inbound addresses
// (an ip:port entry only with that port).
func (s *SCSCF) carrierAddr(ctx context.Context, ap netip.AddrPort) bool {
	for _, t := range s.Cfg().Routing.Trunks {
		if s.trunkHas(ctx, t, ap) {
			return true
		}
	}
	return false
}

// trunkIP is a trunk's address when it is an IP literal.
func trunkIP(t config.Trunk) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.Trim(trunkDomain(t), "[]"))
	return ip.Unmap(), err == nil
}

// refuseLeg answers an originating request the routing will not send on,
// closing its call leg as a routing rejection does.
func (s *SCSCF) refuseLeg(r *proxy.Request, leg string, code int, reason string) {
	if r.In.Method == sip.MethodInvite && r.OnDone == nil {
		s.watchLeg(r, leg)
	}
	r.Reply(code, reason, nil)
}
