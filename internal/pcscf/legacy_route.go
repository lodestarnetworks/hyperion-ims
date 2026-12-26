package pcscf

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Dialogs a handset began before route signing (dialog_route.go) was in
// use carry this P-CSCF's handset-facing Record-Route entry unsigned, and
// a route set does not change for the life of its dialog (RFC 3261
// §12.2.1.1): the handset sends that entry until the dialog ends. Refused
// outright, the calls in progress at the upgrade would lose the handset's
// BYE (so neither the far leg nor its charging would end), and every
// refresh of the handsets' reg event and message waiting subscriptions
// would fail.
//
// legacyWindow lets such requests through for a bounded time after the
// first start with route signing only: Start made the key (there was
// none, so every dialog in progress was set up without one). It covers
// the registrations restored from the snapshot, until the latest of their
// expiries and at most scscf.registration.max after the start. Only
// SUBSCRIBE, NOTIFY and BYE pass (refreshes, notifications and the end of
// a call), only when no entry of the request is signed, only through the
// security association or flow of a registration it covers, and only on
// their way to a node of the core with the rest of their route in the
// core or at a carrier (coreHop): every such dialog continues there, at
// the S-CSCF's Record-Route entry or, in a reg event subscription, at the
// S-CSCF's Contact, and its route set holds only the core's nodes and, on
// a call through a trunk, the carrier's. Anywhere else would make the
// P-CSCF, or the core node it reaches, a relay that sends what a handset
// writes from the core's address. Later starts find the key and have no
// window.
type legacyWindow struct {
	until    time.Time
	impis    map[string]bool // private identities of the restored registrations
	contacts map[string]bool // their contacts (for a registration without a private identity)
}

// openLegacyWindow opens the window for the registrations restored at the
// first start with route signing; limit is scscf.registration.max.
func (p *PCSCF) openLegacyWindow(restored []UE, now time.Time, limit time.Duration) {
	w := &legacyWindow{impis: map[string]bool{}, contacts: map[string]bool{}}
	for _, u := range restored {
		if u.Expires.After(w.until) {
			w.until = u.Expires
		}
		if u.IMPI != "" {
			w.impis[u.IMPI] = true
		} else if u.ContactKey != "" {
			w.contacts[u.ContactKey] = true
		}
	}
	if limit > 0 && w.until.After(now.Add(limit)) {
		w.until = now.Add(limit)
	}
	if !w.until.After(now) {
		return
	}
	p.legacy.Store(w)
	p.Log.Info("P-CSCF lets handsets registered before route signing carry on their earlier dialogs (SUBSCRIBE, NOTIFY and BYE with an unsigned route) until their registrations expire",
		"until", w.until.UTC().Format(time.RFC3339), "registrations", len(restored))
}

// legacyRoute decides on a handset's request in a dialog that no signed
// entry vouches for (handsetRoute answered 481); out is the request as it
// is to leave, without this node's own Route entries. pass is true when it
// is one of a dialog begun before route signing that the window lets
// through. offCore is true when it is one the window covers but its route
// leaves the core (coreHop): it is refused all the same.
func (p *PCSCF) legacyRoute(m *sip.Message, popped []sip.Addr, out *sip.Message) (pass, offCore bool) {
	w := p.legacy.Load()
	if w == nil || m.Recv == nil || m.Recv.Loopback {
		return false, false
	}
	switch m.Method {
	case sip.MethodSubscribe, sip.MethodNotify, sip.MethodBye:
	default:
		return false, false
	}
	if !time.Now().Before(w.until) {
		if p.legacy.CompareAndSwap(w, nil) {
			p.Log.Info("P-CSCF window for dialogs begun before route signing closed")
		}
		return false, false
	}
	if len(popped) == 0 || !popped[0].URI.HasParam("ue") {
		return false, false
	}
	for _, a := range popped {
		if a.URI.HasParam(routeParam) {
			return false, false
		}
	}
	serviceRoute, ok := p.throughRestored(w, m)
	if !ok {
		return false, false
	}
	if !p.coreHop(out, serviceRoute) {
		return false, true
	}
	return true, false
}

// throughRestored reports whether a message came through the security
// association, or without IPsec the flow, of a registration the window
// covers, and gives that registration's Service-Route. A registration
// made with IPsec is held to its associations (TS 33.203 §7.1): its
// address and port alone vouch for nothing.
func (p *PCSCF) throughRestored(w *legacyWindow, m *sip.Message) (serviceRoute []string, ok bool) {
	local, src := m.Recv.Local, m.Recv.Src
	conn, _ := m.Recv.Conn.(*transport.Conn)
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, u := range p.ues.byIP[src.Addr().Unmap()] {
		if covered := u.IMPI != "" && w.impis[u.IMPI] || u.IMPI == "" && w.contacts[u.ContactKey]; !covered {
			continue
		}
		protected := false
		for _, sa := range []*ipsec.SA{u.SA, u.NextSA, u.RetiringSA} {
			if sa == nil {
				continue
			}
			protected = true
			if matchesAssociation(sa, local, src) {
				return slices.Clone(u.ServiceRoute), true
			}
		}
		if !protected && sameFlow(u, src, conn) {
			return slices.Clone(u.ServiceRoute), true
		}
	}
	return nil, false
}

// coreHop reports whether a request goes on to a node of the network's own
// core, and from there only to nodes of the core or to a carrier. Its next
// hop is the first Route entry left once this node's own are removed or,
// with none, the Request-URI (RFC 3261 §16.6 steps 6 and 7, as
// proxy.Node.nextHops finds it; maddr plays no part there), and it must be
// a node of the core (coreURI). A proxy removes only its own entries and
// follows the next one (RFC 3261 §16.4, §16.6), so the node there would
// send the request on along whatever route the handset wrote behind it:
// every later entry must be a node of the core too, or the carrier of a
// configured trunk (carrierURI), whose own Record-Route entries end the
// route set of a call through it. An entry of the core must be a loose
// router's (lr), as every Record-Route entry the core's nodes write is:
// the hop before a strict router puts the strict router's entry in the
// Request-URI and moves the Request-URI, which nothing here checks, into
// the route (RFC 3261 §16.6 step 6), and the core node there follows it
// unless it takes that Request-URI for its own Record-Route entry (§16.4).
// A carrier's entry may lack lr: the request then goes to the carrier, as
// in a dialog through a carrier that routes strictly. Names are compared
// and never looked up: a name this node does not know is refused, whatever
// it resolves to.
func (p *PCSCF) coreHop(out *sip.Message, serviceRoute []string) bool {
	hosts := p.coreHosts(serviceRoute)
	routes := out.Values(sip.HdrRoute)
	if len(routes) == 0 {
		u, err := sip.ParseURI(sip.StripAngle(out.RequestURI))
		return err == nil && p.coreURI(&u, hosts)
	}
	// nextHops takes the first value of the first Route field. Were that
	// empty, the request would go to its Request-URI, and the node there
	// could take the entries behind for a strict router's route (RFC 3261
	// §16.4) and follow them.
	if out.First(sip.HdrRoute) != routes[0] {
		return false
	}
	cfg := p.Cfg()
	for i, v := range routes {
		a, err := sip.ParseAddr(v)
		if err != nil {
			return false
		}
		switch {
		case p.coreURI(&a.URI, hosts):
			// lr in any case, with or without a value, as nextHops reads it.
			if !a.URI.HasParam("lr") {
				return false
			}
		case i == 0 || !carrierURI(cfg, &a.URI):
			return false
		}
	}
	return true
}

// coreURI reports whether a URI names a node of the core: a SIP URI whose
// host is an address the engine counts as core (proxy.Engine.CoreAddr) or
// one of hosts, the hosts this node knows for the core's nodes
// (coreHosts).
func (p *PCSCF) coreURI(u *sip.URI, hosts []string) bool {
	if !u.IsSIP() {
		return false
	}
	if ip, ok := u.IP(); ok && p.Node != nil && p.Node.E.CoreAddr(ip) {
		return true
	}
	host := canonHost(u.HostAddr())
	return host != "" && slices.Contains(hosts, host)
}

// carrierURI reports whether a URI names the carrier of a configured trunk,
// as the S-CSCF tells a carrier's addresses apart: the host of the trunk's
// address, or one of its inbound addresses (an IP or prefix; an ip:port
// entry only with that port). Trunks count enabled or not, since a call
// set up through one outlives a change to it. No address of a carrier is
// unspecified, multicast or link-local, whatever inbound_ips spans.
func carrierURI(cfg *config.Config, u *sip.URI) bool {
	if cfg == nil || !u.IsSIP() {
		return false
	}
	host := canonHost(u.HostAddr())
	ip, isIP := u.IP()
	ip = ip.Unmap()
	if host == "" || isIP && (ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast()) {
		return false
	}
	for _, t := range cfg.Routing.Trunks {
		if h := trunkHost(t.Address); h != "" && h == host {
			return true
		}
		if !isIP {
			continue
		}
		for _, c := range t.InboundIPs {
			if ap, err := netip.ParseAddrPort(c); err == nil {
				if ap.Addr().Unmap() == ip && int(ap.Port()) == u.PortOrDefault() {
					return true
				}
				continue
			}
			if pf, err := netip.ParsePrefix(config.CIDR(c)); err == nil && pf.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// trunkHost is the host of a trunk's address (host[:port] or a SIP URI),
// as canonHost gives it, or "" when the address makes no SIP URI.
func trunkHost(address string) string {
	u, err := sip.ParseURI("sip:" + strings.TrimPrefix(strings.TrimPrefix(address, "sip:"), "sips:"))
	if err != nil {
		return ""
	}
	return canonHost(u.HostAddr())
}

// coreHosts lists, as canonHost gives them, the hosts this node knows for
// the core's nodes: its own listeners' (bound or advertised), the S-CSCF's
// name (its Contact in a reg event subscription, its Service-Route) and
// aliases, the Service-Route of the registration the request came
// through, the E-CSCF emergency calls go to (a node of the core, TS
// 23.167), and the cluster's pools (which resolve to its live nodes only)
// and peers.
func (p *PCSCF) coreHosts(serviceRoute []string) []string {
	var hosts []string
	add := func(h string) {
		h = canonHost(h)
		if ip, err := netip.ParseAddr(h); h == "" || err == nil && ip.IsUnspecified() {
			return
		}
		hosts = append(hosts, h)
	}
	addURI := func(v string) {
		if a, err := sip.ParseAddr(v); err == nil && a.URI.IsSIP() {
			add(a.URI.HostAddr())
		}
	}
	if p.Node != nil {
		for _, n := range p.Node.E.Nodes() {
			for _, l := range n.Listeners() {
				add(l.Cfg.Advertise)
				if a := l.Cfg.Addr.Addr(); a.IsValid() {
					add(a.String())
				}
			}
		}
	}
	for _, v := range serviceRoute {
		addURI(v)
	}
	cfg := p.Cfg()
	if cfg == nil {
		return hosts
	}
	addURI(cfg.SCSCF.Name)
	for _, al := range cfg.SCSCF.Aliases {
		addURI("sip:" + strings.TrimSpace(al))
	}
	if e := cfg.PCSCF.Emergency; e.Enabled {
		addURI(e.ECSCF)
	}
	if c := cfg.Cluster; c.Enabled {
		for _, pool := range []string{c.Pools.SCSCF, c.Pools.ICSCF, c.Pools.TAS, c.Pools.Accounts} {
			add(pool)
		}
		for _, peer := range c.Peers {
			if host, _, err := net.SplitHostPort(peer); err == nil {
				add(host)
			}
		}
	}
	return hosts
}

// canonHost is a host as routing tells hosts apart: an address in its
// canonical form, a name in lower case.
func canonHost(h string) string {
	h = strings.Trim(strings.TrimSpace(h), "[]")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(h)
}

// sameFlow reports whether a message came from where a registration was
// made: its source address and port, or its stream connection.
func sameFlow(u *UE, src netip.AddrPort, conn *transport.Conn) bool {
	return u.Src.Addr().Unmap() == src.Addr().Unmap() && u.Src.Port() == src.Port() || conn != nil && u.conn == conn
}

// countUnsigned counts a request the legacy window let through.
func (p *PCSCF) countUnsigned(method string) {
	if p.unsignedRoutes != nil {
		p.unsignedRoutes.With(method).Inc()
	}
}
