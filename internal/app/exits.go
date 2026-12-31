package app

import (
	"net/netip"
	"slices"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// shareExits lets the cores send requests to carriers through one another,
// where a trunk's listener is on a floating address (scscf/exit.go), and tells
// the engine where the core that holds such an address can be reached.
func (a *App) shareExits(cl *cluster.Cluster) {
	if a.S == nil || a.float == nil {
		return
	}
	cl.SetExits(true)
	a.S.Floating = a.float.candidate
	a.S.ExitsAt = func(at netip.AddrPort) bool {
		m, ok := holderOf(cl.Members(), at.Addr())
		return ok && m.Exits
	}
	a.S.Held = func(ip netip.Addr) bool {
		_, ok := holderOf(cl.Members(), ip)
		return ok
	}
	a.Engine.Holder = func(l *transport.Listener) (transport.Target, bool) {
		if a.functionAt(l) != "scscf" {
			return transport.Target{}, false
		}
		m, ok := holderOf(cl.Members(), l.LocalAddr().Addr())
		if !ok {
			return transport.Target{}, false
		}
		return ownAddress(m, "scscf", l.Cfg.Proto, a.float.candidate)
	}
}

// holderOf is the live member, other than this node, that holds an address.
func holderOf(members []cluster.Member, at netip.Addr) (cluster.Member, bool) {
	held := at.Unmap().String()
	for _, m := range members {
		if !m.Self && m.State == "alive" && slices.ContainsFunc(m.Floating, func(c failover.Claim) bool { return c.Held && c.Address == held }) {
			return m, true
		}
	}
	return cluster.Member{}, false
}

// ownAddress is an address at which a member's function takes SIP that does not
// move, over proto if it has one.
func ownAddress(m cluster.Member, fn, proto string, floating func(netip.Addr) bool) (best transport.Target, ok bool) {
	for _, s := range m.SIP[fn] {
		p, hp, _ := strings.Cut(s, ":")
		ap, err := netip.ParseAddrPort(hp)
		if err != nil || floating(ap.Addr()) {
			continue
		}
		if t := (transport.Target{Proto: strings.ToUpper(p), Addr: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}); strings.EqualFold(p, proto) {
			return t, true
		} else if !ok {
			best, ok = t, true
		}
	}
	return best, ok
}

// ownURI is a SIP URI for a function of a member that leads to this member
// whatever moves, or "" when it has none. An address with the port that the
// function's name has comes first: the others may be for carriers.
func ownURI(m cluster.Member, fn string, port int, floating func(netip.Addr) bool) (uri string) {
	for _, s := range m.SIP[fn] {
		proto, hp, _ := strings.Cut(s, ":")
		ap, err := netip.ParseAddrPort(hp)
		if err != nil || ap.Addr().IsUnspecified() || floating(ap.Addr()) {
			continue
		}
		u := "sip:" + hp
		if proto != "udp" {
			u += ";transport=" + proto
		} else if int(ap.Port()) == port {
			return u
		}
		if uri == "" {
			uri = u
		}
	}
	return uri
}

// functionAt names the function of this node that listens at l.
func (a *App) functionAt(l *transport.Listener) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ol := a.listeners[l.Cfg.Name]; ol != nil {
		return ol.fn
	}
	return ""
}
