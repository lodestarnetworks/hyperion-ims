package proxy

import (
	"net/netip"
	"slices"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// The ingress trust model. Every function decides what to believe about a
// request from where it came from, never from what it says about itself:
//
//   - FromCore: built by this process, handed over in memory by a
//     co-located function, or received from one of the network's own
//     signalling nodes (SetCore). Only such requests may carry the markers
//     and headers that grant trust: the orig, term, ue and pleg Route
//     parameters, P-Served-User, iscmark, integrity-protected,
//     P-Asserted-Identity, P-Profile-Key and the like.
//   - Everything else (handsets, WebSocket clients, SIP accounts, trunks)
//     is outside the core. A function that receives such a request
//     believes only what it can check itself: the security association or
//     flow it arrived on, the registration or account it authenticated,
//     the trunk whose address it came from, the dialog it belongs to. It
//     removes trust-granting markers and headers the sender wrote, or
//     refuses the request, before passing it on, because the next function
//     sees the hand-over as coming from the core.

// SetCore sets the addresses of the network's own signalling nodes: this
// node's listener addresses, its cluster peers and sip_guard.trusted (the
// edge and core nodes of a split installation). Trunks, SIP accounts,
// WebSocket clients and handsets are never core.
func (e *Engine) SetCore(prefixes []netip.Prefix) {
	cp := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		if a := p.Addr(); a.Is4In6() { // ::ffff:a.b.c.d/n is a.b.c.d/(n-96)
			p = netip.PrefixFrom(a.Unmap(), max(p.Bits()-96, 0))
		}
		cp = append(cp, p.Masked())
	}
	e.core.Store(&cp)
}

// FromCore reports whether m came from inside the IMS core: built by this
// process (no receive information), handed over in memory by a co-located
// function, or received from a core address (SetCore).
func (e *Engine) FromCore(m *sip.Message) bool {
	if m == nil {
		return false
	}
	r := m.Recv
	if r == nil || r.Loopback {
		return true
	}
	return e.CoreAddr(r.Src.Addr())
}

// CoreAddr reports whether ip is the address of one of the network's own
// signalling nodes (SetCore).
func (e *Engine) CoreAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	p := e.core.Load()
	if p == nil {
		return false
	}
	for _, x := range *p {
		if x.Contains(ip) {
			return true
		}
	}
	return false
}

// CoreSIP reports whether a destination is a SIP server of the network's
// own signalling nodes: a function of this node (delivered in process, or
// at one of its SIP listeners over their transport), or another core
// node's address (CoreAddr) at a port where this node's SIP listeners
// take requests, as the nodes of a cluster run the same functions at the
// same ports, or at one of ports (a configured server's). Another port of
// a core address is some other service of that host, and this node's own
// addresses are SIP servers only where its listeners are.
func (e *Engine) CoreSIP(d transport.Target, ports ...uint16) bool {
	if e.TM != nil && e.TM.IsLoopback(d) {
		return true
	}
	a, port := d.Addr.Addr().Unmap(), d.Addr.Port()
	switch h := e.listenersAt(netip.AddrPortFrom(a, port), d.Proto); {
	case h.sip:
		return true
	case h.own || !e.CoreAddr(a):
		return false
	case slices.Contains(ports, port):
		return true
	}
	for _, node := range e.Nodes() {
		for _, l := range node.Listeners() {
			if l.Cfg.Addr.Port() == port || l.Port() == int(port) {
				return true
			}
		}
	}
	return false
}
