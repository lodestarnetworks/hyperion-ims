package media

// Media never goes to another host's signalling endpoint: what a party
// sends, relayed from this node's address (T.38's UDPTL has no header the
// relay could check), could be taken there as a SIP request from this
// node, by a carrier or by another node of the cluster that trusts it.

import (
	"net/netip"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Endpoint is a port on an address, or on every address of a network.
type Endpoint struct {
	Net  netip.Prefix
	Port uint16
}

// endpoints is a set of Endpoints, looked up by address and port.
type endpoints struct {
	one  map[netip.AddrPort]bool // single addresses
	nets []Endpoint              // wider networks
}

func newEndpoints(list []Endpoint) *endpoints {
	e := &endpoints{one: map[netip.AddrPort]bool{}}
	for _, x := range list {
		p := x.Net
		if !p.IsValid() || x.Port == 0 {
			continue
		}
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if p.IsSingleIP() {
			e.one[netip.AddrPortFrom(p.Addr(), x.Port)] = true
		} else {
			e.nets = append(e.nets, Endpoint{Net: p, Port: x.Port})
		}
	}
	if len(e.one) == 0 && len(e.nets) == 0 {
		return nil
	}
	return e
}

// has reports whether ap (an unmapped address) is in the set.
func (e *endpoints) has(ap netip.AddrPort) bool {
	if e == nil {
		return false
	}
	if e.one[ap] {
		return true
	}
	for _, x := range e.nets {
		if x.Port == ap.Port() && x.Net.Contains(ap.Addr()) {
			return true
		}
	}
	return false
}

// signalling reports whether ap (an unmapped address) is a trunk's or
// another cluster node's signalling endpoint that Policy.Local does not
// name.
func (r *Relay) signalling(pol *Policy, ap netip.AddrPort) bool {
	if !pol.sig.has(ap) && !r.peerSignalling.Load().has(ap) {
		return false
	}
	port := int(ap.Port())
	for _, l := range pol.Local {
		if l.Addr == ap.Addr() && port >= l.Min && port <= l.Max {
			return false // the operator says media goes there
		}
	}
	return true
}

// refreshSignalling asks the policy's Peers again for the signalling
// endpoints of the cluster's other nodes, which come and go. The media
// watchdog does it regularly (Idle), holding no lock of the relay's.
func (r *Relay) refreshSignalling() {
	pol := r.currentPolicy()
	if pol.Peers == nil {
		r.peerSignalling.Store(nil)
		return
	}
	var list []Endpoint
	if safe.Run(nil, "media relay: cluster signalling endpoints", func() { list = pol.Peers() }) {
		r.peerSignalling.Store(newEndpoints(list))
	}
}
