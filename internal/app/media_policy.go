package app

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// reconcileMediaPolicy tells the built-in relay what it takes as a party's
// media address (media.policy): how it learns a party, which of this
// node's other media SDP may name, the networks media never goes to, and
// the signalling endpoints of the trunks and of the cluster's other nodes,
// which media never goes to either.
func (a *App) reconcileMediaPolicy(cfg *config.Config) {
	r := a.relay.Load()
	if r == nil {
		return
	}
	p := cfg.Media.Policy
	pol := media.Policy{Learn: p.Learn}
	local := func(lo, hi int, addrs ...string) {
		for _, s := range addrs {
			if addr, err := netip.ParseAddr(s); err == nil && lo > 0 && hi >= lo {
				pol.Local = append(pol.Local, media.PortRange{Addr: addr, Min: lo, Max: hi})
			}
		}
	}
	// The application server's announcements, voicemail and conferences.
	local(cfg.TAS.Media.PortMin, cfg.TAS.Media.PortMax, cfg.TAS.Media.Address, cfg.TAS.Media.Advertise)
	// A phone using TURN may give its relayed address.
	if cfg.TURN.Enabled {
		local(cfg.TURN.PortMin, cfg.TURN.PortMax, cfg.TURN.Relay, cfg.TURN.Advertise)
	}
	for _, s := range p.Local {
		if addr, lo, hi, err := config.ParseMediaRange(s); err == nil {
			pol.Local = append(pol.Local, media.PortRange{Addr: addr, Min: lo, Max: hi})
		}
	}
	for _, s := range p.Deny {
		if pf, err := config.ParsePrefix(s); err == nil {
			pol.Deny = append(pol.Deny, pf)
		}
	}
	pol.Signalling = signallingEndpoints(cfg)
	pol.Peers = a.clusterSignalling
	r.SetPolicy(pol)
	switch p.Learn {
	case media.LearnNAT:
		a.Log.Warn("media relay learns phones behind NAT from their first packet, from anywhere: until such a phone speaks, anyone who reaches the relay can take its call's media (media.policy.learn: nat)")
	case media.LearnAny:
		a.Log.Warn("media relay learns every party from its first packet, from anywhere: anyone who reaches the relay can take a call's media (media.policy.learn: any)")
	default:
		if cfg.PCSCF.NAT || cfg.Accounts.Enabled && cfg.Accounts.Media == "builtin" {
			a.Log.Info("media relay takes a phone's media from the address its SDP gives or the one its SIP comes from: a phone behind NAT whose media comes from yet another address gets no audio (media.policy.learn: nat learns it from anywhere)")
		}
	}
}

// sipPorts are SIP's default ports (RFC 3261 §19.1.2): UDP and TCP, TLS.
var sipPorts = []uint16{5060, 5061}

// signallingEndpoints lists the trunks' signalling endpoints, where media
// must never go: a fax stream's UDPTL, which the relay cannot check
// beyond its framing, would reach the carrier as a SIP request from this
// node. Each trunk's address on the port it gives and on 5060 and 5061,
// and the addresses it calls from (inbound_ips) on those ports and on the
// one an entry gives. A trunk given by name is looked up in hosts and
// otherwise not resolved here: its inbound_ips name its carrier's
// addresses. Media to other ports of these addresses still goes: some
// carriers send and receive media on their signalling address. With the
// cluster on, its configured peers' addresses are included on 5060 and
// 5061 (clusterSignalling adds the SIP listeners the nodes announce).
func signallingEndpoints(cfg *config.Config) []media.Endpoint {
	var out []media.Endpoint
	add := func(p netip.Prefix, ports ...uint16) {
		for _, port := range ports {
			if port > 0 {
				out = append(out, media.Endpoint{Net: p, Port: port})
			}
		}
	}
	single := func(a netip.Addr) netip.Prefix { a = a.Unmap(); return netip.PrefixFrom(a, a.BitLen()) }
	hosts := map[string][]string{}
	for _, h := range cfg.Hosts {
		name := strings.ToLower(strings.TrimSuffix(h.Host, "."))
		hosts[name] = append(hosts[name], h.Addresses...)
	}
	for _, t := range cfg.Routing.Trunks {
		host, port := trunkHostPort(t.Address)
		ports := append([]uint16{port}, sipPorts...)
		if ip, err := netip.ParseAddr(host); err == nil {
			add(single(ip), ports...)
		} else {
			for _, s := range hosts[strings.ToLower(strings.TrimSuffix(host, "."))] {
				if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
					add(single(ip), ports...)
				}
			}
		}
		for _, s := range t.InboundIPs {
			if ap, err := netip.ParseAddrPort(strings.TrimSpace(s)); err == nil {
				add(single(ap.Addr()), append([]uint16{ap.Port()}, ports...)...)
			} else if pf, err := config.ParsePrefix(s); err == nil && pf.Bits() > 0 {
				add(pf, ports...)
			}
		}
	}
	if cfg.Cluster.Enabled {
		for _, s := range cfg.Cluster.Peers {
			if ap, err := netip.ParseAddrPort(strings.TrimSpace(s)); err == nil {
				add(single(ap.Addr()), sipPorts...)
			}
		}
	}
	return out
}

// trunkHostPort splits a trunk's address (host, host:port or a SIP URI)
// into its host and port (0 when it gives none).
func trunkHostPort(addr string) (string, uint16) {
	addr = strings.TrimSpace(addr)
	if l := strings.ToLower(addr); strings.HasPrefix(l, "sips:") {
		addr = addr[5:]
	} else if strings.HasPrefix(l, "sip:") {
		addr = addr[4:]
	}
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		addr = addr[i+1:]
	}
	if i := strings.IndexAny(addr, ";?"); i >= 0 {
		addr = addr[:i]
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().String(), ap.Port()
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		p, _ := strconv.ParseUint(port, 10, 16)
		return strings.Trim(host, "[]"), uint16(p)
	}
	return strings.Trim(addr, "[]"), 0
}

// clusterSignalling lists the cluster nodes' SIP listeners as they
// announce them ("udp:192.0.2.2:6060"), and 5060 and 5061 on their
// addresses: the other nodes take a request from this node as one from
// the core. The relay asks for them every few seconds (media.Policy.Peers).
func (a *App) clusterSignalling() []media.Endpoint {
	cl := a.Cluster
	if cl == nil {
		return nil
	}
	return memberSignalling(cl.Members())
}

func memberSignalling(members []cluster.Member) []media.Endpoint {
	var out []media.Endpoint
	add := func(ap netip.AddrPort, ports ...uint16) {
		a := ap.Addr().Unmap()
		for _, port := range ports {
			if port > 0 {
				out = append(out, media.Endpoint{Net: netip.PrefixFrom(a, a.BitLen()), Port: port})
			}
		}
	}
	for _, m := range members {
		if ap, err := netip.ParseAddrPort(m.Addr); err == nil {
			add(ap, sipPorts...)
		}
		for _, list := range m.SIP {
			for _, s := range list {
				if _, hp, ok := strings.Cut(s, ":"); ok {
					if ap, err := netip.ParseAddrPort(hp); err == nil {
						add(ap, append([]uint16{ap.Port()}, sipPorts...)...)
					}
				}
			}
		}
	}
	return out
}
