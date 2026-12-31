package pcscf

import (
	"net/netip"
	"slices"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// The P-CSCF is the edge of the IMS core towards the handsets (the trust
// domain of RFC 3325 and TS 24.229 §4.4; internal/proxy/zone.go describes
// the trust model). What a request may do here depends on where it came
// from, never on what it says about itself: the Route markers this
// P-CSCF writes (term, orig, ue, pleg) and the trust domain's headers are
// believed only from the core side (fromNetwork). Everything a handset
// sends is policed before it is handed on, because the next function sees
// that hand-over as coming from the core.

// trustHeaders are the headers only the trust domain writes. A handset
// never asserts them (RFC 3325 §5, RFC 5502, RFC 6050, RFC 5002, RFC 7315,
// TS 24.229 §5.2.6.3), so the P-CSCF removes them from everything a
// handset sends, whatever pcscf.headers.strip_from_ue lists, and puts in
// its own where they belong (P-Asserted-Identity, P-Charging-Vector).
var trustHeaders = []string{
	sip.HdrPAssertedIdentity,
	sip.HdrPServedUser,
	sip.HdrPChargingVector,
	sip.HdrPChargingFunctionAddresses,
	sip.HdrPAssertedService,
	"P-Profile-Key",
	sip.HdrPVisitedNetworkID,
	core.HdrAccount,
	core.HdrExit,
}

// handsetHidden are the trust domain's headers that never reach a
// handset, in a request or a response (RFC 3325, TS 24.229 §4.4): the
// other party's P-Access-Network-Info, which names its serving cell
// (RFC 7315), and the network's charging, profile, served-user, service
// and account information. A handset's own P-Access-Network-Info still
// goes to the core, which needs it for charging, lawful interception and
// emergency calls.
var handsetHidden = []string{
	sip.HdrPAccessNetworkInfo,
	sip.HdrPVisitedNetworkID,
	"P-Profile-Key",
	sip.HdrPServedUser,
	sip.HdrPChargingVector,
	sip.HdrPChargingFunctionAddresses,
	sip.HdrPAssertedService,
	core.HdrAccount,
	core.HdrExit,
}

// stripTrust removes the trust domain's headers and the configured extra
// ones from a message a handset sent.
func stripTrust(m *sip.Message, extra []string) {
	dropNamed(m, trustHeaders)
	dropNamed(m, extra)
}

// toHandset is the P-CSCF's one policy for what it relays to a handset,
// applied to every request and response that goes to one: the trust
// domain's headers are removed (handsetHidden), and so is an asserted
// identity its owner withholds (Privacy, RFC 3325 §7).
func toHandset(m *sip.Message) {
	dropNamed(m, handsetHidden)
	if sip.Withheld(m) {
		m.Del(sip.HdrPAssertedIdentity)
	}
}

// toHandsetReplies applies toHandset to every response relayed to the
// handset that sent r, once the other hooks have seen it.
func toHandsetReplies(r *proxy.Request) {
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		relay := prev == nil || prev(b, resp)
		toHandset(resp)
		return relay
	}
}

// dropNamed removes the headers names lists. Names compare without regard
// to case: a header this package has no constant for keeps the spelling
// it arrived with, and one must not get past by being written in lower
// case.
func dropNamed(m *sip.Message, names []string) {
	drop := func(name string) bool {
		for _, n := range names {
			if strings.EqualFold(strings.TrimSpace(n), name) {
				return true
			}
		}
		return false
	}
	out := m.Headers[:0]
	for _, h := range m.Headers {
		if !drop(h.Name) {
			out = append(out, h)
		}
	}
	for i := len(out); i < len(m.Headers); i++ {
		m.Headers[i] = sip.Header{}
	}
	m.Headers = out
}

// fromNetwork reports whether a request came from the core side of this
// P-CSCF: built in this process, handed over by a co-located function, or
// sent by one of the network's own signalling nodes (proxy.Engine.FromCore).
// A handset is never the core, even one whose address is a core address
// (a test bench, or a trusted network that takes in the handsets' pool).
func (p *PCSCF) fromNetwork(m *sip.Message) bool {
	return p.Node != nil && p.Node.E.FromCore(m) && !p.fromHandset(m)
}

// fromHandset reports whether a request arrived from a handset's own flow:
// on a protected port (only security associations lead there), or from the
// source address and port of a registration, of the security associations
// of one, or of a registration in progress.
func (p *PCSCF) fromHandset(m *sip.Message) bool {
	if m.Recv == nil || m.Recv.Loopback {
		return false
	}
	if p.isProtected(sockOf(m)) {
		return true
	}
	src := m.Recv.Src
	ip, port := src.Addr().Unmap(), int(src.Port())
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	if ch := p.ues.pending[ip]; ch != nil && ch.SA != nil && (port == ch.SA.PortUC || port == ch.SA.PortUS) {
		return true
	}
	for _, u := range p.ues.byIP[ip] {
		if u.Src == src {
			return true
		}
		for _, sa := range []*ipsec.SA{u.SA, u.NextSA, u.RetiringSA} {
			if sa != nil && (port == sa.PortUC || port == sa.PortUS) {
				return true
			}
		}
	}
	return false
}

// AcceptProtected is the inbound filter of the protected ports: what
// arrives there must come through a live security association, of a
// registration or of one in progress, from the handset's port that the
// association names to the P-CSCF's port it names (TS 33.203 §7.1). The
// kernel takes cleartext that matches none of its policies, so without
// this anyone could reach a protected port and be taken for a protected
// handset. Anything else is dropped unanswered, and counted by reason
// (ims_pcscf_protected_dropped_total). A message that does arrive is also
// observed (ObserveProtected).
func (p *PCSCF) AcceptProtected(m *sip.Message) bool {
	if m.Recv == nil || m.Recv.Loopback {
		return true
	}
	if !p.MatchesSecurityAssociation(m.Recv.Local, m.Recv.Src) {
		reason := p.protectedDropReason(m.Recv.Local, m.Recv.Src)
		if p.protectedDrops != nil {
			kind := "request"
			if !m.IsRequest() {
				kind = "response"
			}
			p.protectedDrops.With(reason, kind).Inc()
		}
		p.Log.Debug("dropped a message on a protected port outside every security association", "source", m.Recv.Src.String(),
			"local", m.Recv.Local.String(), "method", m.Method, "status", m.StatusCode, "reason", reason)
		return false
	}
	p.ObserveProtected(m)
	return true
}

// AcceptAnswer reports whether a response can be the answer of the handset at
// peer to a request that went to it over its security association. It has to
// come over an association of that handset as well (TS 33.203 §7). Whoever has
// read the request on its way, as anybody there can with the null cipher, could
// answer in the handset's place otherwise and be connected to the caller: from
// any address, or over an association of his own.
//
// As for requests, pcscf.unprotected: allow takes them all, and an emergency
// call is left alone (outsideAssociation).
func (p *PCSCF) AcceptAnswer(peer netip.AddrPort, resp *sip.Message) bool {
	r := resp.Recv
	if r == nil || r.Loopback || p.Cfg().PCSCF.Unprotected == "allow" || p.isProtected(sockOf(resp)) && r.Src.Addr().Unmap() == peer.Addr().Unmap() {
		return true
	}
	if c, known := p.Calls.Snapshot(calls.Key("pcscf", resp.CallID(), "orig")); known && c.Emergency {
		return true
	}
	p.M.Sessions.With("pcscf", "answer", "unprotected").Inc()
	p.Log.Debug("dropped an answer that did not come over the security association of the handset asked", "handset", peer.String(),
		"source", r.Src.String(), "local", r.Local.String(), "status", resp.StatusCode, "method", resp.CSeqMethod())
	return false
}

// protectedDropReason tells why a message on a protected port matched no
// security association: port_mismatch when the handset holds one with
// this P-CSCF address but the message used other ports (a handset, or a
// kernel, out of step with the association in use), no_association when
// it holds none (anything else that reached the port).
func (p *PCSCF) protectedDropReason(local, peer netip.AddrPort) string {
	hosts := func(sa *ipsec.SA) bool {
		return sa != nil && sa.PCSCF.Unmap() == local.Addr().Unmap() && sa.UE.Unmap() == peer.Addr().Unmap()
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	if ch := p.ues.pending[peer.Addr().Unmap()]; ch != nil && hosts(ch.SA) {
		return "port_mismatch"
	}
	for _, u := range p.ues.byIP[peer.Addr().Unmap()] {
		if hosts(u.SA) || hosts(u.NextSA) || hosts(u.RetiringSA) {
			return "port_mismatch"
		}
	}
	return "no_association"
}

// associationOf finds the security association a message came through
// and the private identity it is bound to: the one that registered over
// it, or, for a registration in progress, the one that was challenged
// (pending). ok is false when the message came through none.
func (p *PCSCF) associationOf(local, peer netip.AddrPort) (impi string, pending, ok bool) {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	if ch := p.ues.pending[peer.Addr().Unmap()]; ch != nil && matchesAssociation(ch.SA, local, peer) {
		return ch.impi, true, true
	}
	for _, u := range p.ues.byIP[peer.Addr().Unmap()] {
		if matchesAssociation(u.SA, local, peer) || matchesAssociation(u.NextSA, local, peer) || matchesAssociation(u.RetiringSA, local, peer) {
			return u.IMPI, false, true
		}
	}
	return "", false, false
}

// tlsBound reports whether a REGISTER came over a TLS connection on which
// the private identity it names has registered, for a public identity of
// that registration: TS 24.229 §5.2.2 (SIP digest with TLS) has the
// P-CSCF mark only such a REGISTER "tls-yes", any other "tls-pending".
func (p *PCSCF) tlsBound(m *sip.Message, impi string) bool {
	conn, _ := m.Recv.Conn.(*transport.Conn)
	if conn == nil || impi == "" {
		return false
	}
	to, err := m.ToAddr()
	if err != nil {
		return false
	}
	impu := sip.IdentityKey(to.URI.String())
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, u := range p.ues.byIP[m.Recv.Src.Addr().Unmap()] {
		if u.conn == conn && u.IMPI == impi && slices.Contains(u.IMPUs, impu) {
			return true
		}
	}
	return false
}

// contactTaken reports a REGISTER naming a contact another subscriber has
// registered here: terminating requests for the contact are delivered to
// whoever registered it (TS 24.229 §5.2.2), so one subscriber must not take
// over another's. It is let through from the same flow (the address, and
// behind a NAT the port, went to another handset: the earlier
// registration is replaced whole) and, without NAT, when the contact
// names the address the REGISTER comes from and the other registration
// does not (the other one took a contact that is not its own).
func (p *PCSCF) contactTaken(m *sip.Message, impi string) bool {
	if impi == "" || m.Recv == nil {
		return false
	}
	nat := p.Cfg().PCSCF.NAT
	src := m.Recv.Src
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, c := range m.Values(sip.HdrContact) {
		a, err := sip.ParseAddr(c)
		if err != nil || a.Wildcard {
			continue
		}
		u := p.ues.byContact[contactKey(a.URI.String())]
		if u == nil || u.IMPI == "" || u.IMPI == impi {
			continue
		}
		if u.Src.Addr() == src.Addr() && (!nat || u.Src == src) {
			continue
		}
		if ip, ok := a.URI.IP(); ok && !nat && ip.Unmap() == src.Addr().Unmap() && ip.Unmap() != u.Src.Addr().Unmap() {
			continue
		}
		return true
	}
	return false
}
