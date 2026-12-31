package scscf

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Where dialogHop lets a request go is checked on the addresses its
// Request-URI, or the Route left after this node's entries, resolves to,
// and the request is pinned to those (pin): the address checked is the
// address used, whatever DNS or the hosts table says later.

// pin sends a request to the first of the targets checked, and to the
// next one should it not answer (RFC 3263 §4.3). vetted says that every
// one is a server this node is configured to use (configured): the egress
// guard then lets the request go there on loopback, or at a port of this
// node's address, as this node's own checks do (proxy.Target.Vetted).
func pin(t *proxy.Target, dsts []transport.Target, vetted bool) {
	t.Dst, t.DstAlts, t.Vetted = &dsts[0], dsts[1:], vetted
}

// configured reports whether every target is exactly the endpoint of a
// server this node is configured to use: an application server whose host
// the URI names (as: asEnds), or a trunk (trunkEnd). A target is never so
// for being where a request said to go.
func (s *SCSCF) configured(ctx context.Context, dsts []transport.Target, as *endpoints) bool {
	for _, d := range dsts {
		if !s.trunkEnd(ctx, d) && !as.has(d) {
			return false
		}
	}
	return len(dsts) > 0
}

// keptTargets resolves a URI as forwarding does (UDP unless it says
// otherwise, the Call-ID for a pool) and keeps, in order, the targets that
// refused has nothing against, to pin a request to. A target refused is
// dropped; with none kept, the request is refused for why the first one
// was.
func (s *SCSCF) keptTargets(ctx context.Context, m *sip.Message, u *sip.URI, refused func(d transport.Target) string) ([]transport.Target, int, string) {
	if !u.IsSIP() {
		return nil, 416, "Unsupported URI Scheme"
	}
	dsts, err := s.Node.E.Res.ResolveKey(ctx, u, "UDP", m.CallID())
	if err != nil || len(dsts) == 0 {
		return nil, 503, "Service Unavailable (next hop does not resolve)"
	}
	var kept []transport.Target
	why := ""
	for _, d := range dsts {
		if w := refused(d); w == "" {
			kept = append(kept, d)
		} else if why == "" {
			why = w
		}
	}
	if len(kept) == 0 {
		return nil, 403, "Forbidden (" + why + ")"
	}
	return kept, 0, ""
}

// trunkExitHop checks a request across a trunk that leaves by its
// Request-URI with no rule of the trunk's to hold it: the carrier's own
// request, which goes to the core side of its dialog (an application
// server's or a SIP account's Contact at this node's SIP listeners,
// another node of the core, a party reached by DNS), and a request across
// a trunk no longer configured, or that its route does not name (an
// earlier version's), which goes to the dialog's far end, a carrier's
// Contact as well. Neither goes to an address no SIP server has, nor to
// loopback or this node's addresses but at its SIP listeners (hostAddr:
// loopback only in a lab), at an application server's own endpoint
// (asEnds), as in an application server's dialog (asHop), or at exactly a
// configured trunk's own endpoint, where routing sends calls (a carrier
// beside this node, as carrierTarget has it): whoever sent it, as a
// carrier is known by its address alone, which a datagram can forge. A
// request from outside the core (carrierSent), the carrier's own, does not
// go to a host of the core's networks that is not the core's either
// (lanHost). The targets refused are dropped (exitRefused), and the
// request is pinned to the others. as are the endpoints of the application
// servers whose host u names (asEnds). A request refused for the first
// target being such a host is noted with that target (noteLAN): another
// node of the core is one too while the core's addresses lack its own.
func (s *SCSCF) trunkExitHop(ctx context.Context, in, m *sip.Message, u *sip.URI, as *endpoints) ([]transport.Target, int, string) {
	carrier := s.carrierSent(in)
	var first *transport.Target // the first target refused
	dsts, code, reason := s.keptTargets(ctx, m, u, func(d transport.Target) string {
		why := s.exitRefused(ctx, d, as, carrier)
		if why != "" && first == nil {
			first = &d
		}
		return why
	})
	if reason == lanForbidden && first != nil {
		s.noteLAN(in, *first)
	}
	return dsts, code, reason
}

// lanRefused is why a request from outside the core does not go to a host
// of the core's networks that is not the core's (lanHost), and
// lanForbidden the response that refuses the request when no target is
// left and the first was refused so (keptTargets).
const (
	lanRefused   = "a host of the core's networks that is not the core's"
	lanForbidden = "Forbidden (" + lanRefused + ")"
)

// exitRefused says why a request that goes where a URI its sender wrote
// leads, with no rule of a trunk's or of a party's to hold it (trunkExitHop,
// routeHop), may not go to a target, or returns "". as are the endpoints of
// the application servers whose host the URI names; carrier says that the
// request came from outside the core (carrierSent).
func (s *SCSCF) exitRefused(ctx context.Context, d transport.Target, as *endpoints, carrier bool) string {
	ap := netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
	if s.noServer(ap.Addr()) {
		return "no SIP server's address"
	}
	if why := s.hostAddr(ap, d.Proto); why != "" && !as.has(d) && !s.trunkEnd(ctx, d) {
		return why
	}
	if carrier && s.lanHost(ctx, ap, d.Proto) && !as.has(d) && !s.trunkEnd(ctx, d) {
		return lanRefused
	}
	return ""
}

// routeHop checks a subsequent request that leaves by the Route left once
// this node's own entries are removed (top, as received): a hop beyond this
// node that record-routed (RFC 3261 §16.12), whose topmost entry names the
// next hop (§16.6 steps 6 and 7). Nothing holds a route set to what the
// dialog's parties gave: the request's sender writes it, a carrier's
// request across a trunk as well, so the next hop is checked as such a
// request's Request-URI is (trunkExitHop, exitRefused): never an address no
// SIP server has, nor loopback or this node's addresses but at its SIP
// listeners, at an application server's own endpoint or at a configured
// trunk's own, nor, for a request from outside the core (carrierSent), a
// host of the core's networks that is not the core's. The request is
// pinned to the targets kept, and its Route stays as it is: a loose router
// (lr) removes its own entry. A strict router (no lr) is sent the request
// as forwarding would send it (§16.6 step 6, which forwarding does not do
// for a pinned request): its URI as the Request-URI, the Request-URI as the
// last Route. A Route that does not parse goes nowhere, as forwarding could
// not read it either.
func (s *SCSCF) routeHop(ctx context.Context, in, out *sip.Message, t proxy.Target, top string) (proxy.Target, int, string) {
	a, err := sip.ParseAddr(top)
	if err != nil {
		return t, 503, "Service Unavailable (Route)"
	}
	u := a.URI
	as := s.asEnds(ctx, &u, out)
	dsts, code, reason := s.trunkExitHop(ctx, in, out, &u, as)
	if code != 0 {
		return t, code, reason
	}
	if !u.HasParam("lr") {
		out.Add(sip.HdrRoute, "<"+out.RequestURI+">")
		out.PopFirst(sip.HdrRoute)
		out.RequestURI = u.String()
	}
	pin(&t, dsts, s.configured(ctx, dsts, as))
	return t, 0, ""
}

// trunkEnd reports whether a target is exactly the endpoint of a trunk
// configured, enabled or not (trunkEndpoints).
func (s *SCSCF) trunkEnd(ctx context.Context, d transport.Target) bool {
	for _, t := range s.Cfg().Routing.Trunks {
		if hasEndpoint(s.trunkEndpoints(ctx, t), d) {
			return true
		}
	}
	return false
}

// hasEndpoint reports whether a target is exactly one of these: the same
// address and port, over the same transport protocol (l4).
func hasEndpoint(ends []transport.Target, d transport.Target) bool {
	a := netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
	for _, e := range ends {
		if netip.AddrPortFrom(e.Addr.Addr().Unmap(), e.Addr.Port()) == a && l4(e.Proto) == l4(d.Proto) {
			return true
		}
	}
	return false
}

// endpoints are exact destinations a request may go to whatever hostAddr
// says of them, resolved only when one is asked for. A nil set has none.
type endpoints struct {
	resolve func() []transport.Target
	done    bool
	list    []transport.Target
}

func (e *endpoints) has(d transport.Target) bool {
	if e == nil {
		return false
	}
	if !e.done {
		e.list, e.done = e.resolve(), true
	}
	return hasEndpoint(e.list, d)
}

// asEnds are the endpoints of the application servers a URI names the host
// of (asNames): where this node sends them initial requests (toAS), which
// a request in their dialogs may go to too, on this node's addresses or on
// loopback as well, as this adds no reach.
func (s *SCSCF) asEnds(ctx context.Context, u *sip.URI, m *sip.Message) *endpoints {
	return s.serverEnds(ctx, s.asNames(u, m), m.CallID())
}

// serverEnds are the endpoints of application servers by their names
// (asEndpoints), nil for none.
func (s *SCSCF) serverEnds(ctx context.Context, names []string, callID string) *endpoints {
	if len(names) == 0 {
		return nil
	}
	return &endpoints{resolve: func() []transport.Target { return s.asEndpoints(ctx, names, callID) }}
}

// asNames are the server names of the application servers whose host a
// URI names: this node's own (tas.name, sms.name), and, for a request
// inside a dialog, those of the initial filter criteria the HSS gave for
// a user the request names (From or To). An initial request reaches such
// a server only as its filter criteria send it there (toAS, through the
// node's own Route): its sender writes From and To as it likes, and would
// otherwise reach the server's endpoint at this node by naming a user who
// has one.
func (s *SCSCF) asNames(u *sip.URI, m *sip.Message) []string {
	cfg := s.Cfg()
	var names []string
	if cfg.TAS.Enabled && sameHost(cfg.TAS.Name, u) {
		names = append(names, cfg.TAS.Name)
	}
	if cfg.SMS.Enabled && sameHost(cfg.SMS.Name, u) {
		names = append(names, cfg.SMS.Name)
	}
	if s.Reg == nil || m.ToTag() == "" {
		return names
	}
	for _, h := range []string{sip.HdrFrom, sip.HdrTo} {
		a, err := sip.ParseAddr(m.Get(h))
		if err != nil {
			continue
		}
		rec, ok := s.Reg.Get(a.URI.String())
		if !ok || rec.Subscription() == nil {
			continue
		}
		for _, p := range rec.Subscription().Profiles {
			for _, f := range p.IFCs {
				if sameHost(f.AS.ServerName, u) && !slices.Contains(names, f.AS.ServerName) {
					names = append(names, f.AS.ServerName)
				}
			}
		}
	}
	return names
}

// asEndpoints resolves application servers' names as the forwarding of
// their initial requests does (toAS: the name as a Route, UDP unless it
// says otherwise, the Call-ID for a pool).
func (s *SCSCF) asEndpoints(ctx context.Context, names []string, callID string) []transport.Target {
	var out []transport.Target
	for _, n := range names {
		u, err := sip.ParseURI(strings.TrimSpace(n))
		if err != nil || !u.IsSIP() {
			continue
		}
		if ts, err := s.Node.E.Res.ResolveKey(ctx, &u, "UDP", callID); err == nil {
			out = append(out, ts...)
		}
	}
	return out
}

// unanchored are the trunks whose calls this node delivers without
// anchoring their media: their routes name no trunk (carrierCalled).
func unanchored(t config.Trunk) bool { return !t.AnchorMedia }

// partyCarriers are the trunks whose carrier may be a party of a call this
// node delivered (term, vm, or one an application server answered) whose
// route, which names legs, names no trunk: one whose calls' media this
// node does not anchor (unanchored), and, on a call diverted to voicemail
// (vm), the trunk routing.voicemail.trunk names, whatever its
// anchor_media. A call diverted there is never anchored, and its route
// names no trunk, only ;vm (voicemailTarget), so the platform's carrier is
// that call's callee. Another trunk whose media is anchored is a party of
// no such call: its calls' routes name it (;trunk=, ;ingress=).
func (s *SCSCF) partyCarriers(legs []string) func(config.Trunk) bool {
	vm := s.Cfg().Routing.Voicemail.Trunk
	if vm == "" || !slices.Contains(legs, "vm") {
		return unanchored
	}
	return func(t config.Trunk) bool { return unanchored(t) || t.ID == vm }
}

// anyTrunk is every trunk, enabled or not.
func anyTrunk(config.Trunk) bool { return true }

// carrierHop resolves a URI that names a carrier, one of the trunks which
// selects, and keeps in order the targets a request may go to there: an
// address of that carrier (trunkHas: the trunk's address or what its name
// resolves to, at the trunk's port where it shares the host, or an
// inbound_ips entry), never an address no SIP server has, nor loopback or
// this node's addresses but at its SIP listeners (hostAddr) or at exactly
// the trunk's own endpoint, where routing sends its calls (a carrier
// beside this node, on loopback or on its address). The other targets are
// dropped; none kept refuses the request.
func (s *SCSCF) carrierHop(ctx context.Context, m *sip.Message, u *sip.URI, which func(config.Trunk) bool) ([]transport.Target, int, string) {
	return s.keptTargets(ctx, m, u, func(d transport.Target) string { return s.carrierTarget(ctx, d, which) })
}

// carrierTarget says why a request for a carrier may not go to a target,
// or returns "".
func (s *SCSCF) carrierTarget(ctx context.Context, d transport.Target, which func(config.Trunk) bool) string {
	ap := netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
	if s.noServer(ap.Addr()) {
		return "no SIP server's address"
	}
	var own []config.Trunk
	for _, t := range s.Cfg().Routing.Trunks {
		if which(t) && s.trunkHas(ctx, t, ap) {
			own = append(own, t)
		}
	}
	if len(own) == 0 {
		return "not the carrier's address"
	}
	why := s.hostAddr(ap, d.Proto)
	if why == "" {
		return ""
	}
	for _, t := range own {
		if hasEndpoint(s.trunkEndpoints(ctx, t), d) {
			return ""
		}
	}
	return why
}

// trunkPeerHop is where a request across trunk tr goes by its Request-URI,
// pinned, or nil when it goes to the trunk's address instead. A URI that
// names a carrier (carrierURI) goes there by carrierHop's rules. On a
// tracked leg, the target the carrier gave (peerTarget) is the carrier's
// wherever it is, as a carrier may answer from another of its servers,
// but never an address no SIP server has, nor loopback or this node's
// addresses but at its SIP listeners or at the trunk's own endpoint; an
// address of it refused takes the request to the trunk's address.
func (s *SCSCF) trunkPeerHop(ctx context.Context, in, out *sip.Message, u *sip.URI, tr *config.Trunk, leg *trackedLeg) []transport.Target {
	if s.carrierURI(ctx, u) {
		if dsts, code, _ := s.carrierHop(ctx, out, u, anyTrunk); code == 0 {
			return dsts
		}
	}
	if !s.peerTarget(leg, in, out.RequestURI) {
		return nil
	}
	dsts, err := s.Node.E.Res.ResolveKey(ctx, u, "UDP", out.CallID())
	if err != nil || len(dsts) == 0 {
		return nil
	}
	ends := &endpoints{resolve: func() []transport.Target { return s.trunkEndpoints(ctx, *tr) }}
	for _, d := range dsts {
		ap := netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
		if s.noServer(ap.Addr()) || s.hostAddr(ap, d.Proto) != "" && !ends.has(d) {
			return nil
		}
	}
	return dsts
}

// partyHop checks a request of a tracked leg whose Request-URI is a remote
// target a party of the leg gave (legs: the legs its route names), and
// returns the targets to pin it to. The party chose that target, so it is
// checked as a request routed by DNS is (offnetTargets): every address of
// it, one refused refusing it. A carrier whose calls' media this node does
// not anchor is a party of a call it delivered (term, vm, or one an
// application server answered), and so is, on a call diverted to
// voicemail, the carrier of the voicemail trunk, anchored or not
// (partyCarriers): its target is checked as the carrier's (carrierHop),
// for any request (the ACK, a target refresh, the BYE), since the carrier
// gave it. It says as well whether every target is a configured server's
// own endpoint (configured).
func (s *SCSCF) partyHop(ctx context.Context, out *sip.Message, u *sip.URI, legs []string) ([]transport.Target, bool, int, string) {
	delivered := slices.Contains(legs, "term") || slices.Contains(legs, "vm") || slices.Contains(legs, legAS)
	if which := s.partyCarriers(legs); delivered && s.carrierCalled(ctx, u, which) {
		if dsts, code, _ := s.carrierHop(ctx, out, u, which); code == 0 {
			return dsts, s.configured(ctx, dsts, nil), 0, ""
		}
	}
	as := s.asEnds(ctx, u, out)
	dsts, code, reason := s.offnetTargets(ctx, out, u, as)
	if code != 0 {
		return nil, false, code, reason
	}
	return dsts, s.configured(ctx, dsts, as), 0, ""
}

// toParty forwards a request of a tracked leg to the remote target a party
// gave, as partyHop allows.
func (s *SCSCF) toParty(ctx context.Context, t proxy.Target, out *sip.Message, u *sip.URI, popped []sip.Addr) (proxy.Target, int, string) {
	dsts, vetted, code, reason := s.partyHop(ctx, out, u, legKinds(popped))
	if code != 0 {
		return t, code, reason
	}
	pin(&t, dsts, vetted)
	return t, 0, ""
}
