package scscf

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// A subsequent request leaves this node by its Request-URI when no Route
// is left once this node's own entries are removed (RFC 3261 §16.12): it
// goes to the remote target of the dialog. A handset writes that
// Request-URI itself, and the P-CSCF's signature over the route set does
// not cover it when the route set goes on to this node, so the S-CSCF
// decides where such a request may go:
//
//   - across a trunk, only to a carrier (carrierHop) or to the target the
//     carrier gave (trunkPeerHop): a request whose Request-URI names
//     anything else goes to the address of the trunk the dialog crosses,
//     where the carrier refuses a dialog it does not know; on a leg this
//     node tracks, one whose tags name a party reached through other hops,
//     or no party of the leg, is refused; the carrier's own requests, and
//     requests across a trunk no longer configured or that the route does
//     not name, go by their Request-URI, but never to an address no SIP
//     server has, nor to this node's addresses but at its SIP listeners
//     (loopback in a lab), at an application server's own endpoint or at
//     a configured trunk's own, nor, from outside the core, to a host of
//     the core's networks that is not the core's (trunkExitHop);
//   - on a call leg this node tracks, only to a remote target a party of
//     the dialog gave (RFC 3261 §12.1, §12.2): the Contact of the INVITE,
//     of its provisional and 2xx responses, and of later requests and
//     their 2xx (target refresh, RFC 3261 §12.2.1.2, RFC 3311 §5.1), and
//     there only where a request routed by DNS may go (partyHop);
//   - with tags that are not those of the leg this node set up that its
//     Call-ID and route name (the P-CSCF signs the Call-ID and the route
//     set, not the tags), only to a remote target a party of that leg gave
//     and that is reached without other hops (heldLeg), as on the leg;
//   - in a dialog with an application server that answered itself (a
//     voicemail or script number, USSI, a conference, a message waiting
//     subscription) that this node does not track, as it tracks only
//     INVITEs and not across a restart: only to the core or to an
//     application server, never to an address no SIP server has, nor to
//     this node's addresses but at its SIP listeners (loopback in a lab) or
//     at that server's own endpoint (asHop);
//   - in any other dialog, a BYE as well, as an originating request routed
//     by DNS goes: never to an address no SIP server has, nor to a carrier
//     other than one that may have called (carrierCalled; on a call
//     diverted to voicemail, only a BYE goes there, and to the voicemail
//     trunk's carrier too: partyCarriers), nor to loopback or this node's
//     own addresses but at its SIP listeners (hostAddr).
//
// A request with a Route left once this node's entries are removed goes to
// the hop that Route names (§16.12), which its sender wrote as well: it is
// checked as a carrier's own request's Request-URI is (routeHop).
//
// Where a request may go is checked on the addresses its Request-URI, or
// that Route, resolves to, and it is pinned to those (pin).

// peerSide is what a tracked call leg knows of one party of its dialog:
// whether this node reaches it through other hops (a route set beyond
// this node), and the remote targets it gave, by targetKey.
type peerSide struct {
	Beyond  bool
	Targets []string
}

const (
	peerCaller = "peer/caller"
	peerCallee = "peer/callee/" // followed by the callee's To tag
	// peerMore marks a leg whose callee answered with more tags than are
	// kept: a request to one of the others is checked as in a dialog
	// this node does not track.
	peerMore = "peer/more"
	// A forking callee answers with one tag per branch, and a party may
	// refresh its target any number of times: what is kept is bounded.
	maxPeerTags    = 16
	maxPeerTargets = 8
)

// targetKey is where a URI sends a request (RFC 3263 §4): scheme, host,
// port, transport and maddr, so that a remote target is recognised
// whatever user part and other parameters it is written with. It is ""
// for anything that is not a SIP URI.
func targetKey(uri string) string {
	u, err := sip.ParseURI(sip.StripAngle(strings.TrimSpace(uri)))
	if err != nil || !u.IsSIP() || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.HostAddr())
	if ip, ok := u.IP(); ok {
		host = ip.Unmap().String() // one spelling of an IPv6 address
	}
	maddr, _ := u.Param("maddr")
	return u.Scheme + ":" + host + ":" + strconv.Itoa(u.PortOrDefault()) + ";" + u.Transport() + ";" + strings.ToLower(maddr)
}

// contactOf is the URI of a message's Contact, or "".
func contactOf(m *sip.Message) string {
	a, err := sip.ParseAddr(m.First(sip.HdrContact))
	if err != nil || a.Wildcard {
		return ""
	}
	return a.URI.String()
}

// notePeer records a remote target of one party of a tracked leg. Only
// the caller's side and the callee's answers (create) add a party; later
// requests and answers update one already known.
func (s *SCSCF) notePeer(key, side string, create, beyond bool, contact string) {
	k := targetKey(contact)
	capped := false
	s.Calls.Update(key, func(c *calls.Call) {
		prev, known := c.Data[side].(peerSide)
		if !known {
			if !create {
				return
			}
			if strings.HasPrefix(side, peerCallee) && calleeSides(c) >= maxPeerTags {
				capped = c.Data[peerMore] == nil
				c.Data[peerMore] = true
				return
			}
		}
		next := peerSide{Beyond: prev.Beyond || beyond, Targets: prev.Targets}
		if k != "" && !slices.Contains(next.Targets, k) {
			keep := next.Targets[max(0, len(next.Targets)-maxPeerTargets+1):]
			// A new slice: readers may hold the previous one.
			next.Targets = append(slices.Clip(keep), k)
		}
		c.Data[side] = next
	})
	if capped {
		s.M.Sessions.With("scscf", "dialog", "peer_tags_capped").Inc()
	}
}

func calleeSides(c *calls.Call) int {
	n := 0
	for k := range c.Data {
		if strings.HasPrefix(k, peerCallee) {
			n++
		}
	}
	return n
}

// watchPeers starts recording the parties of a call leg this node tracks:
// the caller from the INVITE, each answering callee from its responses.
func (s *SCSCF) watchPeers(r *proxy.Request, key string) {
	beyond := false
	for _, rr := range r.In.Values(sip.HdrRecordRoute) {
		if !s.ownEntry(rr) {
			beyond = true
		}
	}
	s.notePeer(key, peerCaller, true, beyond, contactOf(r.In))
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if tag := resp.ToTag(); tag != "" && resp.StatusCode > 100 && resp.StatusCode < 300 {
			// Record-Route entries above this node's topmost one are the
			// callee's route set beyond this node.
			beyond := false
			for _, rr := range resp.Values(sip.HdrRecordRoute) {
				if s.ownEntry(rr) {
					break
				}
				beyond = true
			}
			s.notePeer(key, peerCallee+tag, true, beyond, contactOf(resp))
		}
		return prev == nil || prev(b, resp)
	}
}

// ownEntry reports whether a Record-Route value is this node's entry. It
// is read as a name-addr (RFC 3261 §20.30, §25.1), as the rest of the
// S-CSCF reads route entries: the URI between the angle brackets that
// follow the display name, never one written inside a quoted display
// name, which says nothing of where the entry routes. A value that does
// not parse is no entry of this node's, nor is one at a floating address
// that another node holds.
func (s *SCSCF) ownEntry(v string) bool {
	a, err := sip.ParseAddr(v)
	return err == nil && s.Node.IsLocal(&a.URI) && !s.Node.Elsewhere(&a.URI, nil)
}

// learnTargets keeps the remote targets of the tracked legs a subsequent
// request belongs to current: a target refresh request's Contact, and the
// Contact of a 2xx answering it (RFC 3261 §12.2.1.2, §12.2.2).
func (s *SCSCF) learnTargets(r *proxy.Request, legs []trackedLeg) {
	if len(legs) == 0 || !targetRefresh(r.In.Method) {
		return
	}
	in := r.In
	contact := contactOf(in)
	var from []trackedLeg // the legs whose sender this contact is
	if contact != "" {
		// Across a trunk, the tags say which party sent a request but
		// nothing checks them: where it came from decides. A carrier's
		// target is learnt only from that carrier, the core side's only
		// from elsewhere, so that a handset that swaps the tags cannot
		// name the carrier's target (Rule T relays to it).
		trunked, fromCarrier := trunkMarked(r.PoppedRoutes), false
		if trunked {
			fromCarrier = s.fromTrunkOf(in, s.dialogTrunk(r.PoppedRoutes, &legs[0]))
		}
		for _, l := range legs {
			side := l.side(in, true)
			if trunked && s.carrierSide(l, side, r.PoppedRoutes) != fromCarrier {
				continue
			}
			s.notePeer(l.key, side, false, false, contact)
			from = append(from, l)
		}
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 {
			// The other party has taken the request's contact as well now.
			for _, l := range from {
				s.retarget(l.key, l.side(in, true), contact)
			}
			if contact := contactOf(resp); contact != "" {
				for _, l := range legs {
					s.notePeer(l.key, l.side(in, false), false, false, contact)
					s.retarget(l.key, l.side(in, false), contact)
				}
			}
		}
		return prev == nil || prev(b, resp)
	}
}

// targetRefresh reports whether a request may change the remote target of
// its dialog: a re-INVITE (RFC 3261 §12.2) or an UPDATE (RFC 3311 §5.1),
// and the requests that keep a subscription (SUBSCRIBE, NOTIFY and REFER,
// RFC 6665). Others, an INFO for one, leave it as it is.
func targetRefresh(method string) bool {
	switch method {
	case sip.MethodInvite, sip.MethodUpdate, sip.MethodSubscribe, sip.MethodNotify, sip.MethodRefer:
		return true
	}
	return false
}

// trackedLeg is a call leg a subsequent request belongs to.
type trackedLeg struct {
	key     string
	fromTag string // the caller's From tag
	// For an ACK the live leg may disappear between translation and
	// forwarding. Keep its immutable destination until this ACK leaves.
	ackPeer  *peerSide
	ackTrunk *config.Trunk // for a late ACK, from this configuration only
}

// side names the party of the leg that sent a request (sender) or that
// it goes to, by the request's tags (RFC 3261 §12.2).
func (l trackedLeg) side(m *sip.Message, sender bool) string {
	fromCaller := m.FromTag() == l.fromTag
	switch {
	case fromCaller == sender:
		return peerCaller
	case fromCaller:
		return peerCallee + m.ToTag()
	default:
		return peerCallee + m.FromTag()
	}
}

// carrierSide reports whether a party of a leg whose route crosses a trunk
// is a carrier: the caller of a call from a trunk (the leg inbound, or a
// route that names the trunk it came in by), the callee of a call this
// node sent to a trunk.
func (s *SCSCF) carrierSide(l trackedLeg, side string, popped []sip.Addr) bool {
	carrier := false
	s.Calls.Update(l.key, func(c *calls.Call) {
		if side == peerCaller {
			carrier = c.Leg == "inbound"
		} else {
			_, carrier = c.Data["trunk"].(*trunkLeg)
		}
	})
	if side == peerCaller && !carrier {
		for _, p := range popped {
			carrier = carrier || p.URI.HasParam("ingress")
		}
	}
	return carrier
}

// dialogTrunk is the trunk a dialog crosses this node to: the one a
// popped Route names (;trunk=<id>, or ;ingress=<id> on a carrier's call),
// else the one the leg was set up with.
func (s *SCSCF) dialogTrunk(popped []sip.Addr, leg *trackedLeg) *config.Trunk {
	cfg := s.Cfg()
	for i := len(popped) - 1; i >= 0; i-- {
		for _, p := range []string{"trunk", "ingress"} {
			if id, _ := popped[i].URI.Param(p); id != "" {
				return cfg.Trunk(id)
			}
		}
	}
	if leg == nil {
		return nil
	}
	id := ""
	s.Calls.Update(leg.key, func(c *calls.Call) { id = c.Trunk })
	if id == "" {
		return nil
	}
	return cfg.Trunk(id)
}

// trunkHasAddr reports whether an address is a trunk's: its own address,
// or among its inbound addresses (an ip:port entry only with that port).
// The trunk's own address takes in every port of its host, unless an
// ip:port entry names that host: the host is then shared (a peer beside
// this node, listed by its port so that the P-CSCF and the rest of the
// host are not the carrier), and only the trunk's own port and the listed
// ones are the trunk's. It says where a request may not go but through the
// routing rules; where one came from is trunkSource's to say. Addresses
// are compared as the IPv4 addresses they reach (reached).
func trunkHasAddr(t config.Trunk, ap netip.AddrPort) bool {
	a := reached(ap.Addr())
	ip, isIP := trunkIP(t)
	ip = reached(ip)
	shared := false
	for _, c := range t.InboundIPs {
		if p, err := netip.ParseAddrPort(c); err == nil {
			if reached(p.Addr()) == a && p.Port() == ap.Port() {
				return true
			}
			shared = shared || isIP && reached(p.Addr()) == ip
			continue
		}
		if p, err := netip.ParsePrefix(config.CIDR(c)); err == nil && (p.Contains(a) || p.Contains(ap.Addr().Unmap())) {
			return true
		}
	}
	return isIP && ip == a && (!shared || ap.Port() == trunkPort(t))
}

// trunkPort is the port of a trunk's address: as written, else the
// default of its transport (RFC 3261 §19.1.2: 5061 over TLS, else 5060).
func trunkPort(t config.Trunk) uint16 {
	if u, err := sip.ParseURI("sip:" + trunkHost(t)); err == nil && u.Port != 0 {
		return uint16(u.Port)
	}
	if t.UsesTLS() {
		return 5061
	}
	return 5060
}

// carrierURI reports whether a URI names a carrier: the name of a trunk's
// address, or one of a trunk's addresses (trunkHas). A carrier with
// several servers may answer a call from another one than the trunk's
// address.
func (s *SCSCF) carrierURI(ctx context.Context, u *sip.URI) bool {
	if s.carrierHost(u.Host) {
		return true
	}
	ip, ok := u.IP()
	return ok && s.carrierAddr(ctx, netip.AddrPortFrom(ip.Unmap(), uint16(u.PortOrDefault())))
}

// carrierCalled reports whether a URI names the carrier of one of the
// trunks which selects: those whose calls this node delivers without
// anchoring their media (unanchored), and on a call diverted to voicemail
// the voicemail trunk as well (partyCarriers). Only an anchored call's
// route names its trunk (;ingress=<id>), so the caller of a dialog whose
// route names none, and that this node no longer tracks, may be such a
// carrier, and no other; a call diverted to voicemail is never anchored,
// and its route names no trunk.
func (s *SCSCF) carrierCalled(ctx context.Context, u *sip.URI, which func(config.Trunk) bool) bool {
	ip, isIP := u.IP()
	host := dnsName(u.Host)
	for _, t := range s.Cfg().Routing.Trunks {
		if !which(t) {
			continue
		}
		if n := trunkName(t); n != "" && n == host {
			return true
		}
		if isIP && s.trunkHas(ctx, t, netip.AddrPortFrom(ip.Unmap(), uint16(u.PortOrDefault()))) {
			return true
		}
	}
	return false
}

// fromTrunkOf reports whether a request came from the carrier of trunk t,
// by t's own rules for where its carrier sends from (trunkSource): an
// ip:port inbound entry names one peer on a host this node shares, and
// the P-CSCF or anything else on that host is not it. Trunks to one
// carrier (a failover route, a TLS one) may list the same inbound
// addresses, and the first trunk an address matches, which names the
// trunk a new call came in by (trunkFrom), need not be t. A trunk disabled
// during a call still knows its carrier.
func (s *SCSCF) fromTrunkOf(m *sip.Message, t *config.Trunk) bool {
	return m.Recv != nil && t != nil && trunkSource(*t, m.Recv.Src)
}

// carrierSent reports whether a subsequent request is held to a carrier's
// rules for where it may go: it came from outside the core, whence
// requests reach this node across a trunk (a handset's and a SIP account's
// come through the P-CSCF and the accounts function, which are the core),
// or from the carrier of a trunk, enabled or not (trunkSource), on an
// address the core shares. Such a sender is known by its address alone,
// which a datagram can forge.
func (s *SCSCF) carrierSent(m *sip.Message) bool {
	if !s.Node.E.FromCore(m) {
		return true
	}
	if m.Recv == nil || m.Recv.Loopback {
		return false
	}
	for _, t := range s.Cfg().Routing.Trunks {
		if trunkSource(t, m.Recv.Src) {
			return true
		}
	}
	return false
}

// notRemoteTarget refuses a subsequent request whose Request-URI is not a
// remote target of the party its tags name (RFC 3261 §12.2.1.1): it is
// not the dialog's.
const notRemoteTarget = "Forbidden (Request-URI is not the dialog's remote target)"

// misdirected reports whether dialogHop refused a request as not its
// dialog's (notRemoteTarget), or for a Request-URI that is not a URI as
// written. Any other refusal is of where the request would go.
func misdirected(code int, reason string) bool {
	return code == 400 || reason == notRemoteTarget
}

// passStoppedTAS takes the entry of a TAS that has died with its node off
// the route, if the route goes on after it. The TAS relayed such a call and
// no other knows it: there is nothing for it to do any more, and a hang-up
// sent to it would reach nobody. What a TAS keeps from the other party stays
// away: the header that names a SIP account, and a request to record a
// malicious call, which is for the TAS alone and goes nowhere instead.
func (s *SCSCF) passStoppedTAS(out *sip.Message) {
	if strings.HasPrefix(out.Get(sip.HdrContentType), "application/vnd.etsi.mcid+xml") {
		return
	}
	for len(out.Values(sip.HdrRoute)) > 1 && s.stoppedTAS(out.First(sip.HdrRoute)) {
		out.PopFirst(sip.HdrRoute)
		out.Del(core.HdrAccount)
	}
}

// stoppedTAS reports whether a route entry is that of a TAS which has died
// with its node.
func (s *SCSCF) stoppedTAS(entry string) bool {
	a, err := sip.ParseAddr(entry)
	return err == nil && a.URI.HasParam("tas") && s.StoppedTAS != nil && s.StoppedTAS(&a.URI)
}

// dialogHop decides where a subsequent request goes once this node's own
// Route entries are removed (in as received, out as it will be sent on):
// the target to forward it with, or the final response that refuses it.
// leg is the tracked leg it belongs to by its tags (nil for none; heldLeg
// then finds one its Call-ID and route name).
func (s *SCSCF) dialogHop(ctx context.Context, in, out *sip.Message, popped []sip.Addr, leg *trackedLeg) (proxy.Target, int, string) {
	t := trunkTarget(popped)
	var saved *config.Trunk
	if leg != nil && leg.ackTrunk != nil {
		saved = s.dialogTrunk(popped, nil)
		if saved != leg.ackTrunk {
			return t, 403, notRemoteTarget
		}
	}
	s.passStoppedTAS(out)
	if top := out.First(sip.HdrRoute); top != "" {
		return s.routeHop(ctx, in, out, t, top)
	}
	// The request leaves by its Request-URI, which is checked here as
	// forwarding reads it (proxy.Node.nextHops: the URI between a '<' and
	// the next '>', wherever they stand). A bare URI (RFC 3261 §25.1) reads
	// the same both ways; anything else is refused, and so is one that does
	// not parse, which no check below would see. The parser refuses such a
	// Request-URI on the wire, but a request a co-located function hands
	// over in memory is not parsed.
	u, err := sip.ParseURI(out.RequestURI)
	if err != nil || !sip.PlainRequestURI(out.RequestURI) {
		return t, 400, "Bad Request (Request-URI)"
	}
	if trunkMarked(popped) {
		if leg != nil {
			// As on any tracked leg, a party reached through other hops
			// (a handset behind its P-CSCF) is reached by Route, and a leg
			// set up here knows every party: a request for one without a
			// Route, or for a party it does not know (the P-CSCF gives the
			// handset's requests the caller's identity in To), has its
			// tags swapped.
			p, known := s.outgoingPeer(leg, in)
			if known && p.Beyond || !known && s.setUpHere(leg) {
				return t, 403, notRemoteTarget
			}
		}
		// The carrier's own requests go to the core side of the dialog, and
		// across a trunk no longer configured, or that the route does not
		// name, a request goes where it says, only where no rule forbids
		// (trunkExitHop). Requests to a carrier, or to the target the
		// carrier gave, go there (trunkPeerHop).
		tr := saved
		if tr == nil {
			tr = s.dialogTrunk(popped, leg)
		}
		if tr == nil || s.fromTrunkOf(in, tr) {
			as := s.asEnds(ctx, &u, out)
			dsts, code, reason := s.trunkExitHop(ctx, in, out, &u, as)
			if code != 0 {
				return t, code, reason
			}
			pin(&t, dsts, s.configured(ctx, dsts, as))
			return t, 0, ""
		}
		if dsts := s.trunkPeerHop(ctx, in, out, &u, tr, leg); dsts != nil {
			pin(&t, dsts, s.configured(ctx, dsts, nil))
			return t, 0, ""
		}
		// The trunk's own address, as configured (trunkHop).
		s.trunkHop(&t, tr)
		s.M.Sessions.With("scscf", "dialog", "to_trunk").Inc()
		s.noteHop(in, "in-dialog request sent to its trunk's address, not to its Request-URI; if the carrier answers from "+
			"that address, list it in the trunk's inbound_ips", "trunk", tr.ID, "ruri", out.RequestURI)
		return t, 0, ""
	}
	if leg != nil {
		side := leg.side(in, false)
		if p, ok := s.Calls.Value(leg.key, side).(peerSide); ok {
			// A party reached through other hops is reached by Route: a
			// request for it without one has its tags swapped.
			if p.Beyond || !slices.Contains(p.Targets, targetKey(out.RequestURI)) {
				return t, 403, notRemoteTarget
			}
			return s.toParty(ctx, t, out, &u, popped)
		}
		if s.setUpHere(leg) {
			// No response gave this tag.
			return t, 403, notRemoteTarget
		}
	} else if held := s.heldLeg(in, popped); held != nil {
		// Tags a handset changed do not take its request out of the leg
		// its Call-ID and route name: it goes to a party of the leg or
		// nowhere.
		if !s.partyTarget(held, out.RequestURI) {
			return t, 403, notRemoteTarget
		}
		return s.toParty(ctx, t, out, &u, popped)
	}
	if asDialog(popped) {
		as := s.serverEnds(ctx, s.asNames(&u, in), out.CallID())
		dsts, code, reason := s.asHop(ctx, in, out, &u, as)
		if code != 0 {
			return t, code, reason
		}
		pin(&t, dsts, s.configured(ctx, dsts, as))
		return t, 0, ""
	}
	legs := legKinds(popped)
	vmBye := in.Method == sip.MethodBye && slices.Contains(legs, "vm")
	which := unanchored
	if vmBye {
		which = s.partyCarriers(legs)
	}
	if (slices.Contains(legs, "term") || vmBye) && s.carrierCalled(ctx, &u, which) {
		// The caller of a call this node delivered may be a carrier
		// whose calls' media it does not anchor: their routes name no
		// trunk. A call diverted to voicemail is one too, and a BYE
		// still clears it there, as in a dialog an application server
		// answered (asHop), and at the platform behind the voicemail
		// trunk, whatever that trunk's anchor_media (partyCarriers). The
		// request goes to that carrier and nowhere else; to anywhere else
		// it is checked as below.
		if dsts, code, _ := s.carrierHop(ctx, out, &u, which); code == 0 {
			pin(&t, dsts, s.configured(ctx, dsts, nil))
			return t, 0, ""
		}
	}
	// A BYE as well: it still ends a dialog this node no longer knows (set
	// up before a restart, or swept), but goes only where the dialog's
	// other requests may.
	as := s.asEnds(ctx, &u, out)
	dsts, code, reason := s.offnetTargets(ctx, out, &u, as)
	if code != 0 {
		return t, code, reason
	}
	pin(&t, dsts, s.configured(ctx, dsts, as))
	return t, 0, ""
}

// setUpHere reports whether a tracked leg knows every party of its dialog:
// this node saw its INVITE and kept every tag that answered. A leg carried
// on from another node of a cluster knows none.
func (s *SCSCF) setUpHere(leg *trackedLeg) bool {
	_, setUp := s.Calls.Value(leg.key, peerCaller).(peerSide)
	more, _ := s.Calls.Value(leg.key, peerMore).(bool)
	return setUp && !more
}

func (s *SCSCF) outgoingPeer(leg *trackedLeg, in *sip.Message) (peerSide, bool) {
	if leg.ackPeer != nil {
		return *leg.ackPeer, true
	}
	p, ok := s.Calls.Value(leg.key, leg.side(in, false)).(peerSide)
	return p, ok
}

// peerTarget reports whether a request of a tracked leg goes to a remote
// target that the party it is for gave, and that party is reached without
// other hops.
func (s *SCSCF) peerTarget(leg *trackedLeg, in *sip.Message, ruri string) bool {
	if leg == nil {
		return false
	}
	p, ok := s.outgoingPeer(leg, in)
	return ok && !p.Beyond && slices.Contains(p.Targets, targetKey(ruri))
}

// heldLeg is the call leg a subsequent request belongs to by its Call-ID
// and the legs its route names when its tags are not the leg's, so that
// callFor finds none: the P-CSCF's signature over a handset's route set
// covers the Call-ID but not the tags, which the handset writes as it
// likes. Only a leg this node set up knows the parties to hold such a
// request to (setUpHere). One carried on from another node, or with more
// tags than are kept, holds none, and a replica is not carried on for tags
// that are not its dialog's.
func (s *SCSCF) heldLeg(in *sip.Message, popped []sip.Addr) *trackedLeg {
	for _, name := range legsOf(popped) {
		for _, k := range legKeys(in.CallID(), name) {
			c, ok := s.Calls.Get(k)
			if !ok || ofDialog(in, c.FromTag) {
				continue
			}
			if l := (trackedLeg{key: k, fromTag: c.FromTag}); s.setUpHere(&l) {
				return &l
			}
		}
	}
	return nil
}

// partyTarget reports whether a URI is a remote target that some party of
// a tracked leg gave, a party reached without other hops: where the leg's
// own requests without a Route may go, whoever the tags say sent them.
func (s *SCSCF) partyTarget(leg *trackedLeg, ruri string) bool {
	k := targetKey(ruri)
	found := false
	s.Calls.Update(leg.key, func(c *calls.Call) {
		for _, v := range c.Data {
			if p, ok := v.(peerSide); ok && !p.Beyond && slices.Contains(p.Targets, k) {
				found = true
			}
		}
	})
	return found
}

// legAS names the leg of a dialog an application server answered itself.
// This node's Record-Route towards an application server carries it as a
// parameter (toAS), which only this node reads; an earlier version wrote
// none there, and ignores it.
const legAS = "as"

// asDialog reports whether this node's entries that a subsequent request
// came through are those of a hop to an application server: each carries
// ;as, or (as an earlier version wrote it) no parameter but lr and
// transport, and none names a leg this node routed on. The route set then
// ends at an application server that answered itself.
func asDialog(popped []sip.Addr) bool {
	if len(popped) == 0 {
		return false
	}
	for _, p := range popped {
		if p.URI.User != "" || !p.URI.HasParam(legAS) && !plainRoute(&p.URI) {
			return false
		}
		for _, leg := range []string{"orig", "term", "vm", "trunk", "ingress"} {
			if p.URI.HasParam(leg) {
				return false
			}
		}
	}
	return true
}

// plainRoute reports whether a URI has no parameter but lr and transport.
func plainRoute(u *sip.URI) bool {
	for _, item := range strings.Split(u.Params, ";") {
		name, _, _ := strings.Cut(item, "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "", "lr", "transport":
		default:
			return false
		}
	}
	return true
}

// asHop decides where a subsequent request goes in a dialog with an
// application server that answered itself (asDialog) when no party of it
// is known: the server answered something other than an INVITE (a message
// waiting subscription), or the dialog began before a restart, on another
// node of a cluster or with an earlier version. The dialog is between a
// party and an application server, which is in the core or configured,
// so a request goes there and nowhere else: to an address of the core or
// of the host of an application server this node names (asNames), but
// never to an address no SIP server has (noServer), nor to this node's
// addresses but at its SIP listeners (hostAddr: loopback only in a lab),
// where its other services listen as well, or at exactly that server's
// own endpoint, where this node sends it initial requests (toAS). as are
// the endpoints of the servers whose host the URI names (asNames), nil for
// none. The request is pinned to the addresses so checked (so that the
// address checked is the address used); an address of the name that is
// refused is dropped, and the request fails over to the others in order. A
// BYE also goes to a carrier whose calls' media is not anchored (the
// caller of a call the server answered), so that a call can always be
// cleared.
func (s *SCSCF) asHop(ctx context.Context, in, out *sip.Message, u *sip.URI, as *endpoints) ([]transport.Target, int, string) {
	if !u.IsSIP() {
		return nil, 416, "Unsupported URI Scheme"
	}
	if in.Method == sip.MethodBye && s.carrierCalled(ctx, u, unanchored) {
		if dsts, code, _ := s.carrierHop(ctx, out, u, unanchored); code == 0 {
			return dsts, 0, ""
		}
	}
	return s.keptTargets(ctx, out, u, func(d transport.Target) string {
		ap := netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
		switch {
		case s.noServer(ap.Addr()):
			return "no SIP server's address"
		case as == nil && !s.Node.E.CoreAddr(ap.Addr()):
			return "Request-URI is neither the core's nor an application server's"
		}
		if why := s.hostAddr(ap, d.Proto); why != "" && !as.has(d) {
			return why
		}
		return ""
	})
}

// sameHost reports whether a server name (a SIP URI) and a URI name the
// same host, whatever the port.
func sameHost(name string, u *sip.URI) bool {
	n, err := sip.ParseURI(strings.TrimSpace(name))
	if err != nil || n.Host == "" {
		return false
	}
	if a, ok := n.IP(); ok {
		b, ok := u.IP()
		return ok && a.Unmap() == b.Unmap()
	}
	return strings.EqualFold(n.HostAddr(), u.HostAddr())
}

// refuseHop counts a subsequent request refused by dialogHop and notes it.
// One refused for going to a host of the core's networks that is not the
// core's (lanForbidden) is counted apart, lan_refused: it is also what a
// carrier's requests towards another node of the core get while the core's
// addresses lack that node's, and it was noted with the address refused
// where that was known (trunkExitHop: noteLAN).
func (s *SCSCF) refuseHop(in *sip.Message, code int, reason string) {
	if reason == lanForbidden {
		s.M.Sessions.With("scscf", "dialog", "lan_refused").Inc()
		return
	}
	s.M.Sessions.With("scscf", "dialog", "target_refused").Inc()
	s.noteHop(in, "in-dialog request not relayed to its Request-URI", "code", code, "reason", reason)
}

// noteLAN logs that a request from outside the core was not relayed to a
// host of the core's networks that is not the core's (lanHost), with the
// address, port and transport refused, and what to do if that is another
// node of the core: list its SIP address in sip_guard.trusted. At most once
// a minute, so a flood does not fill the log, and apart from noteHop, so
// that the other refusals do not hide it.
func (s *SCSCF) noteLAN(in *sip.Message, d transport.Target) {
	now := time.Now().UnixNano()
	last := s.lanWarned.Load()
	if now-last < int64(time.Minute) || !s.lanWarned.CompareAndSwap(last, now) {
		return
	}
	src := ""
	if in.Recv != nil {
		src = in.Recv.Src.String()
	}
	s.Log.Warn("in-dialog request from outside the core not relayed: its next hop is a host of the core's networks that is not the core's; "+
		"if it is another node of the core, list that node's SIP address in sip_guard.trusted",
		"method", in.Method, "source", src, "call_id", in.CallID(),
		"address", d.Addr.Addr().Unmap().String(), "port", d.Addr.Port(), "transport", d.Proto)
}

// noteHop logs what dialogHop did with a request, at most once a minute so
// a flood does not fill the log.
func (s *SCSCF) noteHop(in *sip.Message, msg string, args ...any) {
	now := time.Now().UnixNano()
	last := s.hopWarned.Load()
	if now-last < int64(time.Minute) || !s.hopWarned.CompareAndSwap(last, now) {
		return
	}
	src := ""
	if in.Recv != nil {
		src = in.Recv.Src.String()
	}
	s.Log.Warn(msg, append([]any{"method", in.Method, "source", src, "call_id", in.CallID()}, args...)...)
}
