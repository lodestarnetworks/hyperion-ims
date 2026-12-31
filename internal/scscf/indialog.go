package scscf

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// legsOf lists the call legs whose Record-Route entries a subsequent
// request came through, each by its kind and the id that its key ends in, if
// any (legParam). Several of ours can be adjacent (originating and
// terminating legs of an on-net call with no application server between),
// and all of them are popped in one pass.
func legsOf(popped []sip.Addr) []string {
	var out []string
	for _, p := range popped {
		if in := "inbound" + legID(&p.URI, ingressIDParam); p.URI.HasParam("ingress") && !slices.Contains(out, in) {
			out = append(out, in)
		}
		id := legID(&p.URI, legIDParam)
		switch {
		case p.URI.HasParam(legExit):
			out = append(out, legExit+id)
		case p.URI.HasParam("orig"):
			out = append(out, "orig"+id)
		case p.URI.HasParam("term"):
			out = append(out, "term"+id)
		case p.URI.HasParam("vm"):
			out = append(out, "vm"+id)
		case p.URI.HasParam("trunk"):
			out = append(out, "trunk"+id)
		case p.URI.HasParam(legAS):
			out = append(out, legAS)
		}
	}
	return out
}

// A trunk crossing has a Record-Route on each interface, and so has a call
// diverted to voicemail, which may cross a trunk too (voicemailTarget). In
// either direction, the last local Route removed identifies the outgoing
// interface: the ACK and BYE of a call to a voicemail trunk leave from the
// trunk's listener, as its INVITE did, where a carrier that knows this node
// by its address expects them.
func trunkTarget(popped []sip.Addr) proxy.Target {
	if len(popped) > 0 {
		uri := &popped[len(popped)-1].URI
		if uri.HasParam("trunk") || uri.HasParam("ingress") || uri.HasParam("vm") {
			return proxy.Target{RouteSource: uri}
		}
	}
	return proxy.Target{}
}

// ofDialog reports whether an in-dialog request belongs to the call leg
// whose caller tagged its From with fromTag: from the caller it carries the
// tag in From, from the called side in To (RFC 3261 §12.2).
func ofDialog(m *sip.Message, fromTag string) bool {
	return fromTag != "" && (m.FromTag() == fromTag || m.ToTag() == fromTag)
}

// legKeys are the keys of the tracked legs a leg entry of a route may
// stand for: a trunk crossing may be on an originating, inbound or
// terminating leg, and a diversion to voicemail on a terminating or an
// originating one.
func legKeys(callID, leg string) []string {
	kinds, kind := []string{legKind(leg)}, legKind(leg)
	switch kind {
	case "trunk":
		kinds = []string{"orig", "inbound", "term"}
	case "vm":
		kinds = []string{"term", "orig"}
	}
	for i := range kinds {
		kinds[i] = calls.Key("scscf", callID, kinds[i]+leg[len(kind):])
	}
	return kinds
}

// callFor finds the tracked leg for an in-dialog request: by its Call-ID
// and the leg its route names, and only when its tags are the dialog's.
func (s *SCSCF) callFor(m *sip.Message, leg string) (*calls.Call, string) {
	callID := m.CallID()
	keys := legKeys(callID, leg)
	for _, k := range keys {
		if c, ok := s.Calls.Get(k); ok && ofDialog(m, c.FromTag) {
			return c, k
		}
	}
	// A dialog another node set up: carry it on here.
	if f := s.ReplicaDialog; f != nil {
		for _, k := range keys {
			if leg, ok := f(k); ok && ofDialog(m, leg.Call.FromTag) {
				if c := s.CarryOn(leg, true); ofDialog(m, c.FromTag) {
					return c, k
				}
			}
		}
	}
	return nil, ""
}

// trunkMarked reports whether a route names a trunk crossing of this node
// (its Record-Route on a carrier's interface).
func trunkMarked(popped []sip.Addr) bool {
	for _, p := range popped {
		if p.URI.HasParam("trunk") || p.URI.HasParam("ingress") {
			return true
		}
	}
	return false
}

// fromCoreOrTrunk reports whether a request came from inside the IMS core
// or from a carrier of a configured trunk.
func (s *SCSCF) fromCoreOrTrunk(m *sip.Message) bool {
	return s.Node.E.FromCore(m) || m.Recv != nil && s.trunkFrom(m.Recv.Src) != nil
}

// untrackedDialog decides a subsequent request that matches no call leg
// this node tracks (RFC 3261 §12.2.2: 481 for a dialog it does not know):
// a BYE from inside the core or from a carrier still ends a dialog this
// node no longer tracks (set up before a restart, or swept), so the far
// end stops too; a request from inside the core is relayed (subscriptions
// and other dialogs with application servers, which this node does not
// track, and calls across a trunk it no longer tracks, whose session
// refreshes would otherwise end them); and so is one from the carrier of
// the trunk such a call crosses (the one its route names, or any trunk's
// for a route of an earlier version that names none). Anything else is
// not relayed: from outside the core only the dialogs this node set up
// are. A carrier's request in a dialog this node set up comes through this
// node's Record-Route on the carrier's side (;trunk=, ;ingress=), so one
// whose route holds no entry of this node (carrierSent, nothing popped), a
// BYE too, is in no such dialog. Where a relayed request may go is
// dialogHop's to decide.
func (s *SCSCF) untrackedDialog(r *proxy.Request) bool {
	switch {
	case len(r.PoppedRoutes) == 0 && s.carrierSent(r.In):
		return false
	case r.In.Method == sip.MethodBye:
		return s.fromCoreOrTrunk(r.In)
	case s.Node.E.FromCore(r.In):
		return true
	case trunkMarked(r.PoppedRoutes):
		if t := s.dialogTrunk(r.PoppedRoutes, nil); t != nil {
			return s.fromTrunkOf(r.In, t)
		}
		return !trunkNamed(r.PoppedRoutes) && s.fromCoreOrTrunk(r.In)
	default:
		return false
	}
}

// trunkNamed reports whether a route names the trunk it crosses.
func trunkNamed(popped []sip.Addr) bool {
	for _, p := range popped {
		for _, name := range []string{"trunk", "ingress"} {
			if id, _ := p.URI.Param(name); id != "" {
				return true
			}
		}
	}
	return false
}

// heldElsewhere is the entry of this function's that the route of a request goes
// on to, at an address that another core holds: a trunk's, on a floating address.
// That core has the carrier and the relay, translates the request for them, and
// takes the call over if it has to. Two that did so in the same moment would each
// record it, or number the request twice. It is nil for any other route, for a
// call whose way out is that core's own leg (legExit), and while the other core
// cannot do its part (keepsTo).
func (s *SCSCF) heldElsewhere(in, out *sip.Message, popped []sip.Addr) *sip.URI {
	next, err := sip.ParseAddr(out.First(sip.HdrRoute))
	if err != nil || len(popped) == 0 || next.URI.HasParam(legExit) || !s.Node.IsLocal(&next.URI) || !s.Node.Elsewhere(&next.URI, in) {
		return nil
	}
	for _, leg := range legsOf(popped) {
		if slices.ContainsFunc(legKeys(in.CallID(), leg), s.keepsTo) {
			return nil
		}
	}
	return &next.URI
}

// keepsTo reports whether the requests of a leg have to go through this core: the
// leg is its own, and the others have not been told of it yet, or its audio goes
// through a relay here that does not go with the trunk's address. Those of an
// emergency call that this core has go through it as they always have.
func (s *SCSCF) keepsTo(key string) bool {
	c, ok := s.Calls.Snapshot(key)
	switch {
	case c.Emergency:
		return true
	case !ok, c.Guest != "":
		return false
	}
	ml := s.MediaLegOf(key)
	return c.State != "answered" || ml != nil && ml.Here()
}

// passToHolder sends a request on as it came to the core that holds the address
// of the next entry of its route (heldElsewhere). It reports false for one that
// this core deals with.
//
// The other core believes what comes from this one, so the sender is held here
// to what that core would hold it to (mayPass). This core's entries go along at
// the address of the next one. Whoever holds that takes them off, and a core that
// does not hold it (any more) sends the request on: an entry at this core's own
// address would bring it back here.
func (s *SCSCF) passToHolder(r *proxy.Request) bool {
	next := s.heldElsewhere(r.In, r.Out, r.PoppedRoutes)
	if next == nil {
		return false
	}
	switch code, reason := s.mayPass(r.Ctx, r.In, r.Out, r.PoppedRoutes); code {
	case 0:
	case 481:
		return false // inDialog refuses it
	default:
		s.refuseHop(r.In, code, reason)
		r.Reply(code, reason, nil)
		return true
	}
	s.followCall(r)
	prependEntries(r.Out, r.PoppedRoutes, next)
	r.ForwardOrFail(proxy.Target{NextHop: next.String()})
	return true
}

// passAckToHolder is passToHolder for an ACK, which goes the way of its INVITE. If
// this core translated it, the carrier would get it with another number than the
// INVITE had, and go on repeating its answer. An emergency call's is dealt with
// here, as it always has been.
func (s *SCSCF) passAckToHolder(a *proxy.Ack) bool {
	next := s.heldElsewhere(a.In, a.Out, a.PoppedRoutes)
	if next == nil {
		return false
	}
	if c, _ := s.legOf(a.In, a.PoppedRoutes); c.Emergency {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if code, reason := s.mayPass(ctx, a.In, a.Out, a.PoppedRoutes); code != 0 {
		if code != 481 {
			s.refuseHop(a.In, code, reason)
		}
		return true // an ACK has no response: it is dropped
	}
	for _, leg := range legsOf(a.PoppedRoutes) {
		for _, k := range legKeys(a.In.CallID(), leg) {
			s.Acknowledged(k, a.In)
		}
	}
	prependEntries(a.Out, a.PoppedRoutes, next)
	if err := a.Forward(proxy.Target{NextHop: next.String()}); err != nil {
		s.Log.Debug("ACK not passed on", "err", err)
	}
	return true
}

func prependEntries(m *sip.Message, popped []sip.Addr, at *sip.URI) {
	for i := len(popped) - 1; i >= 0; i-- {
		m.Prepend(sip.HdrRoute, proxy.EntryAt(&popped[i].URI, at))
	}
}

// followCall has the legs that this core owns learn from a request that it passes
// on, and end with a hang-up: as a rule the other core tells of the end first. That
// one may have come back a moment ago and not know the call yet. So a hang-up of a
// call that is here gets a number that the carrier takes in any case.
func (s *SCSCF) followCall(r *proxy.Request) {
	var keys []string
	var mine []trackedLeg
	var ends []func()
	raise := false
	for _, leg := range legsOf(r.PoppedRoutes) {
		for _, k := range legKeys(r.In.CallID(), leg) {
			c, ok := s.Calls.Snapshot(k)
			if !ok || !ofDialog(r.In, c.FromTag) || slices.Contains(keys, k) {
				continue
			}
			tl, _ := s.Calls.Value(k, "trunk").(*trunkLeg)
			raise = raise || tl != nil && tl.CSeqOffset > 0 && r.In.FromTag() == tl.FromTag
			if c.Guest != "" {
				continue
			}
			keys, mine = append(keys, k), append(mine, trackedLeg{key: k, fromTag: c.FromTag})
			if r.In.Method == sip.MethodBye {
				ends = append(ends, s.hangUp(k, r.In, sip.ByeReason(r.In), byWhom(r.In.FromTag() == c.FromTag)))
			}
		}
	}
	s.learnTargets(r, mine)
	s.DialogSeen(keys, r.In, r.Out)
	if r.In.Method == sip.MethodBye && raise {
		raiseBye(r)
	}
	if len(ends) > 0 {
		r.OnDone = func(*sip.Message) {
			for _, end := range ends {
				end()
			}
		}
	}
}

// mayPass decides whether another core may get a request from this one: whether
// that core would take it from its sender (untrackedDialog), and send it where it
// goes from there. For one held to a carrier's rules (carrierSent) only this core
// can say. The code is 0, or what the request is refused with.
func (s *SCSCF) mayPass(ctx context.Context, in, out *sip.Message, popped []sip.Addr) (code int, reason string) {
	if _, known := s.legOf(in, popped); !known && !s.untrackedDialog(&proxy.Request{In: in, PoppedRoutes: popped}) {
		return 481, "Call/Transaction Does Not Exist"
	}
	if !s.carrierSent(in) {
		return 0, ""
	}
	rest, popped := out.Clone(), slices.Clone(popped)
	for {
		a, err := sip.ParseAddr(rest.First(sip.HdrRoute))
		if err != nil || !s.Node.IsLocal(&a.URI) {
			break
		}
		popped = append(popped, a)
		rest.PopFirst(sip.HdrRoute)
	}
	_, code, reason = s.dialogHop(ctx, in, rest, popped, nil)
	return code, reason
}

// legOf is a leg that the route of a request names and the request belongs to by
// its tags, of this core or of another. Unlike callFor it does not carry one of
// another core on here.
func (s *SCSCF) legOf(m *sip.Message, popped []sip.Addr) (calls.Call, bool) {
	for _, leg := range legsOf(popped) {
		for _, k := range legKeys(m.CallID(), leg) {
			if c, ok := s.Calls.Snapshot(k); ok && ofDialog(m, c.FromTag) {
				return c, true
			}
			if s.ReplicaDialog == nil {
				continue
			}
			if x, ok := s.ReplicaDialog(k); ok && ofDialog(m, x.Call.FromTag) {
				return x.Call, true
			}
		}
	}
	return calls.Call{}, false
}

// inDialog routes a subsequent request along its route set, translating
// identities on trunk legs and ending call legs on BYE.
func (s *SCSCF) inDialog(r *proxy.Request) {
	m := r.Out
	s.stripDialogAccount(r.In, m, r.PoppedRoutes)
	if s.passToHolder(r) {
		return
	}
	if !m.Has(sip.HdrRoute) {
		if u, err := sip.ParseURI(m.RequestURI); err == nil && s.Node.IsLocal(&u) {
			// Addressed to us: reg event subscription refresh.
			if r.In.Method == sip.MethodSubscribe && eventPackage(r.In) == "reg" {
				s.subscribe(r)
				return
			}
			r.Reply(481, "", nil)
			return
		}
	}
	var keys, mediaKeys, unknown []string
	var call *calls.Call
	var tracked []trackedLeg
	var missingTrunk bool
	for _, leg := range legsOf(r.PoppedRoutes) {
		c, k := s.callFor(r.In, leg)
		if c == nil {
			missingTrunk = missingTrunk || outward(leg)
			unknown = append(unknown, legKeys(r.In.CallID(), leg)...)
			continue
		}
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
			tracked = append(tracked, trackedLeg{key: k, fromTag: c.FromTag})
		}
		if call == nil {
			call = c
		}
		if (outward(leg) || legKind(leg) == "inbound") && !slices.Contains(mediaKeys, k) {
			mediaKeys = append(mediaKeys, k)
			if !s.trunkDialogMedia(r, c, k, outward(leg)) {
				return
			}
		}
	}
	if call == nil && !s.untrackedDialog(r) {
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return
	}
	if call != nil {
		// Most calls went through an application server that has no leg here.
		unknown = slices.DeleteFunc(unknown, func(k string) bool { return legName(k) == legAS })
	}
	if r.In.Method == sip.MethodBye && len(unknown) > 0 && s.UnknownBye != nil {
		s.UnknownBye(unknown, r.In)
	}
	if missingTrunk && s.untrackedRelayRequired(r.PoppedRoutes) && !s.trunkDialogMedia(r, nil, "", true) {
		return
	}
	leaves := leavesBy(r.PoppedRoutes, tracked)
	if r.In.Method == sip.MethodBye && exitLost(r.PoppedRoutes, tracked) && !s.carrierSent(r.In) {
		raiseBye(r)
	}
	target, code, reason := s.dialogHop(r.Ctx, r.In, m, r.PoppedRoutes, leaves)
	fromCaller := call != nil && r.In.FromTag() == call.FromTag
	if code != 0 {
		s.refuseHop(r.In, code, reason)
		r.Reply(code, reason, nil)
		if r.In.Method == sip.MethodBye && !misdirected(code, reason) {
			// Its sender has hung up whatever the answer (RFC 3261
			// §15.1.1): the legs end, as when the next hop does not answer,
			// so that their media and charging do not outlive the call.
			why := "BYE (next hop refused)"
			if code == 503 {
				why = "BYE (next hop unreachable)"
			}
			for _, k := range keys {
				s.hangUp(k, r.In, why, byWhom(fromCaller))()
			}
		}
		return
	}
	if s.PrepareCarrierHangup != nil && len(keys) == 1 && s.carrierHangup(r, keys[0], call) {
		if local, ok := s.PrepareCarrierHangup(r, keys[0]); ok {
			target = local
		}
	}
	s.learnTargets(r, tracked)
	s.DialogSeen(keys, r.In, m)
	failed := r.OnFailure
	r.OnFailure = func(best *sip.Message) bool {
		return s.retryPastTAS(r, leaves) || failed != nil && failed(best)
	}
	if !r.ForwardOrFail(target) {
		if r.In.Method == sip.MethodBye {
			for _, k := range keys {
				s.hangUp(k, r.In, "BYE (next hop unreachable)", byWhom(fromCaller))()
			}
		}
		return
	}
	if r.In.Method == sip.MethodBye {
		by := "callee"
		if call != nil && r.In.FromTag() == call.FromTag {
			by = "caller"
		}
		ahead := s.legsAhead(m)
		for _, k := range keys {
			end := s.hangUp(k, r.In, sip.ByeReason(r.In), by)
			if !slices.Contains(ahead, k) {
				end()
				continue
			}
			// It ends when the request comes by again, which needs it to be
			// translated for the carrier. If it does not, when it is answered.
			done := r.OnDone
			r.OnDone = func(final *sip.Message) {
				end()
				if done != nil {
					done(final)
				}
			}
		}
	}
}

// carrierHangup checks the carrier side of a BYE on the original outbound
// leg. Only the carrier can enter here, before any local TAS or other core
// hop. The account still has to verify the exact flow and dialog it saved.
func (s *SCSCF) carrierHangup(r *proxy.Request, key string, owner *calls.Call) bool {
	m := r.In
	if m.Method != sip.MethodBye || m.EmergencyRoute || owner == nil || m.Recv == nil || m.Recv.Loopback ||
		m.Recv.Proto != "UDP" || m.Recv.Conn != nil || s.Node.E.FromCore(m) || len(r.PoppedRoutes) == 0 || len(r.PoppedRoutes) > 2 ||
		m.CallID() == "" || key != calls.Key("scscf", m.CallID(), "orig") {
		return false
	}
	if seq, method, ok := m.CSeq(); !ok || method != sip.MethodBye || seq == 0 || seq >= 1<<31 {
		return false
	}
	var trunk string
	s.Calls.Update(key, func(c *calls.Call) {
		tl, _ := c.Data["trunk"].(*trunkLeg)
		if c == owner && c.Function == "scscf" && c.Leg == "orig" && c.CallID == m.CallID() && c.Guest == "" &&
			!c.Emergency && c.State == "answered" && !c.Answered.IsZero() && c.FromTag != "" && c.ToTag != "" && c.FromTag != c.ToTag &&
			c.FromTag == m.ToTag() && c.ToTag == m.FromTag() && tl != nil && tl.Trunk == c.Trunk && tl.FromTag == c.FromTag {
			trunk = c.Trunk
		}
	})
	if trunk == "" {
		return false
	}
	// A change of listener gives the trunk two adjacent entries. Both
	// must name this trunk and neither may claim a second leg or a fork.
	for _, p := range r.PoppedRoutes {
		if p.URI.Params != ";lr;trunk="+trunk {
			return false
		}
	}
	tr := s.Cfg().Trunk(trunk)
	if tr == nil || !tr.Enabled || !s.fromTrunkOf(m, tr) {
		return false
	}
	l := s.trunkListener(tr)
	return l != nil && l.Proto() == "UDP" && m.Recv.Socket == l && m.Recv.Local == l.LocalAddr()
}

// hangUp is what a BYE does to a leg that is live now: it ends, unless it goes on
// with another phone's answer (core.Env.HungUp). Done a second time, by the same
// request as it came by again, it does nothing.
func (s *SCSCF) hangUp(key string, bye *sip.Message, why, by string) func() {
	owner, _ := s.Calls.Get(key)
	in, trunk, came := s.InAnswer(key, bye), s.Calls.Value(key, "trunk") != nil, time.Now()
	return func() {
		if in && !s.InAnswer(key, bye) {
			return
		}
		ends, left := s.HungUp(key, bye)
		if !ends {
			if s.LegChanged != nil {
				s.LegChanged(key)
			}
			return
		}
		s.Calls.EndOwnedAt(key, owner, 200, why, by, came)
		for _, d := range left {
			if !trunk {
				break
			}
			// The caller's ACK and BYE for this answer are still to come, and
			// nothing is left to translate them for the carrier (unwanted).
			d.ThroughHolder(s.away)
			safe.Go(s.Log, "answer without a leg", func() {
				s.Node.RequestTo(context.Background(), d, false, sip.MethodBye, "", nil, 4*time.Second)
			})
		}
	}
}

// legsAhead are the keys of the legs that a request may still come through at this
// function. A call that was forwarded has one leg for both its ways (legs.go).
func (s *SCSCF) legsAhead(m *sip.Message) (keys []string) {
	for _, v := range m.Values(sip.HdrRoute) {
		if a, err := sip.ParseAddr(v); err == nil && s.Node.IsLocal(&a.URI) {
			for _, leg := range legsOf([]sip.Addr{a}) {
				keys = append(keys, legKeys(m.CallID(), leg)...)
			}
		}
	}
	return keys
}

// retryPastTAS sends a request on that was on its way to a TAS when the TAS
// stopped with its node (passStoppedTAS): its sender would otherwise be told
// 408, and the other party of a hang-up never hear of it.
func (s *SCSCF) retryPastTAS(r *proxy.Request, leg *trackedLeg) bool {
	if bs := r.Branches(); len(bs) != 1 || !bs[0].Local {
		return false // something answered, or this was done already
	}
	before := len(r.Out.Values(sip.HdrRoute))
	if s.passStoppedTAS(r.Out); len(r.Out.Values(sip.HdrRoute)) == before {
		return false
	}
	target, code, _ := s.dialogHop(r.Ctx, r.In, r.Out, r.PoppedRoutes, leg)
	if code != 0 {
		return false
	}
	_, err := r.Forward(target)
	return err == nil
}

// The inbound carrier leg and an outbound trunk leg may share a call ID.
// Apply each leg in Route order and unwind responses in the reverse order.
func (s *SCSCF) trunkDialogMedia(r *proxy.Request, call *calls.Call, key string, translate bool) bool {
	fromCaller := call != nil && r.In.FromTag() == call.FromTag
	tl, _ := s.Calls.Value(key, "trunk").(*trunkLeg)
	required := call == nil || tl != nil && tl.RequireRelay || tl == nil && translate && s.untrackedRelayRequired(r.PoppedRoutes)
	if !translate {
		tl = nil
	}
	if tl != nil {
		fromCaller = r.In.FromTag() == tl.FromTag
		if fromCaller {
			trunkCallerHeaders(r.Out, tl)
		} else if tl.OrigFrom != "" {
			r.Out.Set(sip.HdrTo, tl.OrigFrom)
		}
	}
	ml, required := s.relayFor(key, r.In, required)
	ml = ml.ForDialog(r)
	if !s.reanchorMessage(r.Ctx, ml, required, fromCaller, r.Out, s.carrierSignal(r.In, translate, fromCaller)) {
		r.Reply(488, "Carrier media negotiation failed", nil)
		return false
	}
	previous := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if tl != nil && fromCaller {
			trunkCallerAnswer(resp, tl)
		} else if tl != nil && tl.TrunkFrom != "" {
			resp.Set(sip.HdrTo, tl.TrunkFrom)
		}
		if !s.reanchorMessage(context.Background(), ml, required, !fromCaller, resp, s.carrierSignal(resp, translate, !fromCaller)) {
			if resp.StatusCode >= 200 {
				r.Reply(488, "Carrier media negotiation failed", nil)
			}
			return false
		}
		return previous == nil || previous(b, resp)
	}
	return true
}

// relayFor is trunkMedia for a request, and whether the request may do without.
// The relay has the audio of the answer that the leg goes on with. A request in
// the dialog of another one gets no session, and changes no audio.
func (s *SCSCF) relayFor(key string, m *sip.Message, required bool) (*core.MediaLeg, bool) {
	ml := s.trunkMedia(key)
	if ml != nil && s.OtherAnswer(key, m) {
		return nil, true
	}
	return ml, required
}

// trunkMedia is the relay session of a leg that faces a carrier. That of a leg
// this node carries on for another one came here with the trunk's address, and
// is tied to the leg now: hold and codec changes go on through the relay, and
// its ports are free when the call ends.
func (s *SCSCF) trunkMedia(key string) *core.MediaLeg {
	if ml := s.MediaLegOf(key); ml != nil {
		return ml
	}
	var o core.MediaOptions
	if tl, _ := s.Calls.Value(key, "trunk").(*trunkLeg); tl != nil {
		o.RequireRelay, o.Record = tl.RequireRelay, tl.Record
	}
	return s.ResumeLeg(key, o)
}

func trunkCallerHeaders(m *sip.Message, tl *trunkLeg) {
	if tl.TrunkFrom != "" {
		m.Set(sip.HdrFrom, tl.TrunkFrom)
	}
	if n, method, ok := m.CSeq(); ok && tl.CSeqOffset > 0 {
		m.Set(sip.HdrCSeq, strconv.FormatUint(uint64(n+tl.CSeqOffset), 10)+" "+method)
	}
	stripInternal(m)
	sip.ToPlainSIP(m)
}

// trunkCallerAnswer undoes trunkCallerHeaders in the answer to such a request.
func trunkCallerAnswer(resp *sip.Message, tl *trunkLeg) {
	resp.Set(sip.HdrFrom, tl.OrigFrom)
	if n, method, ok := resp.CSeq(); ok && tl.CSeqOffset > 0 && n >= tl.CSeqOffset {
		resp.Set(sip.HdrCSeq, strconv.FormatUint(uint64(n-tl.CSeqOffset), 10)+" "+method)
	}
}

func byWhom(fromCaller bool) string {
	if fromCaller {
		return "caller"
	}
	return "callee"
}

// reanchorMessage passes an in-dialog offer or answer through the negotiated
// border leg; signal is where its sender signals from (core.Env.SignalOf).
// A failed negotiation must not send the original private SDP.
func (s *SCSCF) reanchorMessage(ctx context.Context, ml *core.MediaLeg, required, fromCaller bool, m *sip.Message, signal netip.Addr) bool {
	if required {
		negotiating := dialogMediaBody(m)
		switch {
		case m.StatusCode >= 300 || m.Method == sip.MethodBye || !m.IsRequest() && m.CSeqMethod() == sip.MethodBye:
			// Keep the failure or hangup, never its unanchored SDP.
			if negotiating {
				m.SetBody("", nil)
				m.Del(sip.HdrContentEncoding)
			}
			return true
		case ml == nil && (negotiating || m.Method == sip.MethodInvite):
			// The dialog can outlive the relay binding after takeover.
			// A re-INVITE without an offer invites one in the answer.
			// Keep the established call and allow bodyless UPDATE and BYE.
			s.M.RelayRejected.With("dialog", "unavailable").Inc()
			return false
		case negotiating && !validRelayBody(m):
			s.M.RelayRejected.With("dialog", "sdp").Inc()
			return false
		}
	}
	if ml == nil || !core.HasSDP(m) || m.StatusCode >= 300 {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	body, err := ml.PassFrom(ctx, core.KindOf(core.SDPAuto, m), fromCaller, core.SenderTag(m), m.SDP(), signal)
	if err != nil {
		if required {
			s.M.RelayRejected.With("dialog", relayFailure(err)).Inc()
		}
		return false
	}
	m.SetSDP(body)
	return true
}

// carrierSignal is where the sender of m signals from (core.Env.SignalOf)
// when m comes from the carrier's side of a trunk leg's anchoring: an
// incoming trunk's caller (outbound false), an outgoing trunk's callee
// (outbound true). The other side faces the core: what comes from there
// was sent by the core, or by a carrier through another of this node's
// anchorings (a call from one trunk routed out through another), and its
// sender's address says nothing about where the party is.
func (s *SCSCF) carrierSignal(m *sip.Message, outbound, fromCaller bool) netip.Addr {
	if fromCaller == outbound {
		return netip.Addr{}
	}
	return s.SignalOf(m)
}

// ackForTrunk applies trunk-leg translation to the end-to-end ACK and
// returns the call leg this node tracks that it leaves by (leavesBy; nil for
// none).
func (s *SCSCF) ackForTrunk(a *proxy.Ack) *trackedLeg {
	var seen []string
	var tracked []trackedLeg
	for _, leg := range legsOf(a.PoppedRoutes) {
		call, key := s.callFor(a.In, leg)
		var tl *trunkLeg
		l := trackedLeg{key: key}
		if call != nil {
			l.fromTag = call.FromTag
			if outward(leg) || legKind(leg) == "inbound" {
				// A BYE can finish the call after callFor but before either
				// lookup. Take both from one generation or use the late path.
				side := l.side(a.In, false)
				owned := false
				s.Calls.Update(key, func(c *calls.Call) {
					if c != call {
						return
					}
					owned = true
					tl, _ = c.Data["trunk"].(*trunkLeg)
					if p, ok := c.Data[side].(peerSide); ok && !c.Emergency {
						l.ackPeer = &p
					}
				})
				if !owned {
					call = nil
				}
			}
		}
		if call == nil {
			if outward(leg) && s.untrackedRelayRequired(a.PoppedRoutes) && dialogMediaBody(a.Out) {
				s.M.RelayRejected.With("dialog", "unavailable").Inc()
				declineRelayAck(a.Out)
			}
			continue
		}
		s.Acknowledged(key, a.In)
		tracked = append(tracked, l)
		if (!outward(leg) && legKind(leg) != "inbound") || slices.Contains(seen, key) {
			continue
		}
		seen = append(seen, key)
		fromCaller := a.In.FromTag() == call.FromTag
		required := tl != nil && tl.RequireRelay || tl == nil && outward(leg) && s.untrackedRelayRequired(a.PoppedRoutes)
		if outward(leg) {
			if tl != nil {
				fromCaller = a.In.FromTag() == tl.FromTag
				if fromCaller {
					trunkCallerHeaders(a.Out, tl)
				} else if tl.OrigFrom != "" {
					a.Out.Set(sip.HdrTo, tl.OrigFrom)
				}
			}
		}
		// A 2xx can carry the offer, with its answer in the ACK.
		ml, required := s.relayFor(key, a.In, required)
		if !s.reanchorMessage(context.Background(), ml, required, fromCaller, a.Out, s.carrierSignal(a.In, outward(leg), fromCaller)) {
			// ACK cannot receive a 488. Acknowledge the dialog and decline its streams.
			declineRelayAck(a.Out)
		}
	}
	return leavesBy(a.PoppedRoutes, tracked)
}

func declineRelayAck(m *sip.Message) {
	m.Del(sip.HdrContentEncoding)
	if body := sdp.RejectMedia(m.SDP(), "0.0.0.0"); len(body) != 0 {
		m.SetBody("application/sdp", body)
	} else {
		m.SetBody("", nil)
	}
}
