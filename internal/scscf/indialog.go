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
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// legsOf lists the call legs whose Record-Route entries a subsequent
// request came through. Several of ours can be adjacent (originating and
// terminating legs of an on-net call with no application server between),
// and all of them are popped in one pass.
func legsOf(popped []sip.Addr) []string {
	var out []string
	for _, p := range popped {
		if p.URI.HasParam("ingress") && !slices.Contains(out, "inbound") {
			out = append(out, "inbound")
		}
		switch {
		case p.URI.HasParam("orig"):
			out = append(out, "orig")
		case p.URI.HasParam("term"):
			out = append(out, "term")
		case p.URI.HasParam("vm"):
			out = append(out, "vm")
		case p.URI.HasParam("trunk"):
			out = append(out, "trunk")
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
	switch leg {
	case "trunk":
		return []string{calls.Key("scscf", callID, "orig"), calls.Key("scscf", callID, "inbound"), calls.Key("scscf", callID, "term")}
	case "vm":
		return []string{calls.Key("scscf", callID, "term"), calls.Key("scscf", callID, "orig")}
	}
	return []string{calls.Key("scscf", callID, leg)}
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
			rc, tl, ok := f(k)
			if !ok || !ofDialog(m, rc.FromTag) {
				continue
			}
			c := s.Calls.Start(&rc)
			if tl != nil {
				cp := *tl
				s.Calls.Update(k, func(c *calls.Call) { c.Data["trunk"] = &cp })
			}
			s.Emit("call.adopted", "scscf", rc.Caller, "Carrying on call "+callID+" set up by another node", map[string]any{"leg": rc.Leg})
			return c, k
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

// inDialog routes a subsequent request along its route set, translating
// identities on trunk legs and ending call legs on BYE.
func (s *SCSCF) inDialog(r *proxy.Request) {
	m := r.Out
	s.stripDialogAccount(r.In, m, r.PoppedRoutes)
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
	var keys, mediaKeys []string
	var call *calls.Call
	var tracked []trackedLeg
	for _, leg := range legsOf(r.PoppedRoutes) {
		c, k := s.callFor(r.In, leg)
		if c == nil {
			continue
		}
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
			tracked = append(tracked, trackedLeg{key: k, fromTag: c.FromTag})
		}
		if call == nil {
			call = c
		}
		if (leg == "trunk" || leg == "inbound") && !slices.Contains(mediaKeys, k) {
			mediaKeys = append(mediaKeys, k)
			if !s.trunkDialogMedia(r, c, k, leg == "trunk") {
				return
			}
		}
	}
	if call == nil && !s.untrackedDialog(r) {
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return
	}
	var first *trackedLeg
	if len(tracked) > 0 {
		first = &tracked[0]
	}
	target, code, reason := s.dialogHop(r.Ctx, r.In, m, r.PoppedRoutes, first)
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
				s.Calls.End(k, 200, why, byWhom(fromCaller))
			}
		}
		return
	}
	s.learnTargets(r, tracked)
	s.DialogSeen(keys, r.In, m)
	if !r.ForwardOrFail(target) {
		if r.In.Method == sip.MethodBye {
			for _, k := range keys {
				s.Calls.End(k, 200, "BYE (next hop unreachable)", byWhom(fromCaller))
			}
		}
		return
	}
	if r.In.Method == sip.MethodBye {
		by := "callee"
		if call != nil && r.In.FromTag() == call.FromTag {
			by = "caller"
		}
		for _, k := range keys {
			s.Calls.End(k, 200, sip.ByeReason(r.In), by)
		}
	}
}

// The inbound carrier leg and an outbound trunk leg may share a call ID.
// Apply each leg in Route order and unwind responses in the reverse order.
func (s *SCSCF) trunkDialogMedia(r *proxy.Request, call *calls.Call, key string, translate bool) bool {
	fromCaller := r.In.FromTag() == call.FromTag
	var tl *trunkLeg
	if translate {
		tl, _ = s.Calls.Value(key, "trunk").(*trunkLeg)
	}
	if tl != nil {
		fromCaller = r.In.FromTag() == tl.FromTag
		if fromCaller {
			trunkCallerHeaders(r.Out, tl)
		} else if tl.OrigFrom != "" {
			r.Out.Set(sip.HdrTo, tl.OrigFrom)
		}
	}
	ml := s.MediaLegOf(key).ForDialog(r)
	if !reanchorMessage(r.Ctx, ml, fromCaller, r.Out, s.carrierSignal(r.In, translate, fromCaller)) {
		r.Reply(488, "Carrier media negotiation failed", nil)
		return false
	}
	previous := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if tl != nil && fromCaller {
			resp.Set(sip.HdrFrom, tl.OrigFrom)
			if n, method, ok := resp.CSeq(); ok && tl.CSeqOffset > 0 && n >= tl.CSeqOffset {
				resp.Set(sip.HdrCSeq, strconv.FormatUint(uint64(n-tl.CSeqOffset), 10)+" "+method)
			}
		} else if tl != nil && tl.TrunkFrom != "" {
			resp.Set(sip.HdrTo, tl.TrunkFrom)
		}
		if !reanchorMessage(context.Background(), ml, !fromCaller, resp, s.carrierSignal(resp, translate, !fromCaller)) {
			if resp.StatusCode >= 200 {
				r.Reply(488, "Carrier media negotiation failed", nil)
			}
			return false
		}
		return previous == nil || previous(b, resp)
	}
	return true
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

func byWhom(fromCaller bool) string {
	if fromCaller {
		return "caller"
	}
	return "callee"
}

// reanchorMessage passes an in-dialog offer or answer through the negotiated
// border leg; signal is where its sender signals from (core.Env.SignalOf).
// A failed negotiation must not send the original private SDP.
func reanchorMessage(ctx context.Context, ml *core.MediaLeg, fromCaller bool, m *sip.Message, signal netip.Addr) bool {
	if ml == nil || !core.HasSDP(m) || m.StatusCode >= 300 {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	body, err := ml.PassFrom(ctx, core.KindOf(core.SDPAuto, m), fromCaller, core.SenderTag(m), m.SDP(), signal)
	if err != nil {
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
// returns the first call leg this node tracks that it belongs to (nil for
// none).
func (s *SCSCF) ackForTrunk(a *proxy.Ack) *trackedLeg {
	var seen []string
	var tracked *trackedLeg
	for _, leg := range legsOf(a.PoppedRoutes) {
		call, key := s.callFor(a.In, leg)
		if call == nil {
			continue
		}
		if tracked == nil {
			tracked = &trackedLeg{key: key, fromTag: call.FromTag}
		}
		if (leg != "trunk" && leg != "inbound") || slices.Contains(seen, key) {
			continue
		}
		seen = append(seen, key)
		fromCaller := a.In.FromTag() == call.FromTag
		if leg == "trunk" {
			if tl, _ := s.Calls.Value(key, "trunk").(*trunkLeg); tl != nil {
				fromCaller = a.In.FromTag() == tl.FromTag
				if fromCaller {
					trunkCallerHeaders(a.Out, tl)
				} else if tl.OrigFrom != "" {
					a.Out.Set(sip.HdrTo, tl.OrigFrom)
				}
			}
		}
		// A 2xx can carry the offer, with its answer in the ACK.
		if !reanchorMessage(context.Background(), s.MediaLegOf(key), fromCaller, a.Out, s.carrierSignal(a.In, leg == "trunk", fromCaller)) {
			// ACK cannot receive a 488. Acknowledge the dialog and decline its streams.
			a.Out.SetBody("application/sdp", sdp.RejectMedia(a.Out.SDP(), "0.0.0.0"))
		}
	}
	return tracked
}
