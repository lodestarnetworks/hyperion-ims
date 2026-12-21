package scscf

import (
	"context"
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
		}
	}
	return out
}

// A trunk crossing has a Record-Route on each interface. In either
// direction, the last local Route removed identifies the outgoing interface.
func trunkTarget(popped []sip.Addr) proxy.Target {
	if len(popped) > 0 {
		uri := &popped[len(popped)-1].URI
		if uri.HasParam("trunk") || uri.HasParam("ingress") {
			return proxy.Target{RouteSource: uri}
		}
	}
	return proxy.Target{}
}

// callFor finds the tracked leg for an in-dialog request.
func (s *SCSCF) callFor(callID, leg string) (*calls.Call, string) {
	keys := []string{calls.Key("scscf", callID, leg)}
	switch leg {
	case "trunk":
		keys = []string{calls.Key("scscf", callID, "orig"), calls.Key("scscf", callID, "inbound"), calls.Key("scscf", callID, "term")}
	case "vm":
		keys = []string{calls.Key("scscf", callID, "term"), calls.Key("scscf", callID, "orig")}
	}
	for _, k := range keys {
		if c, ok := s.Calls.Get(k); ok {
			return c, k
		}
	}
	// A dialog another node set up: carry it on here.
	if f := s.ReplicaDialog; f != nil {
		for _, k := range keys {
			rc, tl, ok := f(k)
			if !ok {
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

// inDialog routes a subsequent request along its route set, translating
// identities on trunk legs and ending call legs on BYE.
func (s *SCSCF) inDialog(r *proxy.Request) {
	m := r.Out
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
	for _, leg := range legsOf(r.PoppedRoutes) {
		c, k := s.callFor(r.In.CallID(), leg)
		if c == nil {
			continue
		}
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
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
	fromCaller := call != nil && r.In.FromTag() == call.FromTag
	s.DialogSeen(keys, r.In, m)
	if !r.ForwardOrFail(trunkTarget(r.PoppedRoutes)) {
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
	if !reanchorMessage(r.Ctx, ml, fromCaller, r.Out) {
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
		if !reanchorMessage(context.Background(), ml, !fromCaller, resp) {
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
// border leg. A failed negotiation must not send the original private SDP.
func reanchorMessage(ctx context.Context, ml *core.MediaLeg, fromCaller bool, m *sip.Message) bool {
	if ml == nil || !core.HasSDP(m) || m.StatusCode >= 300 {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	body, err := ml.Pass(ctx, core.KindOf(core.SDPAuto, m), fromCaller, core.SenderTag(m), m.SDP())
	if err != nil {
		return false
	}
	m.SetSDP(body)
	return true
}

// ackForTrunk applies trunk-leg translation to the end-to-end ACK.
func (s *SCSCF) ackForTrunk(a *proxy.Ack) {
	var seen []string
	for _, leg := range legsOf(a.PoppedRoutes) {
		if leg != "trunk" && leg != "inbound" {
			continue
		}
		call, key := s.callFor(a.In.CallID(), leg)
		if call == nil || slices.Contains(seen, key) {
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
		if !reanchorMessage(context.Background(), s.MediaLegOf(key), fromCaller, a.Out) {
			// ACK cannot receive a 488. Acknowledge the dialog and decline its streams.
			a.Out.SetBody("application/sdp", sdp.RejectMedia(a.Out.SDP(), "0.0.0.0"))
		}
	}
}
