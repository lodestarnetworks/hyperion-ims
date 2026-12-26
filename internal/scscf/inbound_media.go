package scscf

import (
	"context"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The incoming trunk owns the external media leg even when an application
// server answers the INVITE before a registered handset is reached.
func (s *SCSCF) startInboundMedia(r *proxy.Request, trunk *config.Trunk, leg string) bool {
	// The leg this request started: when it ends while its media is being
	// anchored, the key can be a new leg's (the carrier's INVITE sent again
	// as the first ended), which a failure here leaves alone (EndOwned).
	owner, _ := s.Calls.Get(leg)
	s.Calls.Update(leg, func(c *calls.Call) { c.Trunk = trunk.ID })
	ml := s.AnchorLeg(s.Cfg().SCSCF.Media, leg, r.In.CallID(), r.In.FromTag(),
		core.MediaOptions{CallerIface: "external", CalleeIface: "core", Transcode: trunk.Transcode, CallerCodecs: trunk.Codecs})
	if ml == nil {
		r.Reply(503, "Carrier media relay unavailable", nil)
		s.Calls.EndOwned(leg, owner, 503, "Carrier media relay unavailable", "network")
		return false
	}
	// The route names the trunk, so that a later request of the dialog
	// that this node no longer tracks still reaches only its carrier
	// (dialogHop). An earlier version looks for the parameter alone.
	r.IngressRRParams = ";ingress=" + trunk.ID
	if core.HasSDP(r.Out) {
		// From the carrier's side (carrierSignal).
		ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
		defer cancel()
		body, err := ml.PassFrom(ctx, core.SDPOffer, true, r.In.FromTag(), r.Out.SDP(), s.SignalOf(r.In))
		if err != nil {
			r.Reply(488, "Carrier media offer rejected", nil)
			s.Calls.EndOwned(leg, owner, 488, "Carrier media offer rejected", "network")
			return false
		}
		r.Out.SetSDP(body)
	}
	return true
}

// Install the border's reply processing outside any terminating-service hooks
// so their final SDP is the one passed to the carrier-facing relay.
func (s *SCSCF) watchInboundMedia(r *proxy.Request, leg string) {
	if code := r.Replied(); code >= 300 {
		s.Calls.End(leg, code, "Inbound request failed", "network")
		return
	}
	ml := s.MediaLegOf(leg)
	if ml == nil {
		return
	}
	prevReply, prevDone := r.OnReply, r.OnDone
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if prevReply != nil && !prevReply(b, resp) {
			return false
		}
		if resp.StatusCode < 300 && core.HasSDP(resp) {
			kind := core.SDPAnswer
			if !core.HasSDP(r.In) {
				kind = core.SDPOffer
			}
			// From the core's side (carrierSignal).
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			body, err := ml.Pass(ctx, core.KindOf(kind, resp), false, resp.ToTag(), resp.SDP())
			cancel()
			if err != nil {
				s.Log.Warn("incoming carrier SDP rejected", "err", err)
				if resp.StatusCode >= 200 {
					r.Reply(488, "Carrier media negotiation failed", nil)
				}
				return false
			}
			resp.SetSDP(body)
		}
		if resp.StatusCode/100 == 2 {
			ml.Answered()
			s.Calls.Answer(leg, resp.ToTag())
			s.KeepDialog(leg, r, b, resp, nil)
		} else if resp.StatusCode >= 180 && resp.StatusCode < 200 {
			s.Calls.Early(leg)
		}
		return true
	}
	r.OnDone = func(final *sip.Message) {
		if prevDone != nil {
			prevDone(final)
		}
		if final == nil {
			s.Calls.End(leg, 408, "No final response", "network")
		} else if final.StatusCode/100 != 2 {
			s.Calls.End(leg, final.StatusCode, final.Reason, "network")
		}
	}
}
