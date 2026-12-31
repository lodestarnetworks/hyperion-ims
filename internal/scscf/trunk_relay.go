package scscf

import (
	"errors"
	"slices"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Take the strongest policy on the entire route before health checks,
// overload or Retry-After can skip its primary. A backup may be anchored
// and inherit this requirement, but it may never fall back to direct SDP.
func requiresTrunkRelay(cfg *config.Config, r *proxy.Request, d routing.Decision) bool {
	if r.In.Method != sip.MethodInvite || d.Emergency || r.Out.EmergencyRoute || r.IsInDialog() {
		return false
	}
	for i := range cfg.Routing.Trunks {
		t := &cfg.Routing.Trunks[i]
		if t.RequireMediaRelay && t.Enabled && slices.Contains(d.Trunks, t.ID) {
			return true
		}
	}
	return false
}

// Keep labels independent of network input, including RTPengine errors.
func relayFailure(err error) string {
	switch {
	case err == nil:
		return "unavailable"
	case errors.Is(err, media.ErrNoPorts):
		return "no_ports"
	case errors.Is(err, media.ErrNoCodec), errors.Is(err, sdp.ErrSDP), core.TooLarge(err):
		return "sdp"
	default:
		return "error"
	}
}

func (s *SCSCF) rejectRelay(r *proxy.Request, stage string, err error) {
	reason := relayFailure(err)
	s.M.RelayRejected.With(stage, reason).Inc()
	if reason == "sdp" {
		r.Reply(488, "Carrier media negotiation failed", nil)
	} else {
		r.Reply(503, "Carrier media relay unavailable", nil)
	}
}
