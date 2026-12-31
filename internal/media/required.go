package media

import "lodestarnetworks.co.uk/hyperion-ims/internal/sdp"

// RelayRewrote checks an external relay's response before forwarding it.
// A successful control-plane reply can still echo the original endpoints.
// This is a sanity check, not proof that packets traverse the relay.
func RelayRewrote(offered *sdp.Session, body []byte) bool {
	out, err := ValidateRelaySDP(body)
	if err != nil || offered == nil || len(out.Media) != len(offered.Media) {
		return false
	}
	for i, in := range offered.Media {
		m := out.Media[i]
		if m.Type != in.Type || (in.Port == 0) != (m.Port == 0) {
			return false
		}
		if m.Port == 0 {
			continue
		}
		before, haveBefore := offered.Addr(in)
		after, haveAfter := out.Addr(m)
		if !haveBefore || !haveAfter || (before.Unmap() == after.Unmap() && in.Port == m.Port) {
			return false
		}
	}
	return true
}
