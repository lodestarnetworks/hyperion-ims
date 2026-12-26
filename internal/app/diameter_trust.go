package app

import (
	"net/netip"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// peerSources returns the networks a Diameter peer may connect from
// (validated with the configuration).
func peerSources(p config.DiameterPeer) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range p.Sources {
		if pfx, err := config.ParsePrefix(s); err == nil {
			out = append(out, pfx)
		}
	}
	return out
}
