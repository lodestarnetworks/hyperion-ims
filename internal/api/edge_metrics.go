package api

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func rxPeerOpen(rx config.Rx, peers []diameter.PeerInfo) bool {
	for _, p := range peers {
		if rx.Enabled && p.State == diameter.StateOpen.String() && strings.EqualFold(rx.PCRFRealm, p.Realm) &&
			(rx.PCRFHost == "" || strings.EqualFold(rx.PCRFHost, p.Host)) &&
			slices.Contains(p.Applications, diameter.AppName(diameter.AppRx)) {
			return true
		}
	}
	return false
}

// Report initialized relay interfaces and the negotiated Rx peer without
// exposing peer addresses or subscriber traffic, including when the site is idle.
func (s *Server) edgeMetrics(w io.Writer, p *diameter.Node) {
	cfg := s.App.Env.Cfg().PCSCF
	open := 0
	if p != nil && rxPeerOpen(cfg.Rx, p.Peers()) {
		open = 1
	}
	fmt.Fprintf(w, "# TYPE ims_pcscf_rx_peer_open gauge\nims_pcscf_rx_peer_open %d\n", open)
	fmt.Fprintln(w, "# TYPE ims_pcscf_builtin_media_interface gauge")
	if cfg.Enabled && cfg.Media == "builtin" {
		if r, ok := s.App.Env.Anchor("builtin").(*media.Relay); ok {
			for _, name := range r.Interfaces() {
				family := "ipv4"
				if r.BindAddress(name).Is6() && !r.BindAddress(name).Is4In6() {
					family = "ipv6"
				}
				fmt.Fprintf(w, "ims_pcscf_builtin_media_interface{interface=%q,family=%q} 1\n", name, family)
			}
		}
	}
}
