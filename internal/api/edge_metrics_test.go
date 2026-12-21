package api

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

func TestRxPeerOpen(t *testing.T) {
	rx := config.Rx{Enabled: true, PCRFHost: "pcrf.example", PCRFRealm: "example"}
	p := diameter.PeerInfo{Host: "PCRF.EXAMPLE", Realm: "Example", State: "open", Applications: []string{diameter.AppName(diameter.AppRx)}}
	if !rxPeerOpen(rx, []diameter.PeerInfo{p}) {
		t.Fatal("negotiated Rx peer missing")
	}
	for _, tc := range []struct {
		name   string
		change func(*config.Rx, *diameter.PeerInfo)
	}{
		{"disabled", func(c *config.Rx, _ *diameter.PeerInfo) { c.Enabled = false }},
		{"other host", func(_ *config.Rx, p *diameter.PeerInfo) { p.Host = "wrong.example" }},
		{"other realm", func(_ *config.Rx, p *diameter.PeerInfo) { p.Realm = "wrong" }},
		{"no Rx", func(_ *config.Rx, p *diameter.PeerInfo) { p.Applications = []string{"Cx"} }},
		{"suspect", func(_ *config.Rx, p *diameter.PeerInfo) { p.State = "suspect" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, peer := rx, p
			tc.change(&c, &peer)
			if rxPeerOpen(c, []diameter.PeerInfo{peer}) {
				t.Fatal("unavailable Rx peer shown as open")
			}
		})
	}
}
