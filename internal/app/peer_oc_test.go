package app

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"net/netip"
	"testing"
)

func TestOverloadPeerProfile(t *testing.T) {
	h := &fakeHSS{}
	h.start(t)
	a, _ := startIMS(t, h, func(c *config.Config) {
		c.Overload = config.Overload{Control: true, MaxActive: 128}
		c.SIPGuard.Trusted = nil
		c.Routing.Trunks = []config.Trunk{
			{ID: "udp-a", Enabled: true, Transport: "udp", Address: "carrier.invalid:5060", InboundIPs: []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"}},
			{ID: "udp-b", Enabled: true, Transport: "udp", Address: "198.51.100.5:5060"},
		}
	})
	o := a.Engine.Overload.Load()
	if o == nil || o.Peer == nil {
		t.Fatal("peer check missing")
	}
	for _, host := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "198.51.100.5"} {
		if !o.Peer(netip.MustParseAddr(host)) {
			t.Errorf("configured peer not recognised %s", host)
		}
	}
	for _, host := range []string{"192.0.2.14", "198.51.100.6", "2001:db8::2"} {
		if o.Peer(netip.MustParseAddr(host)) {
			t.Errorf("foreign address recognised %s", host)
		}
	}
}
