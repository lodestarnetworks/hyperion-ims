package app

import (
	"net/netip"
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/turn"
)

// TURN clients get the media ports of this node's media relay and
// application server, and nothing else of the node's or its carriers'.
func TestTURNPeerSettings(t *testing.T) {
	cfg := config.Default()
	cfg.Media.Builtin.Address, cfg.Media.Builtin.Advertise = "10.0.0.7", "203.0.113.10"
	cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 30000, 39999
	cfg.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "10.1.0.7", PortMin: 50000, PortMax: 50999}, {Name: "access", Address: "10.2.0.7"}}
	cfg.TAS.Media.Address, cfg.TAS.Media.PortMin, cfg.TAS.Media.PortMax = "10.0.0.8", 40000, 40999
	cfg.Media.Policy.Deny = []string{"10.200.0.0/16"}
	cfg.TURN.Listen = "198.51.100.5:3478"
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "a", Address: "sip:192.0.2.50:5060;transport=udp", InboundIPs: []string{"192.0.2.51", "192.0.2.64/28", "[2001:db8::5]:5060", "0.0.0.0/0"}},
		{ID: "b", Address: "carrier.example.net"},
	}
	ranges, denied, own := turnPeers(cfg)
	want := []turn.PeerRange{
		{Prefix: netip.MustParsePrefix("10.0.0.7/32"), Min: 30000, Max: 39999},
		{Prefix: netip.MustParsePrefix("203.0.113.10/32"), Min: 30000, Max: 39999},
		{Prefix: netip.MustParsePrefix("10.1.0.7/32"), Min: 50000, Max: 50999},
		{Prefix: netip.MustParsePrefix("10.2.0.7/32"), Min: 30000, Max: 39999},
		{Prefix: netip.MustParsePrefix("10.0.0.8/32"), Min: 40000, Max: 40999},
	}
	for _, w := range want {
		if !slices.Contains(ranges, w) {
			t.Errorf("no TURN peer range %v (have %v)", w, ranges)
		}
	}
	for _, s := range []string{"10.200.0.0/16", "192.0.2.50/32", "192.0.2.51/32", "192.0.2.64/28", "2001:db8::5/128"} {
		if !slices.Contains(denied, netip.MustParsePrefix(s)) {
			t.Errorf("%s not denied (have %v)", s, denied)
		}
	}
	for _, p := range denied {
		if p.Bits() == 0 {
			t.Errorf("a trunk's catch-all %v would deny every peer", p)
		}
	}
	for _, s := range []string{"127.0.0.1", "198.51.100.5"} {
		if !slices.Contains(own, netip.MustParseAddr(s)) {
			t.Errorf("%s is not this node's (have %v)", s, own)
		}
	}
}
