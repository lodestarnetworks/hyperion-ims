package app

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// TestTrustedSources: the senders the flood guard never limits, which have
// no share of the transaction budgets either (each carries many users),
// are sip_guard.trusted, this node's addresses, its cluster and trunks;
// the list is made whether or not the guard is on.
func TestTrustedSources(t *testing.T) {
	off := false
	cfg := &config.Config{}
	cfg.SIPGuard.Enabled = &off
	cfg.Listeners = []config.Listener{{Name: "pcscf-udp", Proto: "udp", Address: "10.0.0.5:5060", Advertise: "203.0.113.5"}}
	cfg.SIPGuard.Trusted = []string{"192.0.2.0/28", "2001:db8::7"}
	cfg.Cluster.Peers = []string{"198.51.100.2:7946"}
	cfg.Routing.Trunks = []config.Trunk{{Name: "carrier", Address: "198.51.100.77:5060", InboundIPs: []string{"198.51.100.78", "198.51.100.79:5060"}}}
	trusted := (&App{}).trustedSources(cfg)
	for ip, want := range map[string]bool{
		"10.0.0.5":      true, // listener
		"203.0.113.5":   true, // advertised address
		"192.0.2.9":     true, // sip_guard.trusted
		"2001:db8::7":   true,
		"198.51.100.2":  true, // cluster peer
		"198.51.100.77": true, // trunk
		"198.51.100.78": true,
		"198.51.100.79": true,
		"10.45.0.20":    false, // a handset
		"2001:db8::8":   false,
	} {
		got := false
		for _, p := range trusted {
			got = got || p.Contains(netip.MustParseAddr(ip))
		}
		if got != want {
			t.Errorf("%s trusted %v, want %v", ip, got, want)
		}
	}
}
