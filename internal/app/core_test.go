package app

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
)

// TestCorePrefixes: the core is this node, its cluster and the configured
// edge and core nodes; never a trunk, a carrier's inbound address or this
// node's advertised public address.
func TestCorePrefixes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Listeners = []config.Listener{
		{Name: "pcscf-udp", Proto: "udp", Address: "10.0.0.5:5060", Advertise: "203.0.113.5"},
		{Name: "scscf-udp", Proto: "udp", Address: "0.0.0.0:6060"},
	}
	cfg.SIPGuard.Trusted = []string{"192.0.2.0/28", "2001:db8::7"}
	cfg.Cluster.Peers = []string{"198.51.100.2:7946"}
	cfg.Routing.Trunks = []config.Trunk{{Name: "carrier", Address: "198.51.100.77:5060", InboundIPs: []string{"198.51.100.78"}}}
	e := &proxy.Engine{}
	e.SetCore(corePrefixes(cfg, []netip.Addr{netip.MustParseAddr("198.51.100.3")}, []netip.Addr{netip.MustParseAddr("10.0.1.5")}))
	for ip, want := range map[string]bool{
		"10.0.0.5":        true,  // listener
		"10.0.1.5":        true,  // interface (a listener is unspecified)
		"192.0.2.9":       true,  // sip_guard.trusted prefix
		"2001:db8::7":     true,  // sip_guard.trusted address
		"198.51.100.2":    true,  // cluster peer from configuration
		"198.51.100.3":    true,  // cluster member
		"203.0.113.5":     false, // advertised public address
		"198.51.100.77":   false, // trunk
		"198.51.100.78":   false, // trunk inbound address
		"10.45.0.20":      false, // a handset
		"0.0.0.0":         false,
		"2001:db8::8":     false,
		"::ffff:10.0.0.5": true,
	} {
		if got := e.CoreAddr(netip.MustParseAddr(ip)); got != want {
			t.Errorf("CoreAddr(%s) = %v, want %v", ip, got, want)
		}
	}
}
