package app

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func TestClusterSIPListenerSelection(t *testing.T) {
	cfg := config.Default()
	cfg.Cluster.Enabled = true
	cfg.Cluster.Listen = "127.0.0.1:7946"
	cfg.Node.Site = "test"
	cfg.Node.Name = "core-test"
	cfg.SCSCF.Enabled = true
	makeListener := func(addr string) *openListener {
		return &openListener{fn: "scscf", l: &transport.Listener{Cfg: transport.ListenerConfig{
			Proto: "UDP", Addr: netip.MustParseAddrPort(addr),
		}}}
	}
	cfg.Listeners = []config.Listener{
		{Name: "core", Proto: "udp", Address: "10.0.0.1:6060"},
		{Name: "carrier", Proto: "udp", Address: "192.0.2.1:5062"},
	}
	a := &App{listeners: map[string]*openListener{
		"core": makeListener("10.0.0.1:6060"), "carrier": makeListener("192.0.2.1:5062"),
	}}
	_, all := a.clusterRoles(cfg)
	if !slices.Equal(all["scscf"], []string{"udp:192.0.2.1:5062", "udp:10.0.0.1:6060"}) {
		t.Fatalf("default set: %v", all["scscf"])
	}
	cfg.Cluster.SIPListeners = []string{"core"}
	_, limited := a.clusterRoles(cfg)
	if !slices.Equal(limited["scscf"], []string{"udp:10.0.0.1:6060"}) {
		t.Fatalf("advertised listeners: %v", limited["scscf"])
	}
	cfg.Cluster.SIPListeners = []string{"missing"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cluster.sip_listeners: unknown listener") {
		t.Fatalf("unrecognised listener accepted: %v", err)
	}
}
