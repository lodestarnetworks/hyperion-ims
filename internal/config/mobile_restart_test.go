package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMobileRestartPeerValidation(t *testing.T) {
	for _, tc := range []struct {
		peer     string
		recovery bool
		want     string
	}{
		{"", false, ""},
		{"", true, ""},
		{"edge-b", true, ""},
		{strings.Repeat("b", 63), true, ""},
		{"edge-b", false, "requires cluster.recover_mobile_calls"},
		{"edge-a", true, "must differ"},
		{"Edge-B", true, "node.name"},
		{"-edge", true, "node.name"},
		{"192.0.2.2:7946", true, "node.name"},
		{strings.Repeat("b", 64), true, "node.name"},
	} {
		c := dualMobileEdge("192.0.2.10", "2001:db8::10")
		c.Node.Name = "edge-a"
		c.Cluster.RecoverMobileCalls, c.Cluster.MobileRestartPeer = tc.recovery, tc.peer
		err := c.Validate()
		if tc.want == "" {
			if err != nil {
				t.Errorf("peer %q, recovery %t: %v", tc.peer, tc.recovery, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "cluster.mobile_restart_peer") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("peer %q, recovery %t: got %v, want refusal containing %q", tc.peer, tc.recovery, err, tc.want)
		}
	}
}

func TestMobileRestartPeerReload(t *testing.T) {
	c := dualMobileEdge("192.0.2.10", "2001:db8::10")
	c.Cluster.MobileRestartPeer = "edge-b"
	for _, peer := range []string{"", "edge-b", "edge-c"} {
		next := c.Clone()
		next.Cluster.MobileRestartPeer = peer
		want := peer != c.Cluster.MobileRestartPeer
		if c.EdgeMoves(next) != want || next.EdgeMoves(c) != want {
			t.Errorf("changing between %q and %q: want restart required %t", c.Cluster.MobileRestartPeer, peer, want)
		}
	}
}

func TestMobileRestartPeerEncoding(t *testing.T) {
	const key = "mobile_restart_peer"
	c := Default()
	if c.Cluster.MobileRestartPeer != "" {
		t.Fatal("coordinated mobile restart enabled by default")
	}
	for _, peer := range []string{"", "edge-b"} {
		c.Cluster.MobileRestartPeer = peer
		y, err := c.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := Parse(y)
		if err != nil || back.Cluster.MobileRestartPeer != peer || strings.Contains(string(y), key) != (peer != "") {
			t.Errorf("unexpected YAML for peer %q: %v", peer, err)
		}
		b, err := json.Marshal(c.Cluster)
		if err != nil || strings.Contains(string(b), key) != (peer != "") {
			t.Errorf("unexpected JSON for peer %q: %v", peer, err)
		}
	}
}
