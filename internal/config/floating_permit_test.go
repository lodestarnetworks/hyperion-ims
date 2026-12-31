package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFloatingPermitConfig(t *testing.T) {
	c := dualMobileEdge("192.0.2.10", "2001:db8::10")
	c.Node.Name = "edge-a"
	c.Cluster.Floating = c.Cluster.Floating[:2]
	for _, dir := range []string{"", "/run/ims/permit"} {
		if c.Cluster.FloatingPermit != "" {
			t.Fatal("on by default")
		}
		c.Cluster.FloatingPermit = dir
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		y, err := c.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := Parse(y)
		j, e := json.Marshal(c.Cluster)
		if err != nil || e != nil || back.Cluster.FloatingPermit != dir ||
			strings.Contains(string(y), "floating_permit") != (dir != "") || strings.Contains(string(j), "floating_permit") != (dir != "") {
			t.Fatalf("encoding %q: %v %v", dir, err, e)
		}
	}
	for name, change := range map[string]func(*Config){
		"relative":    func(x *Config) { x.Cluster.FloatingPermit = "permit" },
		"root":        func(x *Config) { x.Cluster.FloatingPermit = "/" },
		"parent":      func(x *Config) { x.Cluster.FloatingPermit = "/run/../etc/permit" },
		"nul":         func(x *Config) { x.Cluster.FloatingPermit = "/run/foo\x00" },
		"no cluster":  func(x *Config) { x.Cluster.Enabled = false },
		"no quorum":   func(x *Config) { x.Cluster.Quorum = "off" },
		"restart":     func(x *Config) { x.Cluster.MobileRestartPeer = "edge-b" },
		"no group":    func(x *Config) { x.Cluster.Floating = nil },
		"independent": func(x *Config) { x.Cluster.RecoverMobileCalls = false },
		"extra": func(x *Config) {
			x.Cluster.Floating = append(x.Cluster.Floating, FloatingAddress{Address: "192.0.2.20/24", Interface: "eth0", Priority: 1})
		},
	} {
		x := c.Clone()
		change(x)
		if err := x.Validate(); err == nil || !strings.Contains(err.Error(), "cluster.floating_permit") {
			t.Errorf("%s: %v", name, err)
		}
	}
	c.Cluster.RecoverMobileCalls = false
	c.Cluster.Floating = c.Cluster.Floating[:1]
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Cluster.Dir = "/var/lib/ims/cluster"
	if c.PermitRestartRequired(c.Clone()) {
		t.Fatal("unchanged")
	}
	for _, change := range []func(*Config){
		func(x *Config) { x.Cluster.FloatingPermit = "" },
		func(x *Config) { x.Cluster.FloatingPermit += "-b" },
		func(x *Config) { x.Cluster.Floating[0].Interface = "eth7" },
		func(x *Config) { x.Cluster.Quorum = "on" },
		func(x *Config) { x.Cluster.Heartbeat = D(20 * time.Millisecond) },
		func(x *Config) { x.Cluster.DeadAfter = D(40 * time.Second) },
		func(x *Config) { x.Data.Dir += "-new" },
		func(x *Config) { x.Cluster.Dir += "-new" },
		func(x *Config) { x.Node.Site += "-new" },
		func(x *Config) { x.Node.Name += "-new" },
	} {
		x := c.Clone()
		change(x)
		if !c.PermitRestartRequired(x) || !x.PermitRestartRequired(c) {
			t.Error("missed an identity or grant change")
		}
	}
}
