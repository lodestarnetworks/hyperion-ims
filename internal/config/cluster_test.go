package config

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestClusterMobileHandoverWait(t *testing.T) {
	const key = "mobile_handover_wait"
	for _, tc := range []struct {
		input string
		want  time.Duration
	}{
		{"", 8 * time.Second}, {"0s", 8 * time.Second}, {"8s", 8 * time.Second},
		{"1m", time.Minute}, {"2m", 2 * time.Minute},
		{"-1s", 0}, {"7999ms", 0}, {"2m1ms", 0},
	} {
		source := "{}"
		if tc.input != "" {
			source = "cluster:\n  " + key + ": " + tc.input
		}
		cfg, err := Parse([]byte(source))
		if err != nil {
			t.Fatal(err)
		}
		err = cfg.Validate()
		if tc.want == 0 {
			if err == nil || !strings.Contains(err.Error(), "cluster."+key) {
				t.Errorf("accepted %s: %v", tc.input, err)
			}
			continue
		}
		if err != nil && strings.Contains(err.Error(), "cluster."+key) {
			t.Fatal(err)
		}
		if got := cfg.Cluster.HandoverWait(); got != tc.want {
			t.Errorf("%q set wait to %v, want %v", tc.input, got, tc.want)
		}
		explicit := tc.input != "" && tc.input != "0s"
		y, err := cfg.Marshal()
		if err != nil || strings.Contains(string(y), key) != explicit {
			t.Errorf("unexpected YAML for %q: %v", tc.input, err)
		}
		b, err := json.Marshal(cfg.Cluster)
		if err != nil || strings.Contains(string(b), key) != explicit {
			t.Errorf("unexpected JSON for %q: %v", tc.input, err)
		}
	}
}

// A negative heartbeat passed with dead_after set, and healthy nodes were then
// taken for dead.
func TestClusterHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		heartbeat, deadAfter time.Duration
		want                 string
	}{
		{0, 0, ""},
		{time.Second, 3 * time.Second, ""},
		{-time.Second, time.Second, "cluster.heartbeat cannot be negative"},
		{time.Second, 1500 * time.Millisecond, "cluster.dead_after must be at least two heartbeats"},
	} {
		c := Default()
		c.Cluster.Enabled, c.Cluster.Heartbeat, c.Cluster.DeadAfter = true, D(tc.heartbeat), D(tc.deadAfter)
		c.ApplyDefaults()
		err := c.Validate()
		if got := err != nil && strings.Contains(err.Error(), "cluster.heartbeat") || err != nil && strings.Contains(err.Error(), "cluster.dead_after"); got != (tc.want != "") {
			t.Errorf("heartbeat %v, dead_after %v: %v", tc.heartbeat, tc.deadAfter, err)
		} else if got && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("heartbeat %v, dead_after %v: %v, want %q", tc.heartbeat, tc.deadAfter, err, tc.want)
		}
	}
}

// TestEdgeAddress: phones can be handed over only where all of the P-CSCF, its
// calls' audio included, moves with one floating address. The check says what
// is in the way.
func TestEdgeAddress(t *testing.T) {
	const vip = "192.0.2.10"
	base := func() *Config {
		c := Default()
		c.Node.Name, c.Node.Site = "edge-a", "north"
		c.Cluster = Cluster{Enabled: true, Listen: "192.0.2.1:7946", RecoverMobileCalls: true,
			Floating: []FloatingAddress{{Address: vip + "/24", Interface: "eth0"}, {Address: "192.0.2.11/24", Interface: "eth0"}}}
		c.Listeners = []Listener{{Name: "pu", Proto: "udp", Address: vip + ":5060"}, {Name: "pt", Proto: "tcp", Address: vip + ":5060"},
			{Name: "i", Proto: "udp", Address: "192.0.2.1:4060"}, {Name: "s", Proto: "udp", Address: "192.0.2.1:6060"}}
		c.PCSCF.Listeners, c.ICSCF.Listeners, c.SCSCF.Listeners = []string{"pu", "pt"}, []string{"i"}, []string{"s"}
		c.PCSCF.IPsec.Enabled, c.PCSCF.IPsec.Address = true, vip
		c.PCSCF.Media, c.Media.Builtin.Address = "builtin", vip
		return c
	}
	v6 := func(c *Config) {
		c.Cluster.Floating[0].Address, c.PCSCF.IPsec.Address, c.Media.Builtin.Address = "2001:db8::10/64", "2001:db8::10", "2001:db8::10"
		c.Listeners[0].Address, c.Listeners[1].Address = "[2001:db8::10]:5060", "[2001:db8::10]:5060"
	}
	for _, tc := range []struct {
		name, want string
		set        func(c *Config)
	}{
		{"all of it on one address", "", func(*Config) {}},
		{"IPv6", "", v6},
		{"without IPsec and relay", "", func(c *Config) { c.PCSCF.IPsec.Enabled, c.PCSCF.Media = false, "none" }},
		{"the IPsec address is the first listener's", "", func(c *Config) { c.PCSCF.IPsec.Address = "" }},
		{"the carriers' side of the relay elsewhere", "", func(c *Config) {
			c.Media.Builtin.Interfaces = []MediaInterface{{Name: "external", Address: "192.0.2.1"}}
		}},
		{"no cluster", "requires cluster quorum and a local P-CSCF", func(c *Config) { c.Cluster.Enabled = false }},
		{"no quorum", "requires cluster quorum and a local P-CSCF", func(c *Config) { c.Cluster.Quorum = "off" }},
		{"no P-CSCF", "requires cluster quorum and a local P-CSCF", func(c *Config) { c.PCSCF.Enabled = false }},
		{"a listener on the node's own address", "P-CSCF listener pt is on 192.0.2.1 and the rest of the P-CSCF on 192.0.2.10",
			func(c *Config) { c.Listeners[1].Address = "192.0.2.1:5060" }},
		{"all listeners there", "P-CSCF listener pu is on 192.0.2.1, which is not a floating address",
			func(c *Config) { c.Listeners[0].Address = "192.0.2.1:5060" }},
		{"a listener on every address", "P-CSCF listener pu is on 0.0.0.0, which is not a floating address",
			func(c *Config) { c.Listeners[0].Address = "0.0.0.0:5060" }},
		{"two floating addresses", "P-CSCF listener pt is on 192.0.2.11 and the rest", func(c *Config) { c.Listeners[1].Address = "192.0.2.11:5060" }},
		{"IPsec elsewhere", "the IPsec address is on 192.0.2.1", func(c *Config) { c.PCSCF.IPsec.Address = "192.0.2.1" }},
		{"the relay elsewhere", "the access side of the media relay is on 192.0.2.1", func(c *Config) { c.Media.Builtin.Address = "192.0.2.1" }},
		{"the relay's side to the core elsewhere", "the core side of the media relay is on 192.0.2.1", func(c *Config) {
			c.Media.Builtin.Interfaces = []MediaInterface{{Name: "core", Address: "192.0.2.1"}}
		}},
		{"the relay's side to IPv6 phones elsewhere", "the access side of the media relay is on 2001:db8::1 ", func(c *Config) {
			v6(c)
			c.Media.Builtin.Interfaces = []MediaInterface{{Name: "access6", Address: "2001:db8::1"}, {Name: "access", Address: "2001:db8::10"}}
		}},
		{"rtpengine", "pcscf.media: builtin", func(c *Config) { c.PCSCF.Media, c.Media.RTPEngine.Address = "rtpengine", "127.0.0.1:2223" }},
		{"N5 recovery", "pcscf.rx.n5_recovery", func(c *Config) { c.PCSCF.Rx.N5Recovery, c.Data.Dir = true, "/tmp" }},
	} {
		c := base()
		tc.set(c)
		c.ApplyDefaults()
		var all Problems
		errors.As(c.Validate(), &all)
		got := slices.DeleteFunc(all, func(p string) bool { return !strings.HasPrefix(p, "cluster.recover_mobile_calls: ") })
		if tc.want == "" && len(got) > 0 || tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.want)) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if at, why := c.EdgeAddress(); at.IsValid() != (why == "") || (why == "") != (tc.want == "") {
			t.Errorf("%s: address %v, reason %q", tc.name, at, why)
		}
		c.Cluster.RecoverMobileCalls = false
		if err := c.Validate(); err != nil && strings.Contains(err.Error(), "recover_mobile_calls") {
			t.Errorf("%s: complains with the option off", tc.name)
		}
	}
	if Default().Cluster.RecoverMobileCalls {
		t.Error("the option is on by default")
	}
	c, moved, off := base(), base(), base()
	moved.Listeners[0].Address, moved.Listeners[1].Address = "192.0.2.11:5060", "192.0.2.11:5060"
	moved.PCSCF.IPsec.Address, moved.Media.Builtin.Address = "192.0.2.11", "192.0.2.11"
	off.Cluster.RecoverMobileCalls = false
	if c.EdgeMoves(base()) || !c.EdgeMoves(moved) || !c.EdgeMoves(off) || !off.EdgeMoves(c) || off.EdgeMoves(off) {
		t.Error("what needs a restart")
	}
}
