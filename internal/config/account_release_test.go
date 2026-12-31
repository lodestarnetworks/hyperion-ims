package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReleaseConfiguration(t *testing.T) {
	var c Config
	blocked := func() bool {
		bad := false
		c.validateCluster(func(f string, args ...any) {
			if strings.Contains(f, "recover_account_dialogs") {
				bad = true
			}
		})
		return bad
	}
	if blocked() || c.Cluster.RecoverAccountDialogs {
		t.Fatal("recovery should be opt-in")
	}
	c.Cluster.RecoverAccountDialogs = true
	if !blocked() {
		t.Fatal("standalone recovery accepted")
	}
	c.Cluster.Enabled = true
	c.Cluster.Quorum = "auto"
	c.SCSCF.Enabled = true
	c.Accounts.Enabled = true
	c.Accounts.Media = "builtin"
	c.Accounts.Listeners = []string{"test"}
	c.Listeners = []Listener{{Name: "test", Address: "192.0.2.1:5060", Proto: "udp"}}
	c.Cluster.Floating = []FloatingAddress{{Address: "192.0.2.1/24", Interface: "lab", Priority: 100}}
	if blocked() {
		t.Fatal("floating UDP recovery refused")
	}
	c.Cluster.Quorum = "off"
	if !blocked() {
		t.Fatal("disabled quorum accepted")
	}
	c.Cluster.Quorum = "on"
	c.Listeners[0].Proto = "tcp"
	if !blocked() {
		t.Fatal("stream recovery accepted")
	}
	c.Listeners[0].Proto = "udp"
	c.Accounts.Media = "none"
	if !blocked() {
		t.Fatal("unanchored recovery accepted")
	}
}

func TestCarrierHangupConfiguration(t *testing.T) {
	const vip = "192.0.2.10"
	base := func() *Config {
		c := Default()
		c.Cluster.Enabled, c.Cluster.Listen = true, "192.0.2.1:7946"
		c.Cluster.RecoverCarrierHangups = true
		c.Cluster.Floating = []FloatingAddress{{Address: vip + "/24", Interface: "lab"}}
		c.Listeners = append(c.Listeners, Listener{Name: "trunk", Proto: "udp", Address: vip + ":5080"},
			Listener{Name: "phone", Proto: "udp", Address: vip + ":5060"})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "trunk")
		c.SCSCF.Media, c.Media.Builtin.Address = "builtin", vip
		c.Accounts = Accounts{Enabled: true, Listeners: []string{"phone"}, Domain: "example.test"}
		c.ApplyDefaults()
		return c
	}
	const carrier, account = "recover_carrier_hangups", "recover_account_dialogs"
	for _, tc := range []struct {
		name, want string
		set        func(*Config)
	}{
		{"no account relay", "", func(*Config) {}},
		{"with account relay", "", func(c *Config) { c.Accounts.Media = "builtin" }},
		{"both", "", func(c *Config) { c.Accounts.Media, c.Cluster.RecoverAccountDialogs = "builtin", true }},
		{"both require account relay", account, func(c *Config) { c.Cluster.RecoverAccountDialogs = true }},
		{"both require core relay", carrier, func(c *Config) {
			c.Accounts.Media, c.Cluster.RecoverAccountDialogs, c.SCSCF.Media = "builtin", true, "none"
		}},
		{"standalone", carrier, func(c *Config) { c.Cluster.Enabled = false }},
		{"no quorum", carrier, func(c *Config) { c.Cluster.Quorum = "off" }},
		{"no core", carrier, func(c *Config) { c.SCSCF.Enabled = false }},
		{"no accounts", carrier, func(c *Config) { c.Accounts.Enabled = false }},
		{"external core relay", carrier, func(c *Config) { c.SCSCF.Media = "rtpengine" }},
		{"external account relay", carrier, func(c *Config) { c.Accounts.Media = "rtpengine" }},
		{"no floating address", carrier, func(c *Config) { c.Cluster.Floating = nil }},
		{"no floating core listener", carrier, func(c *Config) { c.SCSCF.Listeners = []string{"scscf-udp"} }},
		{"stream account listener", carrier, func(c *Config) { c.Listeners[len(c.Listeners)-1].Proto = "tcp" }},
		{"unbound account listener", carrier, func(c *Config) { c.Listeners[len(c.Listeners)-1].Address = vip + ":0" }},
		{"different addresses", carrier, func(c *Config) {
			c.Cluster.Floating = append(c.Cluster.Floating, FloatingAddress{Address: "192.0.2.11/24", Interface: "lab", Priority: 100})
			c.Listeners[len(c.Listeners)-1].Address = "192.0.2.11:5060"
		}},
		{"external relay side elsewhere", carrier, func(c *Config) {
			c.Media.Builtin.Interfaces = []MediaInterface{{Name: "external", Address: "192.0.2.1"}}
		}},
		{"account relay elsewhere", carrier, func(c *Config) {
			c.Accounts.Media, c.Accounts.MediaInterface = "builtin", "phone"
			c.Media.Builtin.Interfaces = []MediaInterface{{Name: "phone", Address: "192.0.2.1"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.set(c)
			err := c.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "cluster."+tc.want) {
				t.Fatalf("expected rejection of %s, got %v", tc.want, err)
			}
		})
	}
}

func TestAccountRecoveryOptions(t *testing.T) {
	off := Default().Cluster
	if off.RecoverAccountDialogs || off.RecoverCarrierHangups {
		t.Fatal("account recovery must be opt-in")
	}
	for _, key := range []string{"recover_carrier_hangups", "recover_account_dialogs"} {
		c, err := Parse([]byte("cluster:\n  " + key + ": true\n"))
		if err != nil {
			t.Fatal(err)
		}
		on := c.Cluster
		if !off.AccountRecoveryRestartRequired(on) || !on.AccountRecoveryRestartRequired(off) || on.AccountRecoveryRestartRequired(on) {
			t.Errorf("incorrect restart requirement for %s", key)
		}
		for _, cl := range []Cluster{off, on} {
			c.Cluster = cl
			y, err := c.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			j, err := json.Marshal(cl)
			if err != nil {
				t.Fatal(err)
			}
			want := cl.RecoverAccountDialogs || cl.RecoverCarrierHangups
			if strings.Contains(string(y), key) != want || strings.Contains(string(j), key) != want {
				t.Errorf("unexpected YAML or JSON for %s enabled=%v", key, want)
			}
		}
	}
}
