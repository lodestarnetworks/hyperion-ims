package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func dualMobileEdge(v4, v6 string) *Config {
	c := Default()
	c.Cluster.Enabled, c.Cluster.RecoverMobileCalls = true, true
	c.Cluster.Listen = "192.0.2.1:7946"
	c.Cluster.Floating = []FloatingAddress{
		{Address: v6 + "/64", Interface: "eth1", Preempt: true},
		{Address: v4 + "/24", Interface: "eth0", Preempt: true},
		{Address: "192.0.2.90/24", Interface: "eth0", Priority: 5},
	}
	c.Listeners[0].Address, c.Listeners[1].Address = v4+":5060", v4+":5060"
	c.Listeners = append(c.Listeners, Listener{Name: "pcscf6", Proto: "udp", Address: "[" + v6 + "]:5060"})
	c.PCSCF.Listeners = append([]string{"pcscf6"}, c.PCSCF.Listeners...)
	c.PCSCF.IPsec.Enabled = true
	c.PCSCF.IPsec.Addresses = []IPsecAddress{
		{Address: v4, SPIMin: 65536, SPIMax: 66535},
		{Address: v6, SPIMin: 67616, SPIMax: 68615, PortC: 15100, PortS: 16100},
	}
	c.PCSCF.Media = "builtin"
	c.Media.Builtin.Address = v4
	c.Media.Builtin.Interfaces = []MediaInterface{{Name: "access6", Address: v6}}
	c.ApplyDefaults()
	return c
}

func TestEdgeAddressesDualStack(t *testing.T) {
	const v4, v6 = "192.0.2.10", "2001:db8::10"
	for _, tc := range []struct {
		name, want string
		change     func(*Config)
	}{
		{"IPv6 listener first", "", func(*Config) {}},
		{"IPv4 listener first", "", func(c *Config) {
			slices.Reverse(c.PCSCF.Listeners)
			slices.Reverse(c.Cluster.Floating)
			slices.Reverse(c.PCSCF.IPsec.Addresses)
		}},
		{"core on IPv6", "", func(c *Config) {
			c.Media.Builtin.Address = v6
			c.Media.Builtin.Interfaces = append(c.Media.Builtin.Interfaces, MediaInterface{Name: "access", Address: v4})
		}},
		{"no relay or IPsec", "", func(c *Config) { c.PCSCF.Media, c.PCSCF.IPsec.Enabled = "none", false }},
		{"no floating IPv6", "not a floating address", func(c *Config) { c.Cluster.Floating = c.Cluster.Floating[1:] }},
		{"another IPv4", "one floating address per family", func(c *Config) { c.Listeners[1].Address = "192.0.2.90:5060" }},
		{"another IPv6", "one floating address per family", func(c *Config) {
			c.Cluster.Floating = append(c.Cluster.Floating, FloatingAddress{Address: "2001:db8::11/64", Interface: "eth1", Priority: 100, Preempt: true})
			c.Listeners[1].Address = "[2001:db8::11]:5060"
		}},
		{"different priorities", "same priority", func(c *Config) { c.Cluster.Floating[0].Priority++ }},
		{"different preemption", "preempt", func(c *Config) { c.Cluster.Floating[0].Preempt = false }},
		{"implicit single IPsec", "pcscf.ipsec.addresses", func(c *Config) { c.PCSCF.IPsec.Addresses = nil }},
		{"no IPv6 IPsec", "pcscf.ipsec.addresses", func(c *Config) { c.PCSCF.IPsec.Addresses = c.PCSCF.IPsec.Addresses[:1] }},
		{"no IPv4 IPsec", "pcscf.ipsec.addresses", func(c *Config) { c.PCSCF.IPsec.Addresses = c.PCSCF.IPsec.Addresses[1:] }},
		{"IPsec off the pair", "IPsec address", func(c *Config) { c.PCSCF.IPsec.Addresses[0].Address = "192.0.2.90" }},
		{"no IPv6 relay", "access6", func(c *Config) { c.Media.Builtin.Interfaces = nil }},
		{"IPv6 relay on IPv4", "access6", func(c *Config) { c.Media.Builtin.Interfaces[0].Address = v4 }},
		{"IPv4 relay on IPv6", "access", func(c *Config) { c.Media.Builtin.Address = v6 }},
		{"core off the pair", "core side", func(c *Config) {
			c.Media.Builtin.Interfaces = append(c.Media.Builtin.Interfaces, MediaInterface{Name: "core", Address: "192.0.2.90"})
		}},
		{"N5 recovery", "pcscf.rx.n5_recovery", func(c *Config) { c.PCSCF.Rx.N5Recovery, c.Data.Dir = true, "/tmp" }},
		{"no quorum", "quorum", func(c *Config) { c.Cluster.Quorum = "off" }},
		{"external relay", "pcscf.media: builtin", func(c *Config) { c.PCSCF.Media, c.Media.RTPEngine.Address = "rtpengine", "127.0.0.1:2223" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dualMobileEdge(v4, v6)
			tc.change(c)
			p, other, why := c.EdgeAddresses()
			if at, reason := c.EdgeAddress(); at != p || reason != why {
				t.Fatal("the primary address lookup disagrees")
			}
			err := c.Validate()
			if tc.want == "" {
				if err != nil || why != "" || p != netip.MustParseAddr(v4) || other != netip.MustParseAddr(v6) {
					t.Fatalf("got (%v, %v, %q) and validation error %v", p, other, why, err)
				}
				return
			}
			if p.IsValid() || other.IsValid() || !strings.Contains(why, tc.want) || err == nil || !strings.Contains(err.Error(), "cluster.recover_mobile_calls: "+why) {
				t.Fatalf("got (%v, %v, %q) and validation error %v, want refusal containing %q", p, other, why, err, tc.want)
			}
			c.Cluster.RecoverMobileCalls = false
			if err := c.Validate(); err != nil && strings.Contains(err.Error(), "recover_mobile_calls") {
				t.Fatal(err)
			}
		})
	}
}

func TestEdgeMovesDualStack(t *testing.T) {
	const v4, v6 = "192.0.2.10", "2001:db8::10"
	c, same := dualMobileEdge(v4, v6), dualMobileEdge(v4, v6)
	slices.Reverse(same.PCSCF.Listeners)
	slices.Reverse(same.Cluster.Floating)
	if c.EdgeMoves(same) {
		t.Fatal("reordering the listeners and floating entries moved the edge")
	}
	one4, one6 := dualMobileEdge(v4, v6), dualMobileEdge(v4, v6)
	one4.PCSCF.Listeners, one4.PCSCF.IPsec.Addresses = one4.PCSCF.Listeners[1:], one4.PCSCF.IPsec.Addresses[:1]
	one6.PCSCF.Listeners, one6.PCSCF.IPsec.Addresses = one6.PCSCF.Listeners[:1], one6.PCSCF.IPsec.Addresses[1:]
	one6.Media.Builtin.Address = v6
	for ip, one := range map[string]*Config{v4: one4, v6: one6} {
		if at, other, why := one.EdgeAddresses(); at.String() != ip || other.IsValid() || why != "" {
			t.Fatalf("single listener family %s: got (%v, %v, %q)", ip, at, other, why)
		}
	}
	for _, next := range []*Config{one4, one6, dualMobileEdge(v4, "2001:db8::11"), dualMobileEdge("192.0.2.11", v6)} {
		if err := next.Validate(); err != nil {
			t.Fatal(err)
		}
		if !c.EdgeMoves(next) || !next.EdgeMoves(c) {
			t.Error("removing, adding or changing either address requires restart")
		}
	}
	c.Cluster.RecoverMobileCalls, one4.Cluster.RecoverMobileCalls = false, false
	if c.EdgeMoves(one4) {
		t.Error("unrelated change requires restart with recovery disabled")
	}
}
