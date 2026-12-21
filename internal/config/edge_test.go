package config

import (
	"strings"
	"testing"
)

// TestEdgeSettings: the settings a node replacing the edge proxy's Kamailio
// needs (an IPv4 and an IPv6 P-CSCF with their own IPsec ports and SPI
// ranges, media ports per interface, an application server on a shared
// host as a trunk and as a trusted source) validate, and mistakes in them
// are reported.
func TestEdgeSettings(t *testing.T) {
	base := func() *Config {
		c := Default()
		c.PCSCF.Enabled = true
		c.Listeners = []Listener{{Name: "p", Proto: "udp", Address: "192.0.2.3:5060"}, {Name: "p6", Proto: "udp", Address: "[2001:db8:6:166::3]:5060"}}
		c.PCSCF.Listeners = []string{"p", "p6"}
		c.PCSCF.IPsec = IPsec{Enabled: true, PortC: 5100, PortS: 5101, Addresses: []IPsecAddress{
			{Address: "192.0.2.3", PortC: 5100, PortS: 6100, SPIMin: 65536, SPIMax: 66535},
			{Address: "2001:db8:6:166::3", PortC: 15100, PortS: 16100, SPIMin: 67616, SPIMax: 68615},
		}}
		c.Media.Builtin.Address = "192.0.2.3"
		c.Media.Builtin.Interfaces = []MediaInterface{{Name: "access6", Address: "2001:db8:6:166::3", PortMin: 41000, PortMax: 41999}}
		c.Routing.Trunks = []Trunk{{ID: "freeswitch", Name: "FreeSWITCH", Enabled: true, Address: "192.0.2.3:5090", Transport: "udp",
			CLIFormat: "e164", DialFormat: "asis", InboundIPs: []string{"192.0.2.3:5090"}}}
		c.Accounts.Trusted = []string{"192.0.2.3:5090", "192.0.2.0/24"}
		c.ApplyDefaults()
		return c
	}
	if err := base().Validate(); err != nil && strings.Contains(err.Error(), "ipsec") || err != nil && strings.Contains(err.Error(), "inbound") ||
		err != nil && strings.Contains(err.Error(), "trusted") || err != nil && strings.Contains(err.Error(), "media interface") {
		t.Fatalf("valid edge settings refused: %v", err)
	}
	// The P-CSCF's TCP listener may dial handsets from its own port.
	tcp := base()
	tcp.Listeners = append(tcp.Listeners, Listener{Name: "p-tcp", Proto: "tcp", Address: "192.0.2.3:5060", DialFromPort: true})
	if err := tcp.Validate(); err != nil && strings.Contains(err.Error(), "dial_from_port") {
		t.Fatalf("dial_from_port on a TCP listener refused: %v", err)
	}
	sides := base().PCSCF.IPsec.Sides()
	if len(sides) != 2 || sides[1].PortS != 16100 || sides[1].SPIMin != 67616 {
		t.Fatalf("sides %+v", sides)
	}
	// An entry without its own ports or SPIs takes the top-level ones.
	c := base()
	c.PCSCF.IPsec.Addresses[1] = IPsecAddress{Address: "2001:db8:6:166::3"}
	if s := c.PCSCF.IPsec.Sides()[1]; s.PortC != 5100 || s.PortS != 5101 || s.SPIMin != c.PCSCF.IPsec.SPIMin {
		t.Fatalf("defaults not taken: %+v", s)
	}
	for name, breakIt := range map[string]func(c *Config){
		"SPI ranges overlap": func(c *Config) { c.PCSCF.IPsec.Addresses[1].SPIMin, c.PCSCF.IPsec.Addresses[1].SPIMax = 66000, 67000 },
		"must be one IP":     func(c *Config) { c.PCSCF.IPsec.Addresses[0].Address = "0.0.0.0" },
		"listed twice":       func(c *Config) { c.PCSCF.IPsec.Addresses[1].Address = "192.0.2.3" },
		"two different":      func(c *Config) { c.PCSCF.IPsec.Addresses[0].PortS = 5100 },
		"media interface":    func(c *Config) { c.Media.Builtin.Interfaces[0].PortMax = 41001 },
		"not an IP, CIDR or ip:port": func(c *Config) {
			c.Routing.Trunks[0].InboundIPs = []string{"freeswitch"}
		},
		"accounts.trusted": func(c *Config) {
			c.Accounts.Enabled, c.Accounts.Domain, c.Accounts.Realm = true, "voice.example", "lodestar"
			c.Accounts.Trusted = []string{"localhost:5090"}
		},
		"dial_from_port is for tcp": func(c *Config) { c.Listeners[0].DialFromPort = true },
		"dial_from_port needs the listener's own address": func(c *Config) {
			c.Listeners = append(c.Listeners, Listener{Name: "p-tcp", Proto: "tcp", Address: "0.0.0.0:5060", DialFromPort: true})
		},
	} {
		c := base()
		breakIt(c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
