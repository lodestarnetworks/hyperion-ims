package config

import (
	"strings"
	"testing"
	"time"
)

// Two TLS trunks to one server (host and port) that check its certificate
// differently are refused: a connection to it could not tell whose
// settings apply. A UDP trunk to the same host, another port, a disabled
// trunk, or the same settings written differently are not.
func TestTrunkTLSSettingsAgree(t *testing.T) {
	off := false
	trunk := func(id, addr, transport string) Trunk {
		return Trunk{ID: id, Name: id, Enabled: true, Address: addr, Transport: transport, CLIFormat: "e164", DialFormat: "e164"}
	}
	for _, tc := range []struct {
		name    string
		trunks  func() []Trunk
		refused bool
	}{
		{"udp and tls to one host", func() []Trunk {
			udp, tls := trunk("carrier", "sbc.carrier.example", "udp"), trunk("carrier-secure", "sbc.carrier.example:5061", "tls")
			udp.TLSVerify, udp.TLSCA = &off, "/etc/ssl/udp.pem"
			return []Trunk{udp, tls}
		}, false},
		{"tls trunks on two ports", func() []Trunk {
			a, b := trunk("a", "sbc.carrier.example:5061", "tls"), trunk("b", "sips:sbc.carrier.example", "")
			b.TLSVerify = &off
			return []Trunk{a, b}
		}, false},
		{"same settings written differently", func() []Trunk {
			a, b := trunk("a", "SBC.carrier.example.:5061", "tls"), trunk("b", "sip:sbc.carrier.example:5061;transport=tls", "")
			b.TLSServerName = "sbc.carrier.example"
			return []Trunk{a, b}
		}, false},
		{"both opt out", func() []Trunk {
			a, b := trunk("a", "192.0.2.10:5061", "tls"), trunk("b", "192.0.2.10:5061", "tls")
			a.TLSVerify, b.TLSVerify, b.TLSCA = &off, &off, "/etc/ssl/b.pem"
			return []Trunk{a, b}
		}, false},
		{"one disabled", func() []Trunk {
			a, b := trunk("a", "sbc.carrier.example:5061", "tls"), trunk("b", "sbc.carrier.example:5061", "tls")
			b.TLSVerify, b.Enabled = &off, false
			return []Trunk{a, b}
		}, false},
		{"one opts out", func() []Trunk {
			a, b := trunk("a", "sbc.carrier.example:5061", "tls"), trunk("b", "sbc.carrier.example:5061", "tls")
			b.TLSVerify = &off
			return []Trunk{a, b}
		}, true},
		{"other authorities", func() []Trunk {
			a, b := trunk("a", "sbc.carrier.example", "tls"), trunk("b", "sips:sbc.carrier.example", "")
			b.TLSCA = "/etc/ssl/carrier.pem"
			return []Trunk{a, b}
		}, true},
		{"other name by address", func() []Trunk {
			a, b := trunk("a", "[2001:db8::5]:5061", "tls"), trunk("b", "[2001:db8::5]:5061", "tls")
			a.TLSServerName = "sbc.carrier.example"
			return []Trunk{a, b}
		}, true},
	} {
		c := Default()
		c.Routing.Trunks = tc.trunks()
		err := c.Validate()
		refused := err != nil && strings.Contains(err.Error(), "check its certificate differently")
		if refused != tc.refused {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// A TLS trunk whose address gives no port reaches its server on the port
// the address resolves to, and on a port another TLS trunk to the same
// host or address gives, the transport takes that trunk's settings. Where
// the two check the certificate differently, a warning names both and the
// port, but the configuration is not refused. Settings that agree, a trunk
// not reached over TLS, a disabled trunk or another host give none, nor
// does the live layout (a UDP trunk to the carrier's host name, a UDP
// relay by address, a TLS trunk to the host name on 5061).
func TestTrunkTLSPortlessWarnings(t *testing.T) {
	off := false
	trunk := func(id, addr, transport string) Trunk {
		return Trunk{ID: id, Name: id, Enabled: true, Address: addr, Transport: transport, CLIFormat: "e164", DialFormat: "e164"}
	}
	for _, tc := range []struct {
		name   string
		trunks func() []Trunk
		warn   []string // each warning's trunk without a port, trunk with it, and port
	}{
		{"the trunk without a port opts out", func() []Trunk {
			a, b := trunk("srv", "sips:sbc.carrier.example", ""), trunk("fixed", "sbc.carrier.example:5061", "tls")
			a.TLSVerify = &off
			return []Trunk{a, b}
		}, []string{"srv fixed 5061"}},
		{"the trunk with the port opts out, listed first", func() []Trunk {
			a, b := trunk("srv", "SBC.carrier.example.", "tls"), trunk("fixed", "sip:sbc.carrier.example:5061;transport=tls", "")
			b.TLSVerify = &off
			return []Trunk{b, a}
		}, []string{"srv fixed 5061"}},
		{"other authorities", func() []Trunk {
			a, b := trunk("srv", "sbc.carrier.example", "tls"), trunk("fixed", "sbc.carrier.example:5061", "tls")
			a.TLSCA = "/etc/ssl/carrier.pem"
			return []Trunk{a, b}
		}, []string{"srv fixed 5061"}},
		{"by address, another name", func() []Trunk {
			a, b := trunk("srv", "[2001:db8::5]", "tls"), trunk("fixed", "[2001:db8::5]:5061", "tls")
			b.TLSServerName = "sbc.carrier.example"
			return []Trunk{a, b}
		}, []string{"srv fixed 5061"}},
		{"two ports", func() []Trunk {
			a, b, c := trunk("srv", "sbc.carrier.example", "tls"), trunk("fixed", "sbc.carrier.example:5061", "tls"), trunk("alt", "sbc.carrier.example:5071", "tls")
			a.TLSVerify = &off
			return []Trunk{a, b, c}
		}, []string{"srv fixed 5061", "srv alt 5071"}},
		{"same settings written differently", func() []Trunk {
			a, b := trunk("srv", "sips:SBC.carrier.example", ""), trunk("fixed", "sbc.carrier.example:5061", "tls")
			a.TLSServerName = "sbc.carrier.example."
			return []Trunk{a, b}
		}, nil},
		{"both opt out", func() []Trunk {
			a, b := trunk("srv", "192.0.2.10", "tls"), trunk("fixed", "192.0.2.10:5061", "tls")
			a.TLSVerify, b.TLSVerify, b.TLSCA = &off, &off, "/etc/ssl/b.pem"
			return []Trunk{a, b}
		}, nil},
		{"udp trunk without a port", func() []Trunk {
			a, b := trunk("srv", "sbc.carrier.example", "udp"), trunk("fixed", "sbc.carrier.example:5061", "tls")
			a.TLSVerify = &off
			return []Trunk{a, b}
		}, nil},
		{"one disabled", func() []Trunk {
			a, b := trunk("srv", "sbc.carrier.example", "tls"), trunk("fixed", "sbc.carrier.example:5061", "tls")
			a.TLSVerify, a.Enabled = &off, false
			return []Trunk{a, b}
		}, nil},
		{"another host", func() []Trunk {
			a, b := trunk("srv", "sbc.carrier.example", "tls"), trunk("fixed", "edge.carrier.example:5061", "tls")
			a.TLSVerify = &off
			return []Trunk{a, b}
		}, nil},
		{"the live layout", func() []Trunk {
			a, b, c := trunk("carrier", "sbc.carrier.example", "udp"), trunk("carrier-relay", "203.0.113.10:5060", "udp"),
				trunk("carrier-secure", "sbc.carrier.example:5061", "tls")
			a.InboundIPs = []string{"203.0.113.10", "203.0.113.11"}
			c.InboundIPs = a.InboundIPs
			return []Trunk{a, b, c}
		}, nil},
	} {
		c := Default()
		c.Routing.Trunks = tc.trunks()
		if err := c.Validate(); err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		got := c.TrunkTLSWarnings()
		if len(got) != len(tc.warn) {
			t.Errorf("%s: warnings %q, want %d", tc.name, got, len(tc.warn))
			continue
		}
		for i, w := range tc.warn {
			f := strings.Fields(w)
			if !strings.HasPrefix(got[i], "trunks "+f[0]+" and "+f[1]+" ") || !strings.Contains(got[i], " port "+f[2]+",") {
				t.Errorf("%s: warning %q, want one for %s and %s on port %s", tc.name, got[i], f[0], f[1], f[2])
			}
		}
	}
}

// performance.stream_first_message, when set, is at least a second. Left
// at its default it is not written back; set, it is.
func TestStreamFirstMessageSetting(t *testing.T) {
	for d, ok := range map[time.Duration]bool{0: true, 30 * time.Second: true, time.Second: true, 500 * time.Millisecond: false, -time.Second: false} {
		c := Default()
		c.Performance.StreamFirstMessage = D(d)
		err := c.Validate()
		if refused := err != nil && strings.Contains(err.Error(), "stream_first_message"); refused == ok {
			t.Errorf("%v: %v", d, err)
		}
	}
	c := Default()
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "stream_first_message") {
		t.Error("the default first-message time is written back")
	}
	c.Performance.StreamFirstMessage = D(45 * time.Second)
	out, err = c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if back.Performance.StreamFirstMessage.Duration != 45*time.Second {
		t.Errorf("written back as %v", back.Performance.StreamFirstMessage)
	}
}

// The live layout's trunk addresses are read as the transport reads them.
func TestTrunkUsesTLS(t *testing.T) {
	for _, tc := range []struct {
		addr, transport string
		tls             bool
	}{
		{"sbc.carrier.example", "udp", false},
		{"sbc.carrier.example:5061", "tls", true},
		{"sbc.carrier.example:5061", "TLS", true},
		{"sips:sbc.carrier.example", "", true},
		{"sip:sbc.carrier.example;transport=TLS", "", true},
		{"sip:sbc.carrier.example;transport=tcp", "", false},
		{"192.0.2.10:5060", "udp", false},
	} {
		if got := (Trunk{Address: tc.addr, Transport: tc.transport}).UsesTLS(); got != tc.tls {
			t.Errorf("%s %s: tls %v", tc.addr, tc.transport, got)
		}
	}
}

// A trunk taken for a TLS trunk that is not reached over TLS is warned
// about, by its ID, with the transport it is reached over: one whose
// address is a sips: URI and whose transport is another, as loading gives
// one that names none (udp), enabled or not, and one whose address names
// another transport. It is not refused, and loading leaves it as it was.
// A TLS trunk (by its transport, or by a sips: or transport=tls address
// with it), an address that names transport=tls, which is reached over
// TLS, a plain sip: UDP trunk, a trunk whose transport is not set yet and
// the live layout give none (R10-SIPS-TRANSPORT).
func TestTrunkPlainTLSWarnings(t *testing.T) {
	trunk := func(id, addr, transport string) Trunk {
		return Trunk{ID: id, Name: id, Enabled: true, Address: addr, Transport: transport, CLIFormat: "e164", DialFormat: "e164"}
	}
	disabled := trunk("off", "sips:vm.example", "udp")
	disabled.Enabled = false
	for _, tc := range []struct {
		name   string
		trunks []Trunk
		warn   []string // each warning's trunk and the transport it is reached over
	}{
		{"sips: over udp", []Trunk{trunk("vm", "sips:vm.example", "udp")}, []string{"vm udp"}},
		{"sips: with a port over tcp", []Trunk{trunk("vm", "sips:vm.example:5061", "tcp")}, []string{"vm tcp"}},
		{"sips: by address over udp", []Trunk{trunk("vm", "sips:[2001:db8::5]", "udp")}, []string{"vm udp"}},
		{"a disabled trunk", []Trunk{disabled}, []string{"off udp"}},
		{"sips: naming tcp", []Trunk{trunk("vm", "sips:vm.example;transport=tcp", "udp")}, []string{"vm tcp"}},
		{"tls naming tcp", []Trunk{trunk("vm", "sip:vm.example;transport=tcp", "tls")}, []string{"vm tcp"}},
		{"tls", []Trunk{trunk("vm", "vm.example:5061", "tls")}, nil},
		{"sips: over tls", []Trunk{trunk("vm", "sips:vm.example", "tls")}, nil},
		{"transport=tls over udp", []Trunk{trunk("vm", "sip:vm.example;transport=tls", "udp")}, nil},
		{"sips: naming tls", []Trunk{trunk("vm", "sips:vm.example;transport=TLS", "tcp")}, nil},
		{"plain sip: over udp", []Trunk{trunk("vm", "sip:vm.example", "udp"), trunk("ip", "192.0.2.10:5060", "udp")}, nil},
		{"transport not set yet", []Trunk{trunk("vm", "sips:vm.example", "")}, nil},
		{"the live layout", []Trunk{trunk("carrier", "sbc.carrier.example", "udp"), trunk("carrier-relay", "203.0.113.10:5060", "udp"),
			trunk("carrier-secure", "sbc.carrier.example:5061", "tls")}, nil},
	} {
		c := Default()
		c.Routing.Trunks = tc.trunks
		if err := c.Validate(); err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		var got []string
		for _, w := range c.TrunkTLSWarnings() {
			if strings.Contains(w, "not over TLS") {
				got = append(got, w)
			}
		}
		if len(got) != len(tc.warn) {
			t.Errorf("%s: warnings %q, want %d", tc.name, got, len(tc.warn))
			continue
		}
		for i, w := range tc.warn {
			f := strings.Fields(w)
			if !strings.HasPrefix(got[i], "trunk "+f[0]+" is reached over "+f[1]+",") || !strings.Contains(got[i], "if TLS is meant") {
				t.Errorf("%s: warning %q, want one for trunk %s reached over %s", tc.name, got[i], f[0], f[1])
			}
		}
	}

	// As loaded: a sips: address with no transport written is reached
	// over udp, which loading sets, and is warned about; the trunk is left
	// as it was written.
	c, err := Parse([]byte("routing:\n  trunks:\n    - id: vm\n      name: Voicemail\n      enabled: true\n      address: \"sips:vm.example\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := c.TrunkTLSWarnings()
	if len(got) != 1 || !strings.HasPrefix(got[0], "trunk vm is reached over udp,") {
		t.Errorf("as loaded: warnings %q, want one for trunk vm over udp", got)
	}
	if tr := c.Trunk("vm"); tr == nil || tr.Address != "sips:vm.example" || tr.Transport != "udp" {
		t.Errorf("as loaded: %+v", tr)
	}

	// A trunk whose URI names no transport (its address names none, and
	// its transport is udp or not set yet) is reached at a name of the
	// hosts table over the protocol of each address's prefix, as the
	// resolver reads the table: with tls: on all of them it is reached
	// over TLS, and otherwise the warning names the transport of the first
	// that has another prefix, or that of the setting for one with none.
	// Whatever the address or the setting names comes first, and an
	// address is not looked up (R11-SIPS-WARN-HOSTS).
	hosts := func(name string, addrs ...string) []HostEntry { return []HostEntry{{Host: name, Addresses: addrs}} }
	for _, tc := range []struct {
		name  string
		trunk Trunk
		hosts []HostEntry
		warn  string // the transport the warning names, "" for none
		by    string // the warning's account of it
	}{
		{"hosts entry tls:", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "tls:192.0.2.5:5061"), "", ""},
		{"hosts entry tls: by address only", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "tls:192.0.2.5", "TLS:[2001:db8::5]:5061"), "", ""},
		{"hosts entry tls: as DNS compares names", trunk("vm", "sips:vm.example", "udp"), hosts("VM.Example.", "tls:192.0.2.5:5061"), "", ""},
		{"hosts entry tls: with a port", trunk("vm", "sips:vm.example:5061", "udp"), hosts("vm.example", "tls:192.0.2.5"), "", ""},
		{"hosts entry tls:, transport not set yet", trunk("vm", "sips:vm.example", ""), hosts("vm.example", "tls:192.0.2.5:5061"), "", ""},
		{"hosts entry tcp:", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "tcp:192.0.2.5:5060"), "tcp", "hosts"},
		{"hosts entry tcp:, transport not set yet", trunk("vm", "sips:vm.example", ""), hosts("vm.example", "tcp:192.0.2.5:5060"), "tcp", "hosts"},
		{"hosts entry udp:", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "udp:192.0.2.5:5060"), "udp", "hosts"},
		{"hosts entry tls: and tcp:", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "tls:192.0.2.5:5061", "tcp:192.0.2.6:5060"), "tcp", "hosts"},
		{"hosts entry tls: and none", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "tls:192.0.2.5:5061", "192.0.2.6"), "udp", "setting"},
		{"hosts entry with no prefix", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "192.0.2.5"), "udp", "setting"},
		{"hosts entry with no address", trunk("vm", "sips:vm.example", "udp"), hosts("vm.example", "tls:vm-a.example"), "udp", "setting"},
		{"hosts entry for another name", trunk("vm", "sips:vm.example", "udp"), hosts("vm2.example", "tls:192.0.2.5:5061"), "udp", "setting"},
		{"hosts entry, tcp set", trunk("vm", "sips:vm.example", "tcp"), hosts("vm.example", "tls:192.0.2.5:5061"), "tcp", "setting"},
		{"hosts entry, tcp named", trunk("vm", "sips:vm.example;transport=tcp", "udp"), hosts("vm.example", "tls:192.0.2.5:5061"), "tcp", "address"},
		{"by address", trunk("vm", "sips:192.0.2.5", "udp"), hosts("192.0.2.5", "tls:192.0.2.5:5061"), "udp", "setting"},
	} {
		c := Default()
		c.Routing.Trunks = []Trunk{tc.trunk}
		c.Hosts = tc.hosts
		if err := c.Validate(); err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		var got []string
		for _, w := range c.TrunkTLSWarnings() {
			if strings.Contains(w, "not over TLS") {
				got = append(got, w)
			}
		}
		if tc.warn == "" {
			if len(got) != 0 {
				t.Errorf("%s: warnings %q, want none", tc.name, got)
			}
			continue
		}
		says := map[string]string{"hosts": ", which the hosts entry for vm.example gives,", "setting": ", its transport setting,", "address": ", which its address names,"}[tc.by]
		if len(got) != 1 || !strings.HasPrefix(got[0], "trunk vm is reached over "+tc.warn+says) || !strings.Contains(got[0], "if TLS is meant") {
			t.Errorf("%s: warnings %q, want one for trunk vm reached over %s (%s)", tc.name, got, tc.warn, tc.by)
		}
	}
}
