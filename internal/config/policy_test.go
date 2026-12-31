package config

import (
	"net/netip"
	"testing"
)

func TestMixedPolicyConfiguration(t *testing.T) {
	r := Rx{Interface: "mixed", PCF: "https://pcf.test", NotifyURI: "https://edge.test", NotifyListen: "127.0.0.1:7778",
		LTEPools: []string{"10.1.0.0/16"}, NRPools: []string{"10.2.0.0/16", "2001:db8:1::/48"}}
	p, err := r.AccessPools()
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{"10.1.1.1": "rx", "::ffff:10.1.1.1": "rx", "10.2.1.1": "n5", "2001:db8:1::1": "n5", "10.3.0.1": "", "::": ""} {
		if got := p.Backend(netip.MustParseAddr(addr)); got != want {
			t.Fatalf("%s got %q", addr, got)
		}
	}
	for _, bad := range []string{"10.1.1.0/24", "10.0.0.0/8", "::ffff:10.1.0.0/112", "0.0.0.0/0", "10.2.1.1/16", "not-a-network"} {
		other := r
		other.NRPools = []string{bad}
		if _, err := other.AccessPools(); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if r.PolicyRestartRequired(r) {
		t.Fatal("identical peer configuration rejected")
	}
	other := r
	other.PCF = "https://second.test"
	if !r.PolicyRestartRequired(other) || !r.PolicyRestartRequired(Rx{}) {
		t.Fatal("unsafe peer change")
	}
	cfg := Default()
	cfg.PCSCF.Rx = r
	cfg.PCSCF.OwnAddresses = true
	cfg.PCSCF.NAT = true
	if cfg.Validate() == nil {
		t.Fatal("NAT cannot identify the assigned UE address")
	}
	cfg.PCSCF.NAT = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.PCSCF.OwnAddresses = false
	if cfg.Validate() == nil {
		t.Fatal("missing source ownership")
	}
}

func FuzzPolicyPools(f *testing.F) {
	f.Add("10.0.0.0/16", "10.3.0.0/16")
	f.Add("192.0.2.0/24", "192.0.2.1/32")
	f.Add("bad", "::/0")
	f.Fuzz(func(t *testing.T, a, b string) {
		r := Rx{Interface: "mixed", PCF: "https://pcf.test", NotifyURI: "https://edge.test", NotifyListen: "127.0.0.1:7778", LTEPools: []string{a}, NRPools: []string{b}}
		if p, err := r.AccessPools(); err == nil && p.LTE[0].Overlaps(p.NR[0]) {
			t.Fatal("overlap")
		}
	})
}
