package scscf

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// A trunk's domain is its address's host as a URI writes it: IPv6 in its
// brackets, without port or parameters (SCSCF-04).
func TestTrunkDomain(t *testing.T) {
	for addr, want := range map[string]string{
		"[2001:db8::10]:5060":               "[2001:db8::10]",
		"sip:[2001:db8::10]":                "[2001:db8::10]",
		"203.0.113.5:5060":                  "203.0.113.5",
		"carrier.example":                   "carrier.example",
		"sip:carrier.example;transport=tcp": "carrier.example",
		"sips:carrier.example:5061":         "carrier.example",
	} {
		if got := trunkDomain(config.Trunk{Address: addr}); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}

// A carrier's name is compared as DNS compares names, on either side: in
// any case, and with or without the trailing dot of a fully qualified name.
// The trunk's domain (the From domain and realm a carrier gets) stays as
// written (R5-DOT).
func TestCarrierHostAsDNS(t *testing.T) {
	s := newHopSCSCF(t)
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "a", Address: "sip:sbc.carrier.example;transport=tcp"},
		{ID: "b", Address: "Edge.Carrier.Example.:5061", Transport: "tls"},
	}
	s.SetConfig(cfg)
	for host, want := range map[string]bool{
		"sbc.carrier.example":     true,
		"SBC.Carrier.Example.":    true,
		"edge.carrier.example":    true,
		"edge.carrier.example.":   true,
		"EDGE.CARRIER.EXAMPLE":    true,
		"sbc.carrier.example..":   false,
		"carrier.example":         false,
		"sbc.carrier.example.net": false,
		".":                       false,
		"":                        false,
	} {
		if got := s.carrierHost(host); got != want {
			t.Errorf("%q is a carrier's host: %v, want %v", host, got, want)
		}
	}
	if d := trunkDomain(cfg.Routing.Trunks[1]); d != "Edge.Carrier.Example." {
		t.Errorf("the trunk's domain as written: %q", d)
	}
}
