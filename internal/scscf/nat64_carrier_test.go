package scscf

import (
	"context"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// An IPv6 address that a NAT64 translator (64:ff9b::/96) or a 6to4 relay
// (2002::/16) takes to an IPv4 address is that IPv4 address: a carrier's
// by it is the carrier's, which a request routed by DNS does not reach
// but through the routing rules (R7-NAT64-CARRIER).
func TestNAT64CarrierAddresses(t *testing.T) {
	s := newHopSCSCF(t)
	const carriers = "Forbidden (carriers are reached through the routing rules)"
	for ruri, want := range map[string]string{
		// Trunk a, 198.51.100.10:5060, every port of it.
		"sip:x@[64:ff9b::c633:640a]":      carriers,
		"sip:x@[64:ff9b::c633:640a]:5099": carriers,
		"sip:x@[2002:c633:640a::1]":       carriers,
		"sip:x@[2002:c633:640a:7::5]":     carriers,
		// Trunk b: its name's address, its inbound range and its ip:port.
		"sip:x@[64:ff9b::c000:228]":      carriers,
		"sip:x@[64:ff9b::cb00:7109]":     carriers,
		"sip:x@[2002:cb00:7109::1]":      carriers,
		"sip:x@[64:ff9b::c000:232]:5070": carriers,
		// Others on the internet.
		"sip:x@[64:ff9b::c000:232]:5080": "",
		"sip:x@[64:ff9b::c633:644d]":     "",
		"sip:x@[2002:c633:644d::1]":      "",
	} {
		dsts, code, reason := s.offnetHop(context.Background(), &sip.Message{Method: sip.MethodInvite, RequestURI: ruri})
		switch {
		case want != "" && (code != 403 || reason != want):
			t.Errorf("%s: %d %q, want 403 %q", ruri, code, reason, want)
		case want == "" && (code != 0 || len(dsts) == 0):
			t.Errorf("%s: %d %q, want pinned", ruri, code, reason)
		}
	}
	// A trunk written in one of these forms is the carrier at the IPv4
	// address, and at its other forms.
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "v6", Enabled: true, Address: "[64:ff9b::c633:640b]:5060"}}
	s.SetConfig(cfg)
	for _, ruri := range []string{"sip:x@198.51.100.11", "sip:x@[2002:c633:640b::1]", "sip:x@[64:ff9b::c633:640b]"} {
		if _, code, reason := s.offnetHop(context.Background(), &sip.Message{Method: sip.MethodInvite, RequestURI: ruri}); code != 403 || reason != carriers {
			t.Errorf("trunk by NAT64, %s: %d %q", ruri, code, reason)
		}
	}
	// And a request across a trunk to the carrier by such a form goes
	// there (carrierHop), pinned.
	checkHop(t, s, "across the trunk, by 6to4", hopRequest("INFO", "sip:x@[2002:c633:640b::1]:5060", "c", "t", "198.51.100.137:5060"),
		hopRoute(t, ";trunk=v6"), nil, hopWant{dst: "UDP [2002:c633:640b::1]:5060"})
}
