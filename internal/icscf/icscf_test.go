package icscf

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The UAR's Visited-Network-Identifier (mandatory, TS 29.229 §6.1.1): the
// first network the P-CSCF named, else the home network.
func TestVisitedNetwork(t *testing.T) {
	cfg := &config.Config{IMS: config.IMS{Domain: "ims.mnc001.mcc001.3gppnetwork.org"}}
	withHeader := func(values ...string) *sip.Message {
		m := &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:ims.example"}
		for _, v := range values {
			m.Headers = append(m.Headers, sip.Header{Name: sip.HdrPVisitedNetworkID, Value: v})
		}
		return m
	}
	for _, c := range []struct {
		name       string
		m          *sip.Message
		configured string
		want       string
	}{
		{"named by the P-CSCF", withHeader("visited.example.net"), "", "visited.example.net"},
		{"quoted, with parameters, first of a list", withHeader(`"Visited Net";x=1, other.example`), "", "Visited Net"},
		{"none: the IMS domain", withHeader(), "", "ims.mnc001.mcc001.3gppnetwork.org"},
		{"none: the configured home name", withHeader(), "lodestar.example", "lodestar.example"},
		{"empty header: the home network", withHeader(""), "", "ims.mnc001.mcc001.3gppnetwork.org"},
	} {
		cfg.PCSCF.VisitedNetworkID = c.configured
		if got := visitedNetwork(c.m, cfg); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
