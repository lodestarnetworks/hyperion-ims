package config

import (
	"strings"
	"testing"
)

// TestDiameterPeerAdmission: unknown peers are not admitted unless the
// configuration says so, and a peer's sources must be addresses or
// networks.
func TestDiameterPeerAdmission(t *testing.T) {
	base := "ims: {domain: ims.test}\nscscf: {enabled: true, name: \"sip:scscf.ims.test:6060\"}\n"
	c, err := Parse([]byte(base + "diameter:\n  peers:\n    - {host: hss.ims.test, address: \"10.0.0.8:3868\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Diameter.AllowUnknownPeers {
		t.Error("unknown Diameter peers are admitted by default")
	}
	c, err = Parse([]byte(base + "diameter:\n  allow_unknown_peers: true\n  peers:\n    - {host: pcrf.ims.test, sources: [10.0.1.5, \"10.0.2.0/24\"]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Diameter.AllowUnknownPeers || len(c.Diameter.Peers[0].Sources) != 2 {
		t.Fatalf("allow_unknown_peers %v, sources %v", c.Diameter.AllowUnknownPeers, c.Diameter.Peers[0].Sources)
	}
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "source") {
		t.Errorf("valid sources refused: %v", err)
	}
	c.Diameter.Peers[0].Sources = []string{"pcrf.ims.test"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `source "pcrf.ims.test"`) {
		t.Errorf("a host name as a source: %v", err)
	}
}
