package app

import (
	"net/netip"
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// TestDiameterPeerSources: a peer's sources reach its Diameter node as
// networks, and changing them, or allow_unknown_peers, rebuilds the node
// on a configuration reload.
func TestDiameterPeerSources(t *testing.T) {
	p := config.DiameterPeer{Host: "pcrf.test", Sources: []string{"10.0.0.5", "10.0.1.0/24", "::ffff:10.0.2.1"}}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("10.0.2.1/32")}
	if got := peerSources(p); !slices.Equal(got, want) {
		t.Fatalf("sources %v, want %v", got, want)
	}
	cfg := config.Default()
	cfg.Diameter.Peers = []config.DiameterPeer{p}
	id := config.DiameterIdentity{OriginHost: "pcscf.test", OriginRealm: "test"}
	sig := diaSignature(cfg, id, []string{"Rx"})
	cfg.Diameter.Peers[0].Sources = []string{"10.0.0.6"}
	if next := diaSignature(cfg, id, []string{"Rx"}); next == sig {
		t.Error("changing a peer's sources does not rebuild the Diameter node")
	} else {
		sig = next
	}
	cfg.Diameter.AllowUnknownPeers = true
	if diaSignature(cfg, id, []string{"Rx"}) == sig {
		t.Error("changing allow_unknown_peers does not rebuild the Diameter node")
	}
}
