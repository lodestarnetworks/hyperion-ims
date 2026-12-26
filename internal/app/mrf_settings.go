package app

import (
	"net/netip"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// configureMRF gives the application server's media endpoints what they
// take from the whole configuration: whether a party's media may come from
// another address than its SDP gives (phones behind NAT), and the built-in
// relay's addresses, any of which a call the relay anchors can send from.
func configureMRF(cfg *config.Config) {
	mrf.SetNATLatch(cfg.TAS.Media.NATLatch)
	var relay []netip.Addr
	add := func(s string) {
		if a, err := netip.ParseAddr(s); err == nil {
			relay = append(relay, a)
		}
	}
	add(cfg.Media.Builtin.Address)
	add(cfg.Media.Builtin.Advertise)
	for _, f := range cfg.Media.Builtin.Interfaces {
		add(f.Address)
		add(f.Advertise)
	}
	mrf.SetRelayAddresses(relay)
}
