package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// MediaPolicy says what the built-in relay takes as a party's media
// address (media.policy). The relay sends a party's media only where its
// SDP says, and never to this node's own addresses (except its own media
// ports, the application server's and TURN's), loopback, link-local,
// multicast or reserved addresses, or the networks in Deny.
type MediaPolicy struct {
	// Learn says where a party's media may come from before the relay
	// has learnt it from its packets:
	//
	//   - sdp (the default): only from the address the party's SDP gives,
	//     or the one its SIP came from when that came straight from the
	//     party (from any port of either). VoLTE handsets, trunks, and
	//     phones behind NAT whose media comes from where their SIP does
	//     work so.
	//   - nat: as sdp, and a party whose SDP gives a private address while
	//     the relay faces it on a public one (a desk phone or softphone
	//     behind NAT) is learnt from its first packet, from anywhere: for
	//     phones whose media comes from yet another address. Anyone who
	//     can reach the relay can take those calls' media (RTP Bleed)
	//     until the phone speaks.
	//   - any: every party is learnt from its first packet, from
	//     anywhere, as before: for media sent from other addresses than
	//     the SDP gives (asymmetric trunks). Anyone who can reach the
	//     relay can take any call's media.
	Learn string `yaml:"learn,omitempty" json:"learn"`
	// Local lists other media on this node that SDP may name, as
	// "address:first-last" ("192.0.2.1:16384-32767"; [address] for IPv6):
	// a co-located rtpengine or media server. The relay's own ports, the
	// application server's (tas.media) and TURN's are always included.
	Local []string `yaml:"local,omitempty" json:"local"`
	// Deny lists networks (addresses or CIDRs) media is never sent to:
	// the core and management networks.
	Deny []string `yaml:"deny,omitempty" json:"deny"`
}

// ParseMediaRange reads one entry of media.policy.local.
func ParseMediaRange(s string) (netip.Addr, int, int, error) {
	s = strings.TrimSpace(s)
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return netip.Addr{}, 0, 0, fmt.Errorf("%q: want address:first-last", s)
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]"))
	if err != nil {
		return netip.Addr{}, 0, 0, fmt.Errorf("%q: %v", s, err)
	}
	first, last, ok := strings.Cut(s[i+1:], "-")
	if !ok {
		last = first
	}
	lo, err1 := strconv.Atoi(first)
	hi, err2 := strconv.Atoi(last)
	if err1 != nil || err2 != nil || lo < 1024 || hi > 65535 || hi < lo {
		return netip.Addr{}, 0, 0, fmt.Errorf("%q: ports must lie between 1024 and 65535, first to last", s)
	}
	return a.Unmap(), lo, hi, nil
}

func (c *Config) validateMediaPolicy(add func(string, ...any)) {
	p := c.Media.Policy
	switch p.Learn {
	case "", "sdp", "nat", "any":
	default:
		add("media.policy.learn must be sdp, nat or any")
	}
	for _, s := range p.Local {
		if _, _, _, err := ParseMediaRange(s); err != nil {
			add("media.policy.local: %v", err)
		}
	}
	for _, s := range p.Deny {
		if _, err := ParsePrefix(s); err != nil {
			add("media.policy.deny: %q is not an address or CIDR", s)
		}
	}
}
