package transport

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The first address is reachable from outside before acquisition of the
// second succeeds, and an existing stream can outlive a failed acquisition.
func TestDualStackNetworkIngress(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.10")
	v6 := netip.MustParseAddr("2001:db8::10")
	m := NewManager(nil)
	m.GuardMobilePair(v4, v6)
	const wire = "REGISTER sip:ims.test SIP/2.0\r\nFrom: <sip:alice@ims.test>;tag=1\r\nTo: <sip:alice@ims.test>\r\nCSeq: 1 REGISTER\r\nCall-ID: dual\r\nContent-Length: 0\r\n\r\n"
	count := 0
	l := &Listener{Handler: func(msg *sip.Message) { count++ }}
	for _, away := range [][]netip.Addr{{v4, v6}, {v6}, {v4}, nil, {v4, v6}} {
		m.SetAway(away)
		for _, ip := range []netip.Addr{v4, v6, netip.MustParseAddr("192.0.2.20")} {
			ap := netip.AddrPortFrom(ip, 5060)
			before := count
			m.deliverDatagram(l, ap, ap, []byte(wire), nil)
			m.deliverStream(&Conn{l: l, proto: "TCP", local: ap, remote: ap}, []byte(wire))
			want := 2
			if len(away) > 0 && (ip == v4 || ip == v6) {
				want = 0
			}
			if count-before != want {
				t.Errorf("at %v with %v away handled %d messages, want %d", ip, away, count-before, want)
			}
		}
	}
}
