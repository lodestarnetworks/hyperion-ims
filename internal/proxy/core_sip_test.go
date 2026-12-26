package proxy

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// CoreSIP (R8-TAS-NEXT): a SIP server of the core is this node's, at one
// of its SIP listeners over their transport, or another core node's
// address at a port where this node's listeners take SIP or a port the
// caller gives; nothing else is, this node's other addresses and ports
// included.
func TestCoreSIP(t *testing.T) {
	e := egressEngine(t,
		listener("UDP", "192.0.2.10:5060", ""),
		listener("TCP", "192.0.2.10:5060", ""),
		listener("UDP", "192.0.2.10:6060", ""),
		listener("UDP", "192.0.2.11:7080", "203.0.113.50"))
	hostWith(t, e, "192.0.2.10/24", "192.0.2.11/24", "198.51.100.1/30", "127.0.0.1/8")
	e.SetCore([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.20/32")})
	for _, tc := range []struct {
		proto, dst string
		ports      []uint16
		want       bool
	}{
		{"UDP", "192.0.2.10:6060", nil, true},     // this node's S-CSCF
		{"TCP", "192.0.2.10:5060", nil, true},     // over the listener's transport
		{"UDP", "203.0.113.50:7080", nil, true},   // an advertised listener
		{"TLS", "192.0.2.10:6060", nil, false},    // no TLS listener there
		{"UDP", "192.0.2.10:5432", nil, false},    // this node's address, another service
		{"UDP", "198.51.100.1:6060", nil, false},  // this host's other address
		{"UDP", "198.51.100.20:6060", nil, true},  // another core node at a SIP port
		{"TCP", "198.51.100.20:5060", nil, true},  // over any transport
		{"UDP", "198.51.100.20:7946", nil, false}, // its other services
		{"UDP", "198.51.100.20:7946", []uint16{7946}, true},
		{"UDP", "192.0.2.99:7080", nil, true},     // a core range
		{"UDP", "198.51.100.21:6060", nil, false}, // outside the core
		{"UDP", "127.0.0.1:6060", nil, false},
		{"UDP", "203.0.113.50:5060", nil, false}, // advertised, but not core
	} {
		d := transport.Target{Proto: tc.proto, Addr: netip.MustParseAddrPort(tc.dst)}
		if got := e.CoreSIP(d, tc.ports...); got != tc.want {
			t.Errorf("%s %s (ports %v): %v, want %v", tc.proto, tc.dst, tc.ports, got, tc.want)
		}
	}
}
