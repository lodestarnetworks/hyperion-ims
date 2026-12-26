package hostaddr

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func lookupOf(t *testing.T, cidrs ...string) func() ([]net.Addr, error) {
	t.Helper()
	var addrs []net.Addr
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	return func() ([]net.Addr, error) { return addrs, nil }
}

// The host's addresses, and the broadcast and network addresses of its
// IPv4 networks of /30 or wider, as Linux takes them.
func TestHost(t *testing.T) {
	var h Host
	h.SetLookup(lookupOf(t, "192.0.2.10/24", "198.51.100.5/30", "203.0.113.7/31", "203.0.113.9/32", "2001:db8::10/64", "127.0.0.1/8"))
	for a, want := range map[string]bool{"192.0.2.10": true, "::ffff:192.0.2.10": true, "2001:db8::10": true, "192.0.2.11": false, "127.0.0.1": true} {
		if got := h.Has(netip.MustParseAddr(a)); got != want {
			t.Errorf("Has(%s) = %v", a, got)
		}
	}
	for a, want := range map[string]bool{
		"192.0.2.255": true, "192.0.2.0": true, "192.0.2.254": false,
		"198.51.100.7": true, "198.51.100.4": true, "198.51.100.6": false,
		"203.0.113.7": false, "203.0.113.6": false, "203.0.113.9": false, // /31 and /32 have none
		"127.255.255.255": true, "127.0.0.0": true,
	} {
		if got := h.Broadcast(netip.MustParseAddr(a)); got != want {
			t.Errorf("Broadcast(%s) = %v", a, got)
		}
	}
	// An IPv4 address in its IPv6 form, as some systems give them.
	h.SetLookup(func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(120, 128)}}, nil
	})
	if !h.Broadcast(netip.MustParseAddr("192.0.2.255")) || !h.Has(netip.MustParseAddr("192.0.2.10")) {
		t.Error("an IPv4 network in IPv6 form was not read")
	}
	// A failed read keeps what was known.
	h.cur.Load().until = h.cur.Load().until.AddDate(-1, 0, 0)
	h.lookup.Store(ptr(func() ([]net.Addr, error) { return nil, errors.New("netlink") }))
	if !h.Has(netip.MustParseAddr("192.0.2.10")) {
		t.Error("a failed read forgot the addresses")
	}
	// The zero value reads the real interfaces: loopback is among them.
	var actual Host
	if !actual.Has(netip.MustParseAddr("127.0.0.1")) {
		t.Error("the host's own loopback address is not one of its addresses")
	}
}

func ptr[T any](v T) *T { return &v }

// Addresses no SIP server has, however they are written.
func TestNoServer(t *testing.T) {
	var h Host
	h.SetLookup(lookupOf(t, "192.0.2.10/24"))
	for a, want := range map[string]bool{
		"0.0.0.0": true, "::": true, "0.1.2.3": true, "240.0.0.1": true, "255.255.255.255": true,
		"224.0.0.251": true, "ff02::fb": true, "169.254.169.254": true, "fe80::1": true, "fe80::1%eth0": true,
		"2001:db8::1%eth0": true, "::ffff:192.0.2.1%eth0": true,
		"192.0.2.255": true, "192.0.2.0": true, "::ffff:192.0.2.255": true,
		"::127.0.0.1": true, "::ffff:0:7f00:1": true, "64:ff9b:1::1": true,
		"64:ff9b::7f00:1": true, "64:ff9b::a00:1": true, "64:ff9b::6440:1": true, "64:ff9b::c000:2ff": true,
		"2002:7f00:1::1": true, "2002:c0a8:101::1": true,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "10.0.0.1": false, "192.0.2.1": false,
		"203.0.113.1": false, "2001:db8::1": false, "64:ff9b::cb00:7101": false, "2002:cb00:7101::1": false,
	} {
		if got := h.NoServer(netip.MustParseAddr(a)); got != want {
			t.Errorf("NoServer(%s) = %v, want %v", a, got, want)
		}
	}
	var none *Host
	if none.NoServer(netip.MustParseAddr("192.0.2.255")) || !none.NoServer(netip.MustParseAddr("0.0.0.0")) {
		t.Error("a nil Host is not a host without broadcast addresses")
	}
	if !h.NoServer(netip.Addr{}) {
		t.Error("the zero address is a server's")
	}
}

func TestListens(t *testing.T) {
	for _, tc := range []struct {
		listener, target string
		want             bool
	}{
		{"UDP", "UDP", true}, {"UDP", "", true}, {"udp", "udp", true}, {"TCP", "UDP", false},
		{"TCP", "TCP", true}, {"TLS", "TCP", true}, {"WS", "TCP", true}, {"UDP", "TCP", false},
		{"TLS", "TLS", true}, {"TCP", "TLS", false}, {"WSS", "WS", false},
	} {
		if got := Listens(tc.listener, tc.target); got != tc.want {
			t.Errorf("Listens(%s, %s) = %v", tc.listener, tc.target, got)
		}
	}
}
