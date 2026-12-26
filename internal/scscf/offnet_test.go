package scscf

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// A request routed by DNS goes to the host its sender named only when that
// is not a carrier (or no unicast address at all, or loopback where this
// node has no SIP listener: TestOffnetHopThisHost); the destination
// checked is the one it is sent to (SCSCF-05).
func TestOffnetHop(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")})
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "a", Address: "198.51.100.10:5060"},
		{ID: "b", Address: "sip:sbc.carrier.example;transport=tcp", InboundIPs: []string{"203.0.113.0/28", "192.0.2.50:5070"}},
		{ID: "c", Address: "[2001:db8::10]:5060"},
	}
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(cfg, slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{})
	// A host with loopback addresses only, whatever host runs the test
	// (R6-TEST-STUBS).
	s.hostAddrs.setLookup(loopbackOnly)
	// Trunk b's name, and another name for its address, which is not among
	// its inbound ones.
	eng.Res.SetHosts([]proxy.HostEntry{
		{Host: "sbc.carrier.example", Addresses: []string{"192.0.2.40"}},
		{Host: "alias.example", Addresses: []string{"192.0.2.40"}},
	})
	s.refreshTrunkEnds(context.Background())
	for ruri, want := range map[string]int{
		"sip:alice@198.51.100.77":          0,
		"sip:alice@198.51.100.77:5080":     0,
		"sip:alice@[2001:db8::77]":         0,
		"sip:alice@192.0.2.50:5080":        0,
		"sip:alice@198.51.100.10":          403, // trunk a
		"sip:+441@198.51.100.10:5099":      403,
		"sip:alice@SBC.carrier.example":    403, // trunk b by name
		"sip:alice@203.0.113.9":            403, // trunk b inbound
		"sip:alice@192.0.2.50:5070":        403,
		"sip:alice@[2001:db8::10]":         403, // trunk c
		"sip:alice@127.0.0.1:5060":         403, // loopback, where this node has no SIP listener
		"sip:alice@[::1]":                  403,
		"sip:alice@169.254.1.1":            403,
		"sip:alice@0.0.0.0":                403,
		"sip:alice@224.0.0.1":              403,
		"sip:alice@10.20.0.5":              0, // a server of the network
		"sip:alice@[::ffff:10.20.0.5]":     0,
		"sip:alice@[::ffff:198.51.100.10]": 403,
		// Trunk b by the address its name resolves to, at any port, or by
		// another name for that address (R6-NAME-TRUNKS).
		"sip:alice@192.0.2.40":           403,
		"sip:+441@192.0.2.40:5099":       403,
		"sip:alice@alias.example":        403,
		"sip:alice@Alias.Example.:5070":  403,
		"sip:alice@SBC.Carrier.Example.": 403,
		"sip:alice@192.0.2.41":           0,
	} {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: ruri}
		dsts, code, reason := s.offnetHop(context.Background(), m)
		if code != want {
			t.Errorf("%s: %d %q, want %d", ruri, code, reason, want)
			continue
		}
		if want == 0 {
			u := sip.MustURI(ruri)
			if ip, _ := u.IP(); len(dsts) == 0 || dsts[0].Addr.Addr() != ip.Unmap() {
				t.Errorf("%s: pinned to %v", ruri, dsts)
			}
		}
	}
	// The next hop is the topmost Route when the request has one.
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:alice@198.51.100.77",
		Headers: []sip.Header{{Name: sip.HdrRoute, Value: "<sip:203.0.113.2;lr>"}}}
	if _, code, _ := s.offnetHop(context.Background(), m); code != 403 {
		t.Errorf("Route to a carrier: %d", code)
	}
}

// sideFunction stands in for another function of this node (the P-CSCF,
// an application server), whose listeners share the S-CSCF's engine.
type sideFunction struct {
	proxy.Function
	name string
}

func (f sideFunction) Name() string { return f.name }

// listenerAt is a listener as the engine knows it, never opened.
func listenerAt(proto, addr, advertise string) *transport.Listener {
	return &transport.Listener{Cfg: transport.ListenerConfig{Proto: proto, Addr: netip.MustParseAddrPort(addr), Advertise: advertise}}
}

// newHostSCSCF is newHopSCSCF's S-CSCF, with these listeners for the
// functions of its node ("scscf" its own).
func newHostSCSCF(t *testing.T, listeners map[string][]*transport.Listener) *SCSCF {
	t.Helper()
	s := newHopSCSCF(t)
	for fn, ls := range listeners {
		n := s.Node
		if fn != "scscf" {
			n = s.Node.E.NewNode(sideFunction{name: fn}, proxy.NodeConfig{})
		}
		n.SetListeners(ls)
	}
	return s
}

// checkOffnet checks where offnetHop lets requests to these Request-URIs
// go: refused with the code given, or pinned to the URI's address.
func checkOffnet(t *testing.T, name string, s *SCSCF, cases map[string]int) {
	t.Helper()
	for ruri, want := range cases {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: ruri}
		dsts, code, reason := s.offnetHop(context.Background(), m)
		if code != want {
			t.Errorf("%s: %s: %d %q, want %d", name, ruri, code, reason, want)
			continue
		}
		if want == 0 {
			u := sip.MustURI(ruri)
			ip, _ := u.IP()
			if len(dsts) == 0 || dsts[0].Addr != netip.AddrPortFrom(ip.Unmap(), uint16(u.PortOrDefault())) {
				t.Errorf("%s: %s: pinned to %v", name, ruri, dsts)
			}
		}
	}
}

// A request routed by DNS (in a dialog this node does not track, or an
// originating one to another domain's SIP URI) is relayed traffic: it
// never goes to loopback, nor to an address of this node but where one of
// its SIP listeners is, since the host's other services listen there (a
// database, Diameter, HTTP, SSH). This node's own SIP services stay
// reachable, as do the other nodes of the core and the outside
// (R5-LOOPBACK).
func TestOffnetHopThisHost(t *testing.T) {
	node := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", ""), listenerAt("TCP", "198.51.100.140:6060", "")},
		"tas":   {listenerAt("UDP", "198.51.100.140:7060", "")},
		"pcscf": {listenerAt("UDP", "198.51.100.140:5060", ""), listenerAt("UDP", "[2001:db8::140]:5060", ""),
			listenerAt("UDP", "198.51.100.142:5062", "203.0.113.140")},
	})
	checkOffnet(t, "listeners on the node's addresses", node, map[string]int{
		// Loopback, where this node has no SIP listener.
		"sip:x@127.0.0.1:5432":                403,
		"sip:x@127.0.0.1:3868;transport=tcp":  403,
		"sip:x@[::1]:5060":                    403,
		"sip:x@[::ffff:127.0.0.1]:5060":       403,
		"sip:x@127.0.0.2:6060":                403,
		"sip:x@[0:0:0:0:0:ffff:7f00:1]:15066": 403,
		// This node's addresses, bound or advertised, outside its SIP
		// listeners.
		"sip:x@198.51.100.140:22":                 403,
		"sip:x@198.51.100.140:5432;transport=tcp": 403,
		"sip:x@[::ffff:198.51.100.140]:22":        403,
		"sip:x@[2001:db8::140]:22":                403,
		"sip:x@198.51.100.142":                    403,
		"sip:x@203.0.113.140:22":                  403,
		// No SIP server's: zoned (a zone gets past comparisons of
		// addresses, and "::" with one connects on loopback), broadcast
		// and reserved IPv4 addresses.
		"sip:x@[::%25lo]:5432;transport=tcp": 403,
		"sip:x@[::%25a]:5432;transport=tcp":  403,
		"sip:x@[2001:db8::140%25eth0]:22":    403,
		"sip:x@[2001:db8::140%25eth0]:5060":  403,
		"sip:x@[2001:db8::80%25eth0]:5070":   403,
		"sip:x@255.255.255.255:500":          403,
		"sip:x@[::ffff:255.255.255.255]:500": 403,
		"sip:x@240.0.0.1:5060":               403,
		"sip:x@0.1.2.3":                      403,
		// Its SIP listeners, bound or advertised.
		"sip:scscf@198.51.100.140:6060":               0,
		"sip:scscf@198.51.100.140:6060;transport=tcp": 0,
		"sip:tas@198.51.100.140:7060":                 0,
		"sip:ue@198.51.100.140":                       0,
		"sip:ue@[2001:db8::140]":                      0,
		"sip:ue@198.51.100.142:5062":                  0,
		"sip:ue@203.0.113.140:5062":                   0,
		// Another node of the core, and the outside.
		"sip:scscf@198.51.100.150:6060": 0,
		"sip:srv@192.0.2.80:5070":       0,
		"sip:srv@[2001:db8::80]":        0,
	})

	// A lab, or the tests: every listener on loopback, so every party is
	// on this host already.
	lab := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "127.0.0.1:6060", "")},
		"pcscf": {listenerAt("UDP", "127.0.0.1:5060", ""), listenerAt("TCP", "[::1]:5060", "")},
	})
	checkOffnet(t, "every listener on loopback", lab, map[string]int{
		"sip:srv@127.0.0.1:5080":  0,
		"sip:srv@127.0.0.2:5070":  0,
		"sip:srv@[::1]:5090":      0,
		"sip:scscf@127.0.0.1":     0,
		"sip:srv@192.0.2.80:5070": 0,
		"sip:x@198.51.100.10":     403, // a carrier still is not
	})

	// One node (docs/INSTALL.md): the core's listeners on loopback, the
	// P-CSCF's on the node's address, where handsets reach it.
	single := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "127.0.0.1:6060", "")},
		"icscf": {listenerAt("UDP", "127.0.0.1:4060", "")},
		"pcscf": {listenerAt("UDP", "198.51.100.140:5060", "")},
	})
	checkOffnet(t, "the core on loopback, the P-CSCF outside", single, map[string]int{
		"sip:scscf@127.0.0.1:6060": 0,
		"sip:icscf@127.0.0.1:4060": 0,
		"sip:ue@198.51.100.140":    0,
		"sip:x@127.0.0.1:5432":     403,
		"sip:x@127.0.0.2:6060":     403,
		"sip:x@[::1]:6060":         403,
		"sip:x@198.51.100.140:22":  403,
	})

	// Listeners on loopback that the outside reaches through a forward
	// (they advertise another address) are no lab's.
	forwarded := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "127.0.0.1:6060", "")},
		"pcscf": {listenerAt("UDP", "127.0.0.1:5060", "203.0.113.140")},
	})
	checkOffnet(t, "loopback listeners reached through a forward", forwarded, map[string]int{
		"sip:ue@127.0.0.1":        0,
		"sip:ue@203.0.113.140":    0,
		"sip:x@127.0.0.1:5432":    403,
		"sip:x@203.0.113.140:22":  403,
		"sip:srv@192.0.2.80:5070": 0,
	})

	// A listener bound to an unspecified address takes requests at every
	// address of this host of its family (of both for "::"), and every
	// address of this host is this node's.
	ifaces := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("198.51.100.161"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::161"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	wild := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "127.0.0.1:6060", "")},
		"pcscf": {listenerAt("UDP", "0.0.0.0:5060", "198.51.100.160")},
	})
	wild.hostAddrs.setLookup(ifaces)
	checkOffnet(t, "a listener bound to every IPv4 address", wild, map[string]int{
		"sip:ue@127.0.0.1":              0,
		"sip:ue@127.0.0.9":              0,
		"sip:ue@198.51.100.161":         0,
		"sip:ue@198.51.100.160":         0,
		"sip:scscf@127.0.0.1:6060":      0,
		"sip:scscf@198.51.100.150:6060": 0,
		"sip:srv@192.0.2.80:5070":       0,
		"sip:x@127.0.0.1:5432":          403,
		"sip:x@[::1]:5060":              403,
		"sip:x@198.51.100.161:22":       403,
		"sip:x@198.51.100.160:22":       403,
		"sip:x@[2001:db8::161]:5060":    403,
	})
	dual := newHostSCSCF(t, map[string][]*transport.Listener{
		"pcscf": {listenerAt("UDP", "[::]:5060", "")},
	})
	dual.hostAddrs.setLookup(ifaces)
	checkOffnet(t, "a listener bound to every address", dual, map[string]int{
		"sip:ue@[::1]":                0,
		"sip:ue@127.0.0.1":            0,
		"sip:ue@[2001:db8::161]":      0,
		"sip:ue@198.51.100.161":       0,
		"sip:srv@[2001:db8::80]:5070": 0,
		"sip:x@[::1]:22":              403,
		"sip:x@127.0.0.1:22":          403,
		"sip:x@[2001:db8::161]:22":    403,
		"sip:x@198.51.100.161:3868":   403,
	})

	// Every address of this host is this node's, where no listener is
	// bound too (a tunnel's, another network's): the host's services bound
	// to every address listen there. A request to the broadcast address of
	// one of its networks would reach every host of the link, this one too.
	tunnel := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", "")},
	})
	tunnel.hostAddrs.setLookup(func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("198.51.100.140"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("192.0.2.201").To4(), Mask: net.CIDRMask(30, 32)},
			&net.IPNet{IP: net.ParseIP("192.0.2.120"), Mask: net.CIDRMask(31, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8:1::7"), Mask: net.CIDRMask(64, 128)},
		}, nil
	})
	checkOffnet(t, "this host's other addresses", tunnel, map[string]int{
		"sip:x@192.0.2.201:22":                    403,
		"sip:x@192.0.2.201":                       403,
		"sip:x@[::ffff:192.0.2.201]:80":           403,
		"sip:x@192.0.2.120:443;transport=tcp":     403,
		"sip:x@[2001:db8:1::7]:443;transport=tcp": 403,
		"sip:x@198.51.100.255:500":                403, // the /24's broadcast address
		"sip:x@192.0.2.203:51832":                 403, // the /30's
		"sip:scscf@198.51.100.140:6060":           0,
		"sip:srv@192.0.2.202:5060":                0, // the tunnel's far end
		"sip:srv@192.0.2.121:5060":                0, // a /31 has no broadcast address
		"sip:srv@198.51.100.254:5060":             0,
		"sip:srv@[2001:db8:1::8]:5060":            0,
	})

	// A zone gets a request to a carrier past no check (R5 P1).
	v6 := newHostSCSCF(t, nil)
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "v6", Enabled: true, Address: "[2001:db8::10]:5060"}}
	v6.SetConfig(cfg)
	checkOffnet(t, "an IPv6 carrier", v6, map[string]int{
		"sip:x@[2001:db8::10]":        403,
		"sip:x@[2001:db8::10%25x]":    403,
		"sip:x@[2001:db8::10%25eth0]": 403,
		"sip:srv@[2001:db8::11]":      0,
	})
}

// This host's addresses are read again once known for ten seconds, and a
// failed read keeps those known.
func TestHostAddrs(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.161")
	reads, fail := 0, false
	h := &hostAddrs{}
	h.setLookup(func() ([]net.Addr, error) {
		reads++
		if fail {
			return nil, errors.New("no netlink")
		}
		return []net.Addr{&net.IPNet{IP: net.ParseIP("::ffff:198.51.100.161"), Mask: net.CIDRMask(120, 128)}}, nil
	})
	if !h.has(addr) || h.has(netip.MustParseAddr("198.51.100.162")) || reads != 1 {
		t.Fatalf("first read: %d reads", reads)
	}
	// The last address of the /24 is its broadcast address, and so is its
	// first to Linux before 5.14 (R6-NETADDR).
	if !h.broadcast(netip.MustParseAddr("198.51.100.255")) || !h.broadcast(netip.MustParseAddr("198.51.100.0")) || h.broadcast(addr) || reads != 1 {
		t.Fatalf("broadcast addresses: %d reads", reads)
	}
	fail = true
	if !h.has(addr) || reads != 1 {
		t.Fatalf("read again within ten seconds: %d reads", reads)
	}
	expire(h)
	if !h.has(addr) || reads != 2 {
		t.Fatalf("a failed read forgot the addresses known: %d reads", reads)
	}
	failing := &hostAddrs{lookup: func() ([]net.Addr, error) { return nil, errors.New("no netlink") }}
	if failing.has(addr) {
		t.Fatal("an address known from no read")
	}
}

// expire makes the addresses known ten seconds old.
func expire(h *hostAddrs) {
	cur := h.cur.Load()
	h.cur.Store(&addrSnapshot{set: cur.set, bcast: cur.bcast, nets: cur.nets})
}

// loopbackOnly is a host with no address but loopback.
func loopbackOnly() ([]net.Addr, error) {
	return []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
	}, nil
}

func TestGlobalNumber(t *testing.T) {
	nums := routing.Numbers{CountryCode: "44", NationalPrefix: "0", InternationalPrefix: "00"}
	for user, want := range map[string]string{
		"+449012345678":      "449012345678",
		"+44-90-1234-5678":   "449012345678",
		"+449012345678;npdi": "449012345678",
		"09012345678":        "",
		"00449012345678":     "",
		"alice":              "",
		"+44*21#":            "",
		"+":                  "",
	} {
		u := sip.URI{Scheme: "sip", User: user, Host: "other.example"}
		if got := globalNumber(&u, nums); got != want {
			t.Errorf("%s: %q, want %q", user, got, want)
		}
	}
}

// Number portability data in a Request-URI the originating user wrote is
// dropped, in either form a number takes (SCSCF-08).
func TestDropPortability(t *testing.T) {
	for in, want := range map[string]string{
		"tel:+442079460000;npdi;rn=+449012345678":                      "tel:+442079460000",
		"tel:+442079460000;phone-context=+44;npdi":                     "tel:+442079460000;phone-context=+44",
		"sip:+442079460000;npdi;rn=+449012345678@ims.test;user=phone":  "sip:+442079460000@ims.test;user=phone",
		"sip:+442079460000;rn=+449012345678;cpc=x@ims.test;user=phone": "sip:+442079460000;cpc=x@ims.test;user=phone",
		"tel:+442079460000":  "tel:+442079460000",
		"sip:alice@ims.test": "sip:alice@ims.test",
	} {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: in}
		dropPortability(m)
		if m.RequestURI != want {
			t.Errorf("%s: %s, want %s", in, m.RequestURI, want)
		}
	}
}

// The registration state a network node watches leaves out what names the
// device: its instance (an IMEI) and its GRUUs (SCSCF-03).
func TestRegInfoForWatchers(t *testing.T) {
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.Default(), nil, events.NewBus(1), nil)}
	inst := "<urn:gsma:imei:35693803-000000-1>"
	rec := &registrar.Record{IMPU: "sip:alice@ims.test", IMPI: "alice@ims.test", State: "registered", Implicit: []string{"sip:alice@ims.test"},
		Contacts: []*registrar.Contact{{URI: "sip:alice@10.45.0.7:5060", Instance: inst, Params: `;+sip.instance="` + inst + `";reg-id=1`,
			TempGRUU: "abc123", Expires: time.Now().Add(time.Hour), Since: time.Now()}}}
	full := string(s.reginfoDoc(rec, 0, false, "", true))
	part := string(s.reginfoDoc(rec, 0, false, "", false))
	if !strings.Contains(full, "imei") || !strings.Contains(full, "temp-gruu") {
		t.Fatalf("the user's own view lost its GRUUs:\n%s", full)
	}
	if strings.Contains(part, "imei") || strings.Contains(part, "gruu") || !strings.Contains(part, "sip:alice@10.45.0.7:5060") {
		t.Fatalf("a network node's view:\n%s", part)
	}
	for w, want := range map[string][2]bool{
		"sip:alice@ims.test": {true, true},
		"sip:127.0.0.1":      {true, false},
		"sip:pcscf.ims.test": {true, false},
		"sip:bob@ims.test":   {false, false},
		"tel:+447700900102":  {false, false},
		"":                   {false, false},
	} {
		if allowed, full := watcherOf(rec, w); allowed != want[0] || full != want[1] {
			t.Errorf("%q: %v %v, want %v", w, allowed, full, want)
		}
	}
}
