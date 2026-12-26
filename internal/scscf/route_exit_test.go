package scscf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// lanWhy is why a request from outside the core does not go to a host of
// the core's networks that is not the core's.
const lanWhy = "Forbidden (a host of the core's networks that is not the core's)"

// newLANSCSCF is newExitSCSCF's S-CSCF on a host that is on 192.0.2.0/28
// as well (the core's LAN here, with an HSS at 192.0.2.2 that is no SIP
// node of the core), with 10.0.0.3 (a cluster peer's SIP address) and
// 10.0.0.4 (an address sip_guard.trusted lists) among the core's
// addresses. Private addresses are what this checks, and no documentation
// address is one.
func newLANSCSCF(t *testing.T) *SCSCF {
	t.Helper()
	s := newExitSCSCF(t)
	s.hostAddrs.setLookup(hostOf("198.51.100.140/25", "192.0.2.1/28"))
	s.Node.E.SetCore([]netip.Prefix{netip.MustParsePrefix("198.51.100.128/25"),
		netip.MustParsePrefix("10.0.0.3/32"), netip.MustParsePrefix("10.0.0.4/32")})
	return s
}

// exitWant is where dialogHop sends a request: refused with code (and why,
// when given), or pinned to dst, vetted or not (proxy.Target.Vetted).
type exitWant struct {
	code   int
	why    string
	dst    string
	vetted bool
}

// checkExit checks dialogHop's answer for a request, and that a request
// sent on keeps its Request-URI and Route as they were (loose routing).
func checkExit(t *testing.T, s *SCSCF, name string, m *sip.Message, popped []sip.Addr, leg *trackedLeg, w exitWant) {
	t.Helper()
	ruri, routes := m.RequestURI, slices.Clone(m.Values(sip.HdrRoute))
	tg, code, reason := s.dialogHop(context.Background(), m, m, popped, leg)
	dst := ""
	if tg.Dst != nil {
		dst = tg.Dst.Proto + " " + tg.Dst.Addr.String()
	}
	if code != w.code || w.why != "" && reason != w.why || dst != w.dst || tg.NextHop != "" || tg.Vetted != w.vetted {
		t.Errorf("%s: %d %q dst %q next hop %q vetted %v, want %d %q dst %q vetted %v",
			name, code, reason, dst, tg.NextHop, tg.Vetted, w.code, w.why, w.dst, w.vetted)
	}
	if m.RequestURI != ruri || !slices.Equal(m.Values(sip.HdrRoute), routes) {
		t.Errorf("%s: sent as %s with Route %q, want %s with %q", name, m.RequestURI, m.Values(sip.HdrRoute), ruri, routes)
	}
}

// routedRequest is a subsequent request of a dialog with these Routes left
// once this node's own entries are removed.
func routedRequest(method, ruri, src string, routes ...string) *sip.Message {
	m := hopRequest(method, ruri, "c", "t", src)
	for _, r := range routes {
		m.Add(sip.HdrRoute, r)
	}
	return m
}

// A subsequent request with a Route left once this node's entries are
// removed goes to the hop that Route names, which the request's sender
// wrote, a carrier as well: it is checked as a carrier's own request's
// Request-URI is (R7-TRUNK-EXITS). Never to an address no SIP server has,
// nor to loopback or this node's addresses but at its SIP listeners, but
// for exactly an application server's or a trunk's own endpoint; and from
// outside the core, the carrier's own, never to a host of the core's
// networks that is not the core's (R8-LAN-HOSTS). This node's SIP
// listeners, the core's other nodes and trusted addresses, application
// servers, carriers and the internet stay reachable, pinned, with the
// Route as it was, vetted for a configured server's endpoint only
// (R8-ROUTE-EXIT).
func TestRouteExit(t *testing.T) {
	s := newLANSCSCF(t)
	const core, carrier = "198.51.100.137:5060", "198.51.100.10:5060"
	type exit struct {
		what, route string
		w           exitWant
	}
	refused := []exit{
		{"to loopback", "<sip:127.0.0.1:5432;transport=tcp;lr>", exitWant{code: 403, why: "Forbidden (a loopback address)"}},
		{"to this node's other services", "<sip:198.51.100.140:22;transport=tcp;lr>",
			exitWant{code: 403, why: "Forbidden (this node's address outside its SIP listeners)"}},
		{"to the TAS's port over TCP", "<sip:198.51.100.140:7060;transport=tcp;lr>", exitWant{code: 403}},
		{"to a broadcast address", "<sip:198.51.100.255;lr>", exitWant{code: 403, why: noServerWhy}},
		{"to the LAN's broadcast address", "<sip:192.0.2.15;lr>", exitWant{code: 403, why: noServerWhy}},
		{"to loopback through NAT64", "<sip:[64:ff9b::7f00:1]:5432;lr>", exitWant{code: 403}},
		{"to a name that does not resolve", "<sip:gone.example;lr>", exitWant{code: 503}},
		{"to no SIP URI", "<tel:+442079460000>", exitWant{code: 416}},
		{"by a Route that does not parse", "<sip:192.0.2.80;lr", exitWant{code: 503}},
	}
	reached := []exit{
		{"to this node's TAS", "<sip:198.51.100.140:7060;lr>", exitWant{dst: "UDP 198.51.100.140:7060"}},
		{"to this node over TCP", "<sip:198.51.100.140:6060;transport=tcp;lr>", exitWant{dst: "TCP 198.51.100.140:6060"}},
		{"to another node of the core", "<sip:198.51.100.133:5060;lr>", exitWant{dst: "UDP 198.51.100.133:5060"}},
		{"to a cluster peer", "<sip:10.0.0.3:5060;lr>", exitWant{dst: "UDP 10.0.0.3:5060"}},
		{"to a cluster peer's other port", "<sip:10.0.0.3:5070;transport=tcp;lr>", exitWant{dst: "TCP 10.0.0.3:5070"}},
		{"to a trusted address", "<sip:10.0.0.4:5060;lr>", exitWant{dst: "UDP 10.0.0.4:5060"}},
		// alice (From) has an application server at this node's port 5096.
		{"to alice's application server", "<sip:198.51.100.140:5096;lr>", exitWant{dst: "UDP 198.51.100.140:5096", vetted: true}},
		{"to a carrier's own endpoint", "<sip:198.51.100.10;lr>", exitWant{dst: "UDP 198.51.100.10:5060", vetted: true}},
		{"to a carrier's other server", "<sip:203.0.113.5;lr>", exitWant{dst: "UDP 203.0.113.5:5060"}},
		{"to a server on the internet", "<sip:192.0.2.80:5070;lr>", exitWant{dst: "UDP 192.0.2.80:5070"}},
		{"to a name with loopback among its addresses", "<sip:mixed.example;lr>", exitWant{dst: "UDP 192.0.2.82:5060"}},
	}
	lan := []exit{
		{"to a host of the core's LAN", "<sip:192.0.2.2:5432;transport=tcp;lr>", exitWant{dst: "TCP 192.0.2.2:5432"}},
		{"to a private address", "<sip:10.0.0.2:3868;transport=tcp;lr>", exitWant{dst: "TCP 10.0.0.2:3868"}},
		{"to a shared address", "<sip:100.64.0.2:3868;transport=tcp;lr>", exitWant{dst: "TCP 100.64.0.2:3868"}},
		{"to a unique local address", "<sip:[fd00::2]:3868;transport=tcp;lr>", exitWant{dst: "TCP [fd00::2]:3868"}},
	}
	for _, from := range []struct {
		name, src, route string
		carrier          bool
	}{
		{"the carrier's own, across its trunk", carrier, ";trunk=a", true},
		{"the carrier's own, its call", carrier, ";term;ingress=a", true},
		{"the carrier's own, an earlier version's route", carrier, ";term;ingress", true},
		{"a trunk's carrier, across a trunk no longer configured", carrier, ";trunk=gone", true},
		{"outside the core, an application server's dialog", "192.0.2.99:5060", ";as", true},
		{"the core, towards a carrier", core, ";trunk=a", false},
		{"the core, a call it made", core, ";orig", false},
		{"the core, an application server's dialog", core, ";as", false},
	} {
		popped := hopRoute(t, from.route)
		for _, method := range []string{"INFO", "BYE", "ACK", "UPDATE"} {
			at := func(what string) string { return from.name + ", " + method + " " + what }
			for _, x := range refused {
				checkExit(t, s, at(x.what), routedRequest(method, "sip:far@192.0.2.80:5070", from.src, x.route), popped, nil, x.w)
			}
			for _, x := range reached {
				m := routedRequest(method, "sip:far@192.0.2.80:5070", from.src, x.route, "<sip:192.0.2.90;lr>")
				checkExit(t, s, at(x.what), m, popped, nil, x.w)
			}
			for _, x := range lan {
				w := x.w
				if from.carrier {
					w = exitWant{code: 403, why: lanWhy}
				}
				checkExit(t, s, at(x.what), routedRequest(method, "sip:far@192.0.2.80:5070", from.src, x.route), popped, nil, w)
			}
		}
	}
	// A carrier on an address of the core's LAN is the carrier's, and so is
	// a host its inbound addresses take in.
	cfg := config.Default()
	cfg.Routing.Trunks = append(slices.Clone(s.Cfg().Routing.Trunks),
		config.Trunk{ID: "lan", Enabled: true, Address: "10.0.0.9:5060", InboundIPs: []string{"10.0.1.0/24"}})
	s.SetConfig(cfg)
	popped := hopRoute(t, ";trunk=a")
	checkExit(t, s, "the carrier's own, to a carrier on a private address", routedRequest("INFO", "sip:x@192.0.2.80", carrier, "<sip:10.0.0.9;lr>"),
		popped, nil, exitWant{dst: "UDP 10.0.0.9:5060", vetted: true})
	checkExit(t, s, "the carrier's own, to a carrier's inbound range", routedRequest("INFO", "sip:x@192.0.2.80", carrier, "<sip:10.0.1.7;lr>"),
		popped, nil, exitWant{dst: "UDP 10.0.1.7:5060"})
	checkExit(t, s, "the carrier's own, to another private address", routedRequest("INFO", "sip:x@192.0.2.80", carrier, "<sip:10.0.2.7;lr>"),
		popped, nil, exitWant{code: 403, why: lanWhy})
}

// A strict router (a Route with no lr) takes the request as forwarding
// sends it there (RFC 3261 §16.6 step 6): its URI as the Request-URI, and
// the Request-URI as the last Route. The destination checked is that
// router's, and a request refused is left as it was (R8-ROUTE-EXIT).
func TestRouteExitStrictRouter(t *testing.T) {
	s := newLANSCSCF(t)
	const carrier = "198.51.100.10:5060"
	popped := hopRoute(t, ";trunk=a")
	m := routedRequest("INFO", "sip:far@192.0.2.80:5070", carrier, "<sip:198.51.100.133:5060>", "<sip:192.0.2.90;lr>")
	tg, code, reason := s.dialogHop(context.Background(), m, m, popped, nil)
	if code != 0 || tg.Dst == nil || tg.Dst.Addr.String() != "198.51.100.133:5060" || tg.Vetted {
		t.Fatalf("to a strict router in the core: %d %q %+v", code, reason, tg)
	}
	if want := []string{"<sip:192.0.2.90;lr>", "<sip:far@192.0.2.80:5070>"}; m.RequestURI != "sip:198.51.100.133:5060" || !slices.Equal(m.Values(sip.HdrRoute), want) {
		t.Fatalf("sent as %s with Route %q, want sip:198.51.100.133:5060 with %q", m.RequestURI, m.Values(sip.HdrRoute), want)
	}
	for _, route := range []string{"<sip:10.0.0.2:3868;transport=tcp>", "<sip:127.0.0.1:5432;transport=tcp>", "<sip:198.51.100.140:22;transport=tcp>"} {
		m := routedRequest("INFO", "sip:far@192.0.2.80:5070", carrier, route)
		if _, code, reason := s.dialogHop(context.Background(), m, m, popped, nil); code != 403 {
			t.Errorf("to a strict router at %s: %d %q, want 403", route, code, reason)
		}
		if m.RequestURI != "sip:far@192.0.2.80:5070" || !slices.Equal(m.Values(sip.HdrRoute), []string{route}) {
			t.Errorf("a refused request was changed: %s %q", m.RequestURI, m.Values(sip.HdrRoute))
		}
	}
}

// The carrier's own requests leave by their Request-URI (R7-TRUNK-EXITS),
// but from outside the core never to a host of the core's networks that
// is not the core's: a private, shared or unique local address, or one of
// a network this host is on (where the core's HSS, gateway and databases
// are), unless it is the core's (this node's SIP listeners, its cluster
// peers, trusted addresses), a carrier's or exactly an application
// server's endpoint. The core's requests across a trunk no longer
// configured go to the dialog's far end wherever it is (R8-LAN-HOSTS).
func TestCarrierLANExits(t *testing.T) {
	s := newLANSCSCF(t)
	const core, carrier = "198.51.100.137:5060", "198.51.100.10:5060"
	for _, route := range []string{";trunk=a", ";term;ingress=a", ";term;ingress", ";trunk=gone"} {
		popped := hopRoute(t, route)
		for _, method := range []string{"INFO", "BYE", "ACK"} {
			at := func(what string) string { return route + ", " + method + " " + what }
			req := func(ruri string) *sip.Message { return hopRequest(method, ruri, "c", "t", carrier) }
			// The last through NAT64, to the IPv4 address it leads to.
			for _, ruri := range []string{"sip:x@10.0.0.2:3868;transport=tcp", "sip:x@192.0.2.2:5432;transport=tcp",
				"sip:x@100.64.0.2:3868;transport=tcp", "sip:x@[fd00::2]:3868;transport=tcp", "sip:x@[64:ff9b::c000:202]:5432;transport=tcp"} {
				checkExit(t, s, at("to "+ruri), req(ruri), popped, nil, exitWant{code: 403, why: lanWhy})
			}
			for ruri, dst := range map[string]exitWant{
				"sip:as-dlg@198.51.100.140:7060":          {dst: "UDP 198.51.100.140:7060"},
				"sip:x@198.51.100.140:6060;transport=tcp": {dst: "TCP 198.51.100.140:6060"},
				"sip:x@198.51.100.133:7060":               {dst: "UDP 198.51.100.133:7060"},
				"sip:x@10.0.0.3:5060":                     {dst: "UDP 10.0.0.3:5060"},
				"sip:x@10.0.0.4:5060":                     {dst: "UDP 10.0.0.4:5060"},
				"sip:fs@198.51.100.140:5096":              {dst: "UDP 198.51.100.140:5096", vetted: true},
				"sip:+441@192.0.2.80:5070":                {dst: "UDP 192.0.2.80:5070"},
			} {
				checkExit(t, s, at("to "+ruri), req(ruri), popped, nil, dst)
			}
		}
	}
	// From the core, across a trunk no longer configured: the far end.
	checkExit(t, s, "the core's, to the far end on a private address", hopRequest("INFO", "sip:x@10.0.0.2:5060", "c", "t", core),
		hopRoute(t, ";trunk=gone"), nil, exitWant{dst: "UDP 10.0.0.2:5060"})
}

// This host's networks are those of its interface addresses with other
// hosts on them: not loopback or link-local, not an address alone, and
// none wider than a /16 of IPv4 or a /48 of IPv6 (R8-LAN-HOSTS).
func TestHostNetworks(t *testing.T) {
	lookup, fail := hostOf("198.51.100.140/25", "192.0.2.1/28", "203.0.113.9/32", "100.0.0.1/8", "2001:db8:1::1/64",
		"2001:db8::1/32", "fe80::1/64", "169.254.0.1/16"), false
	var h hostAddrs
	h.setLookup(func() ([]net.Addr, error) {
		if fail {
			return nil, errors.New("no netlink")
		}
		return lookup()
	})
	for a, want := range map[string]bool{
		"198.51.100.200": true, "198.51.100.12": false, "192.0.2.2": true, "192.0.2.16": false,
		"203.0.113.9": false, "203.0.113.10": false, "100.1.2.3": false,
		"2001:db8:1::99": true, "2001:db8:2::1": false, "fe80::2": false, "169.254.0.2": false, "127.0.0.2": false,
	} {
		if got := h.onLink(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s on a network of this host: %v, want %v", a, got, want)
		}
	}
	// A failed read keeps the networks known.
	fail = true
	expire(&h)
	if !h.onLink(netip.MustParseAddr("192.0.2.2")) {
		t.Error("a failed read forgot the networks known")
	}
}

// A carrier's request in a dialog this node set up comes through this
// node's own Record-Route on the carrier's side (;trunk=, ;ingress=): one
// whose route holds no entry of this node, a BYE too, is not relayed (481),
// whatever its Route or Request-URI says, from outside the core or from a
// carrier on an address of the core. From the core such a request is
// decided as before (R8-ROUTE-EXIT).
func TestUntrackedNoEntry(t *testing.T) {
	s := newHopSCSCF(t)
	cfg := config.Default()
	cfg.Routing.Trunks = append(slices.Clone(s.Cfg().Routing.Trunks),
		config.Trunk{ID: "beside", Enabled: true, Address: "198.51.100.137:5090", InboundIPs: []string{"198.51.100.137:5090"}})
	s.SetConfig(cfg)
	for _, tc := range []struct {
		name, method, src string
		popped            []sip.Addr
		want              bool
	}{
		{"a carrier's BYE", "BYE", "198.51.100.10:5060", nil, false},
		{"a carrier's INFO", "INFO", "198.51.100.10:5060", nil, false},
		{"a BYE from a carrier's inbound range", "BYE", "203.0.113.3:5060", nil, false},
		{"a BYE from a carrier beside the core", "BYE", "198.51.100.137:5090", nil, false},
		{"a BYE from outside", "BYE", "192.0.2.99:5060", nil, false},
		{"a carrier's BYE through this node", "BYE", "198.51.100.10:5060", hopRoute(t, ";trunk=a"), true},
		{"a BYE from a carrier beside the core, through this node", "BYE", "198.51.100.137:5090", hopRoute(t, ";term;ingress=beside"), true},
		{"a BYE from the core", "BYE", "198.51.100.137:5060", nil, true},
		{"a NOTIFY from the core", "NOTIFY", "198.51.100.137:5060", nil, true},
	} {
		m := hopRequest(tc.method, "sip:x@192.0.2.80", "a", "b", tc.src)
		m.Add(sip.HdrRoute, "<sip:192.0.2.80;lr>")
		r := &proxy.Request{In: m, PoppedRoutes: tc.popped}
		if got := s.untrackedDialog(r); got != tc.want {
			t.Errorf("%s: relayed %v, want %v", tc.name, got, tc.want)
		}
	}
}

// On the wire, in a lab (every listener on loopback): a carrier's BYE,
// INFO and ACK whose route holds no entry of this node reach nothing, the
// BYE and INFO answered 481; through this node's entry, the carrier's BYE
// and ACK go on to the hop the Route left names, with that Route, as loose
// routing has it (R8-ROUTE-EXIT).
func TestNoEntryOnWire(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{NoResponse: time.Second})
	s.hostAddrs.setLookup(loopbackOnly)
	inner, err := tm.Listen(transport.ListenerConfig{Name: "inner", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, s.Node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	s.Node.SetListeners([]*transport.Listener{inner})
	endpoint := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// The carrier is trunk a's, on a host it shares with the core.
	carrier, sink := endpoint(), endpoint()
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "a", Enabled: true, Address: carrier.LocalAddr().String(),
		InboundIPs: []string{carrier.LocalAddr().String()}}}
	s.SetConfig(cfg)
	ours := "<" + inner.URI("", true) + ";term;ingress=a>"
	beyond := "<sip:" + sink.LocalAddr().String() + ";lr>"
	cseq := 0
	send := func(method, callID string, routes ...string) {
		t.Helper()
		cseq++
		msg := fmt.Sprintf("%s sip:party@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:+441@test>;tag=a\r\nTo: <sip:b@test>;tag=b\r\n"+
			"Call-ID: %s\r\nCSeq: %d %s\r\nMax-Forwards: 70\r\n", method, sink.LocalAddr(), carrier.LocalAddr(), sip.NewBranch(), callID, cseq, method)
		for _, r := range routes {
			msg += "Route: " + r + "\r\n"
		}
		msg += "Content-Length: 0\r\n\r\n"
		if _, err := carrier.WriteToUDPAddrPort([]byte(msg), inner.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *net.UDPConn, callID string, request bool, wait time.Duration) (*sip.Message, netip.AddrPort) {
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(wait))
		for {
			size, peer, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return nil, peer
			}
			m, err := sip.Parse(buf[:size])
			if err != nil || m.CallID() != callID || m.IsRequest() != request || !request && m.StatusCode < 200 {
				continue
			}
			return m, peer
		}
	}
	refused := s.M.Sessions.With("scscf", "dialog", "target_refused")
	before := refused.Value()

	for _, method := range []string{"BYE", "INFO"} {
		callID := "no-entry-" + method
		send(method, callID, beyond)
		if r, _ := read(carrier, callID, false, 2*time.Second); r == nil || r.StatusCode != 481 {
			t.Errorf("%s with no entry of this node answered %v, want 481", method, r)
		}
		if m, _ := read(sink, callID, true, 300*time.Millisecond); m != nil {
			t.Errorf("%s with no entry of this node reached the hop its Route names", method)
		}
	}
	send("ACK", "no-entry-ACK", beyond)
	if m, _ := read(sink, "no-entry-ACK", true, 300*time.Millisecond); m != nil {
		t.Error("an ACK with no entry of this node reached the hop its Route names")
	}
	if refused.Value() != before {
		t.Errorf("%d requests counted as refused for where they go; those are not this node's dialogs'", refused.Value()-before)
	}

	// Through this node's entry: relayed, the Route left as it was.
	send("ACK", "through", ours, beyond)
	if m, _ := read(sink, "through", true, 2*time.Second); m == nil || m.Method != "ACK" || m.First(sip.HdrRoute) != beyond {
		t.Fatalf("the carrier's ACK through this node: %v", m)
	}
	send("BYE", "through", ours, beyond)
	m, peer := read(sink, "through", true, 2*time.Second)
	if m == nil || m.Method != "BYE" || m.First(sip.HdrRoute) != beyond {
		t.Fatalf("the carrier's BYE through this node: %v", m)
	}
	if _, err := sink.WriteToUDPAddrPort(sip.NewResponse(m, 200, "OK", "").Bytes(), peer); err != nil {
		t.Fatal(err)
	}
	if r, _ := read(carrier, "through", false, 2*time.Second); r == nil || r.StatusCode != 200 {
		t.Fatalf("the carrier's BYE through this node answered %v", r)
	}
}

// An application server on loopback, in a node that is no lab (its
// listener advertises another address), gets the requests of its dialogs
// that this node lets through, ACK and BYE among them: the S-CSCF pins
// them to exactly the server's own endpoint and vouches for it
// (proxy.Target.Vetted), as for the initial request (toAS), and the egress
// guard lets them go there. A loopback destination the request chose
// stays refused, by both (R8-AS-VETTED).
func TestASOnLoopbackOnWire(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{NoResponse: time.Second})
	s.hostAddrs.setLookup(loopbackOnly)
	inner, err := tm.Listen(transport.ListenerConfig{Name: "inner", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"),
		Advertise: "203.0.113.140", Workers: 1}, s.Node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	s.Node.SetListeners([]*transport.Listener{inner})
	endpoint := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// pcscf stands for the caller's side, as for the server and other for
	// another port on loopback.
	pcscf, as, other := endpoint(), endpoint(), endpoint()
	s.Reg = registrar.New()
	s.Reg.SetUnregistered("sip:alice@ims.example", "alice@ims.example", nil, &ifc.Subscription{Profiles: []ifc.ServiceProfile{{
		Identities: []ifc.PublicIdentity{{URI: "sip:alice@ims.example"}},
		IFCs:       []ifc.IFC{{Priority: 1, AS: ifc.AppServer{ServerName: "sip:" + as.LocalAddr().String()}}},
	}}})
	ours := "<sip:" + inner.LocalAddr().String() + ";lr;as>"
	cseq := 0
	send := func(method, callID, ruri string) {
		t.Helper()
		cseq++
		msg := fmt.Sprintf("%s %s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:alice@ims.example>;tag=a\r\nTo: <sip:as@ims.example>;tag=b\r\n"+
			"Call-ID: %s\r\nCSeq: %d %s\r\nMax-Forwards: 70\r\nRoute: %s\r\nContent-Length: 0\r\n\r\n",
			method, ruri, pcscf.LocalAddr(), sip.NewBranch(), callID, cseq, method, ours)
		if _, err := pcscf.WriteToUDPAddrPort([]byte(msg), inner.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	got := func(c *net.UDPConn, callID, method string, wait time.Duration) bool {
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(wait))
		for {
			size, _, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return false
			}
			// The server does not answer: its answer would go to the
			// address this node's Via advertises, which is no test's.
			if m, err := sip.Parse(buf[:size]); err == nil && m.CallID() == callID && m.Method == method {
				return true
			}
		}
	}
	server := "sip:as-dlg@" + as.LocalAddr().String()
	elsewhere := "sip:x@" + other.LocalAddr().String()
	// A dialog the server answered that this node does not track (asHop),
	// and one it tracks (the server's Contact is its callee's target).
	tracked := calls.Key("scscf", "as-tracked", legAS)
	s.Calls.Start(&calls.Call{Key: tracked, CallID: "as-tracked", Function: "scscf", Leg: legAS, FromTag: "a"})
	s.Calls.Answer(tracked, "b")
	s.notePeer(tracked, peerCaller, true, true, "sip:ue@"+pcscf.LocalAddr().String())
	s.notePeer(tracked, peerCallee+"b", true, false, server)
	for _, callID := range []string{"as-untracked", "as-tracked"} {
		for _, method := range []string{"ACK", "BYE"} {
			send(method, callID, server)
			if !got(as, callID, method, 2*time.Second) {
				t.Errorf("%s: the server on loopback did not get the %s", callID, method)
			}
		}
		send("INFO", callID, elsewhere)
		if got(other, callID, "INFO", 500*time.Millisecond) {
			t.Errorf("%s: an INFO to another port on loopback was sent there", callID)
		}
	}
}
