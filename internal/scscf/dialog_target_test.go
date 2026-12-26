package scscf

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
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

// hopHosts are newHopSCSCF's hosts table: trunk b's name, at an address
// that is not among its inbound ones.
var hopHosts = []proxy.HostEntry{{Host: "sbc.carrier.example", Addresses: []string{"192.0.2.40"}}}

// newHopSCSCF is an S-CSCF with two carriers (trunk a by address, trunk
// b by name with inbound addresses) and the core at 198.51.100.128/25, on
// a host with loopback addresses only whatever host runs the test (tests
// that mean to see other addresses give them: R6-TEST-STUBS).
func newHopSCSCF(t *testing.T) *SCSCF {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")})
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "a", Enabled: true, Address: "198.51.100.10:5060"},
		{ID: "b", Enabled: true, Address: "sip:sbc.carrier.example;transport=tcp", InboundIPs: []string{"203.0.113.0/28", "192.0.2.50:5070"}},
		{ID: "c", Enabled: true, Address: "198.51.100.30:5060", AnchorMedia: true},
	}
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(cfg, slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{})
	s.hostAddrs.setLookup(loopbackOnly)
	eng.Res.SetHosts(hopHosts)
	// Trunk b's name, looked up as watchTrunkEnds does.
	s.refreshTrunkEnds(context.Background())
	return s
}

func hopRequest(method, ruri, fromTag, toTag, src string) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri, Headers: []sip.Header{
		{Name: sip.HdrFrom, Value: "<sip:alice@ims.example>;tag=" + fromTag},
		{Name: sip.HdrTo, Value: "<sip:bob@other.example>;tag=" + toTag},
		{Name: sip.HdrCallID, Value: "hop-call"},
		{Name: sip.HdrCSeq, Value: "2 " + method},
	}}
	if src != "" {
		m.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src)}
	}
	return m
}

func hopRoute(t *testing.T, params string) []sip.Addr {
	t.Helper()
	a, err := sip.ParseAddr("<sip:192.0.2.1:6060;lr" + params + ">")
	if err != nil {
		t.Fatal(err)
	}
	return []sip.Addr{a}
}

// A subsequent request with no Route left goes across a trunk only to a
// carrier (else to the trunk's address), on a tracked call leg only to a
// remote target a party gave, and otherwise never to a carrier or an
// address no SIP server has (PCSCF-R2).
func TestDialogHop(t *testing.T) {
	s := newHopSCSCF(t)
	const core = "198.51.100.137:5060"
	type want struct {
		code    int
		nextHop string // "" when the Request-URI decides
		dst     string // the pinned destination, if any
	}
	check := func(name string, m *sip.Message, popped []sip.Addr, leg *trackedLeg, w want) {
		t.Helper()
		tg, code, reason := s.dialogHop(context.Background(), m, m, popped, leg)
		dst := ""
		if tg.Dst != nil {
			dst = tg.Dst.Addr.String()
		}
		if code != w.code || tg.NextHop != w.nextHop || dst != w.dst {
			t.Errorf("%s: %d %q next hop %q dst %q, want %d next hop %q dst %q", name, code, reason, tg.NextHop, dst, w.code, w.nextHop, w.dst)
		}
	}

	// Across a trunk.
	trunkA, ingressB := hopRoute(t, ";trunk=a"), hopRoute(t, ";term;ingress=b")
	check("carrier's own target", hopRequest("INFO", "sip:carrier@198.51.100.10:5060", "x", "y", core), trunkA, nil, want{dst: "198.51.100.10:5060"})
	check("rewritten target", hopRequest("INFO", "sip:probe@192.0.2.99:5060", "x", "y", core), trunkA, nil, want{nextHop: "sip:198.51.100.10:5060"})
	check("rewritten BYE", hopRequest("BYE", "sip:probe@192.0.2.99", "x", "y", core), trunkA, nil, want{nextHop: "sip:198.51.100.10:5060"})
	check("carrier by inbound range", hopRequest("UPDATE", "sip:x@203.0.113.5", "x", "y", core), ingressB, nil, want{dst: "203.0.113.5:5060"})
	check("carrier by name", hopRequest("UPDATE", "sip:x@SBC.carrier.example;transport=tcp", "x", "y", core), ingressB, nil, want{dst: "192.0.2.40:5060"})
	// A name means what DNS takes it for: a trailing dot only says it is
	// fully qualified (R5-DOT).
	check("carrier by its fully qualified name", hopRequest("UPDATE", "sip:x@sbc.Carrier.example.;transport=tcp", "x", "y", core), ingressB, nil, want{dst: "192.0.2.40:5060"})
	check("carrier by address and port", hopRequest("UPDATE", "sip:x@192.0.2.50:5070", "x", "y", core), ingressB, nil, want{dst: "192.0.2.50:5070"})
	check("another port of that host", hopRequest("UPDATE", "sip:x@192.0.2.50:5080", "x", "y", core), ingressB, nil,
		want{nextHop: "sip:sbc.carrier.example;transport=tcp"})
	check("another server of the carriers", hopRequest("UPDATE", "sip:x@203.0.113.5", "x", "y", core), trunkA, nil, want{dst: "203.0.113.5:5060"})
	// The carrier's own requests, and requests across a trunk no longer
	// configured, go by their Request-URI, pinned (R7-TRUNK-EXITS).
	check("the carrier towards the core", hopRequest("INFO", "sip:tas@198.51.100.133:7060", "y", "x", "198.51.100.10:5060"), trunkA, nil, want{dst: "198.51.100.133:7060"})
	check("a trunk no longer configured", hopRequest("INFO", "sip:probe@192.0.2.99", "x", "y", core), hopRoute(t, ";trunk=gone"), nil, want{dst: "192.0.2.99:5060"})
	// A Route left goes where it names, checked and pinned (R8-ROUTE-EXIT).
	routed := hopRequest("INFO", "sip:probe@192.0.2.99", "x", "y", core)
	routed.Add(sip.HdrRoute, "<sip:198.51.100.7;lr>")
	check("a Route left", routed, trunkA, nil, want{dst: "198.51.100.7:5060"})
	// A call to the carrier this node tracks: the target the carrier gave
	// is the carrier's, whatever its address.
	s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts), proxy.HostEntry{Host: "media7.carrier.example", Addresses: []string{"192.0.2.44"}}))
	toCarrier := calls.Key("scscf", "trunk-call", "orig")
	s.Calls.Start(&calls.Call{Key: toCarrier, CallID: "trunk-call", Function: "scscf", Leg: "orig", FromTag: "x", Trunk: "a"})
	s.notePeer(toCarrier, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(toCarrier, peerCallee+"y", true, false, "sip:+442079460000@media7.carrier.example")
	trunkLeg := &trackedLeg{key: toCarrier, fromTag: "x"}
	check("the target the carrier gave", hopRequest("INFO", "sip:+442079460000@media7.carrier.example", "x", "y", core), trunkA, trunkLeg, want{dst: "192.0.2.44:5060"})
	check("another target in that dialog", hopRequest("INFO", "sip:probe@192.0.2.99", "x", "y", core), trunkA, trunkLeg,
		want{nextHop: "sip:198.51.100.10:5060"})
	// The caller is reached through its P-CSCF, by Route (PCSCF-R2-SWAP).
	check("the caller's contact, tags swapped", hopRequest("INFO", "sip:ue@203.0.113.200:5060", "y", "x", core), trunkA, trunkLeg,
		want{code: 403})
	// A carrier's call from an earlier version's route: the leg knows the trunk.
	inbound := calls.Key("scscf", "hop-call", "inbound")
	s.Calls.Start(&calls.Call{Key: inbound, CallID: "hop-call", Function: "scscf", Leg: "inbound", FromTag: "y", Trunk: "a"})
	check("unnamed ingress, tracked", hopRequest("INFO", "sip:probe@192.0.2.99", "x", "y", core), hopRoute(t, ";term;ingress"),
		&trackedLeg{key: inbound, fromTag: "y"}, want{nextHop: "sip:198.51.100.10:5060"})
	check("unnamed ingress, untracked", hopRequest("INFO", "sip:probe@192.0.2.99", "x", "y", core), hopRoute(t, ";term;ingress"), nil, want{dst: "192.0.2.99:5060"})

	// A tracked call leg: the caller (a handset behind its P-CSCF) and a
	// callee reached directly that answered with tag b.
	orig := calls.Key("scscf", "hop-call", "orig")
	s.Calls.Start(&calls.Call{Key: orig, CallID: "hop-call", Function: "scscf", Leg: "orig", FromTag: "a"})
	s.notePeer(orig, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(orig, peerCallee+"b", true, false, "<sip:srv@192.0.2.80:5060;ob>")
	leg := &trackedLeg{key: orig, fromTag: "a"}
	origRoute := hopRoute(t, ";orig")
	check("the callee's target", hopRequest("INFO", "sip:other@192.0.2.80;foo=bar", "a", "b", core), origRoute, leg, want{dst: "192.0.2.80:5060"})
	check("another target", hopRequest("INFO", "sip:srv@192.0.2.81:5060", "a", "b", core), origRoute, leg, want{code: 403})
	check("another transport", hopRequest("INFO", "sip:srv@192.0.2.80:5060;transport=tcp", "a", "b", core), origRoute, leg, want{code: 403})
	check("BYE to another target", hopRequest("BYE", "sip:srv@192.0.2.81:5060", "a", "b", core), origRoute, leg, want{code: 403})
	check("tags swapped", hopRequest("INFO", "sip:srv@192.0.2.80:5060", "b", "a", core), origRoute, leg, want{code: 403})
	check("a tag no response gave", hopRequest("INFO", "sip:srv@192.0.2.80:5060", "a", "z", core), origRoute, leg, want{code: 403})
	// A target refresh by the callee; a request names no new party.
	s.notePeer(orig, peerCallee+"b", false, false, "sip:srv@192.0.2.82:5070")
	s.notePeer(orig, peerCallee+"z", false, false, "sip:srv@192.0.2.83")
	check("refreshed target", hopRequest("UPDATE", "sip:srv@192.0.2.82:5070", "a", "b", core), origRoute, leg, want{dst: "192.0.2.82:5070"})
	check("earlier target", hopRequest("UPDATE", "sip:srv@192.0.2.80:5060", "a", "b", core), origRoute, leg, want{dst: "192.0.2.80:5060"})
	check("a party a request named", hopRequest("INFO", "sip:srv@192.0.2.83", "a", "z", core), origRoute, leg, want{code: 403})
	for i := 0; i < maxPeerTargets+2; i++ {
		s.notePeer(orig, peerCallee+"b", false, false, fmt.Sprintf("sip:srv@192.0.2.%d", 100+i))
	}
	if p, _ := s.Calls.Value(orig, peerCallee+"b").(peerSide); len(p.Targets) != maxPeerTargets || p.Beyond {
		t.Errorf("targets kept: %+v", p)
	}
	// An IPv6 target however the handset spells it.
	s.notePeer(orig, peerCallee+"b", false, false, "sip:srv@[2001:db8::1]:5060")
	check("IPv6 target respelt", hopRequest("INFO", "sip:srv@[2001:DB8:0:0::1]", "a", "b", core), origRoute, leg, want{dst: "[2001:db8::1]:5060"})
	// A callee that forks to more branches than are kept: the tags past the
	// last kept one are checked as in a dialog this node does not track.
	forked := calls.Key("scscf", "fork-call", "orig")
	s.Calls.Start(&calls.Call{Key: forked, CallID: "fork-call", Function: "scscf", Leg: "orig", FromTag: "a"})
	s.notePeer(forked, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	forkLeg := &trackedLeg{key: forked, fromTag: "a"}
	for i := 0; i < maxPeerTags; i++ {
		s.notePeer(forked, peerCallee+strconv.Itoa(i), true, false, fmt.Sprintf("sip:srv@192.0.2.%d", 10+i))
	}
	check("a tag past what is kept, before", hopRequest("INFO", "sip:srv@192.0.2.60", "a", "late", core), origRoute, forkLeg, want{code: 403})
	s.notePeer(forked, peerCallee+"late", true, false, "sip:srv@192.0.2.60")
	check("a tag past what is kept", hopRequest("INFO", "sip:srv@192.0.2.60", "a", "late", core), origRoute, forkLeg, want{dst: "192.0.2.60:5060"})
	check("a tag past what is kept, to a carrier", hopRequest("INFO", "sip:x@198.51.100.10", "a", "late", core), origRoute, forkLeg, want{code: 403})
	check("a kept tag still checked", hopRequest("INFO", "sip:srv@192.0.2.60", "a", "3", core), origRoute, forkLeg, want{code: 403})

	// A leg carried on from another node knows no party: as untracked.
	adopted := calls.Key("scscf", "hop-call", "term")
	s.Calls.Start(&calls.Call{Key: adopted, CallID: "hop-call", Function: "scscf", Leg: "term", FromTag: "a"})
	adoptedLeg := &trackedLeg{key: adopted, fromTag: "a"}
	check("adopted leg to a carrier", hopRequest("INFO", "sip:x@198.51.100.10", "a", "b", core), origRoute, adoptedLeg, want{code: 403})
	check("adopted leg in the core", hopRequest("INFO", "sip:x@198.51.100.133:7060", "a", "b", core), origRoute, adoptedLeg, want{dst: "198.51.100.133:7060"})

	// A dialog this node does not track (an application server's).
	check("untracked to a carrier", hopRequest("NOTIFY", "sip:x@198.51.100.10", "a", "b", core), origRoute, nil, want{code: 403})
	check("untracked to a carrier's range", hopRequest("NOTIFY", "sip:x@203.0.113.9", "a", "b", core), origRoute, nil, want{code: 403})
	check("untracked to a carrier by name", hopRequest("NOTIFY", "sip:x@sbc.carrier.example", "a", "b", core), origRoute, nil, want{code: 403})
	check("untracked to a carrier by its fully qualified name", hopRequest("NOTIFY", "sip:x@SBC.carrier.example.", "a", "b", core), origRoute, nil, want{code: 403})
	check("untracked to no server", hopRequest("INFO", "sip:x@[fe80::1]", "a", "b", core), origRoute, nil, want{code: 403})
	check("untracked to the core", hopRequest("INFO", "sip:tas@198.51.100.133:7060", "a", "b", core), origRoute, nil, want{dst: "198.51.100.133:7060"})
	// A BYE goes where the dialog's other requests may (R4-BYE).
	check("untracked BYE to a carrier", hopRequest("BYE", "sip:x@198.51.100.10", "a", "b", core), origRoute, nil, want{code: 403})
	// A carrier that called a subscriber, its media not anchored: the
	// route names no trunk.
	termRoute := hopRoute(t, ";term")
	check("untracked, to the carrier that called", hopRequest("UPDATE", "sip:x@198.51.100.10", "b", "a", core), termRoute, nil, want{dst: "198.51.100.10:5060"})
	check("untracked BYE to the carrier that called", hopRequest("BYE", "sip:x@198.51.100.10", "b", "a", core), termRoute, nil, want{dst: "198.51.100.10:5060"})
	check("untracked, to a carrier whose calls are anchored", hopRequest("UPDATE", "sip:x@198.51.100.30", "b", "a", core), termRoute, nil,
		want{code: 403})
	check("untracked, a call made, to a carrier", hopRequest("UPDATE", "sip:x@198.51.100.10", "a", "b", core), origRoute, nil, want{code: 403})
	check("untracked, to another place", hopRequest("UPDATE", "sip:x@[fe80::1]", "b", "a", core), termRoute, nil, want{code: 403})
}

// A subsequent request for a call across a trunk that this node no longer
// tracks (after a restart, or swept) is relayed from the core and from the
// carrier of the trunk its route names, and from no one else (DLG-1).
func TestUntrackedTrunkDialog(t *testing.T) {
	s := newHopSCSCF(t)
	for _, tc := range []struct {
		name, method, src, route string
		want                     bool
	}{
		{"core, towards the carrier", "UPDATE", "198.51.100.137:5060", ";trunk=a", true},
		{"core, a carrier's call", "INVITE", "198.51.100.137:5060", ";term;ingress=b", true},
		{"the carrier of the trunk", "UPDATE", "198.51.100.10:5060", ";trunk=a", true},
		{"the carrier, by an inbound address", "INVITE", "203.0.113.3:5060", ";term;ingress=b", true},
		{"another trunk's carrier", "UPDATE", "203.0.113.3:5060", ";trunk=a", false},
		{"outside", "UPDATE", "192.0.2.99:5060", ";trunk=a", false},
		{"a trunk no longer configured", "UPDATE", "198.51.100.10:5060", ";trunk=gone", false},
		{"an earlier version's route, a carrier", "UPDATE", "198.51.100.10:5060", ";term;ingress", true},
		{"an earlier version's route, outside", "UPDATE", "192.0.2.99:5060", ";term;ingress", false},
		{"BYE from a carrier", "BYE", "203.0.113.3:5060", ";trunk=a", true},
		{"no trunk, outside", "UPDATE", "192.0.2.99:5060", ";orig", false},
		{"no trunk, core", "NOTIFY", "198.51.100.137:5060", ";orig", true},
	} {
		r := &proxy.Request{In: hopRequest(tc.method, "sip:x@192.0.2.80", "a", "b", tc.src), PoppedRoutes: hopRoute(t, tc.route)}
		if got := s.untrackedDialog(r); got != tc.want {
			t.Errorf("%s: relayed %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The remote targets of a tracked leg follow the dialog: a target refresh
// request and the 2xx answering one add the party's new Contact, other
// requests do not, and a request to anywhere else is refused (PCSCF-R2).
func TestInDialogLearnsTargets(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{NoResponse: time.Second})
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
	// pcscf stands for the caller's side, srv* for the callee's addresses.
	pcscf, srvA, srvB, srvC := endpoint(), endpoint(), endpoint(), endpoint()
	uri := func(c *net.UDPConn) string { return "sip:party@" + c.LocalAddr().String() }
	const cid = "learn-call"
	key := calls.Key("scscf", cid, "orig")
	s.Calls.Start(&calls.Call{Key: key, CallID: cid, Function: "scscf", Leg: "orig", FromTag: "a"})
	s.notePeer(key, peerCaller, true, true, uri(pcscf))
	s.notePeer(key, peerCallee+"b", true, false, uri(srvA))
	ours := "<" + inner.URI("", true) + ";orig>"
	cseq := 1
	send := func(from *net.UDPConn, method, ruri, fromTag, toTag, contact string, routes ...string) {
		t.Helper()
		cseq++
		msg := fmt.Sprintf("%s %s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:a@test>;tag=%s\r\nTo: <sip:b@test>;tag=%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nMax-Forwards: 70\r\n",
			method, ruri, from.LocalAddr(), sip.NewBranch(), fromTag, toTag, cid, cseq, method)
		for _, r := range routes {
			msg += "Route: " + r + "\r\n"
		}
		if contact != "" {
			msg += "Contact: <" + contact + ">\r\n"
		}
		msg += "Content-Length: 0\r\n\r\n"
		if _, err := from.WriteToUDPAddrPort([]byte(msg), inner.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *net.UDPConn, request bool, wait time.Duration) (*sip.Message, netip.AddrPort) {
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(wait))
		for {
			size, peer, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return nil, peer
			}
			m, err := sip.Parse(buf[:size])
			if err != nil || m.CallID() != cid || m.IsRequest() != request || !request && m.StatusCode < 200 {
				continue
			}
			return m, peer
		}
	}
	// relayed checks that a request from one side reaches to, which
	// answers 200 (with contact, if any), and that the answer comes back.
	relayed := func(name string, from, to *net.UDPConn, contact string) {
		t.Helper()
		m, peer := read(to, true, 2*time.Second)
		if m == nil {
			t.Fatalf("%s: not relayed", name)
		}
		resp := sip.NewResponse(m, 200, "OK", "")
		if contact != "" {
			resp.Set(sip.HdrContact, "<"+contact+">")
		}
		if _, err := to.WriteToUDPAddrPort(resp.Bytes(), peer); err != nil {
			t.Fatal(err)
		}
		if r, _ := read(from, false, 2*time.Second); r == nil || r.StatusCode != 200 {
			t.Fatalf("%s: answer %v", name, r)
		}
	}
	refused := func(name string, from, to *net.UDPConn) {
		t.Helper()
		if r, _ := read(from, false, 2*time.Second); r == nil || r.StatusCode != 403 {
			t.Fatalf("%s: answered %v, want 403", name, r)
		}
		if m, _ := read(to, true, 200*time.Millisecond); m != nil {
			t.Fatalf("%s: relayed to %s", name, m.RequestURI)
		}
	}

	send(pcscf, sip.MethodInfo, uri(srvA), "a", "b", "", ours)
	relayed("to the callee's target", pcscf, srvA, "")
	send(pcscf, sip.MethodInfo, uri(srvB), "a", "b", "", ours)
	refused("to another address", pcscf, srvB)
	// The callee moves to srvB with an UPDATE (towards the caller, by Route).
	send(srvA, sip.MethodUpdate, uri(pcscf), "b", "a", uri(srvB), ours, "<sip:"+pcscf.LocalAddr().String()+";lr>")
	relayed("the callee's target refresh", srvA, pcscf, uri(pcscf))
	send(pcscf, sip.MethodInfo, uri(srvB), "a", "b", "", ours)
	relayed("to the refreshed target", pcscf, srvB, "")
	// The callee's 2xx to the caller's UPDATE moves it to srvC.
	send(pcscf, sip.MethodUpdate, uri(srvB), "a", "b", uri(pcscf), ours)
	relayed("the caller's target refresh", pcscf, srvB, uri(srvC))
	send(pcscf, sip.MethodInfo, uri(srvC), "a", "b", "", ours)
	relayed("to the target of the 2xx", pcscf, srvC, "")
	// The caller's own Contact never becomes the callee's target.
	send(pcscf, sip.MethodInfo, uri(pcscf), "a", "b", "", ours)
	refused("to the caller's own address", pcscf, pcscf)
	// An INFO refreshes no target: neither its Contact nor its 2xx's.
	srvD := endpoint()
	send(srvC, sip.MethodInfo, uri(pcscf), "b", "a", uri(srvD), ours, "<sip:"+pcscf.LocalAddr().String()+";lr>")
	relayed("the callee's INFO", srvC, pcscf, "")
	send(pcscf, sip.MethodInfo, uri(srvC), "a", "b", "", ours)
	relayed("the caller's INFO", pcscf, srvC, uri(srvD))
	send(pcscf, sip.MethodInfo, uri(srvD), "a", "b", "", ours)
	refused("to a Contact of an INFO", pcscf, srvD)
	// A target refresh whose tags are not the leg's is held to the leg's
	// parties (R4-TAGS) and learns nothing: neither its Contact nor its
	// 2xx's become a party's target, whatever party its tags name, the
	// callee's own included (R5-HELD-TEST).
	for _, tags := range []struct{ name, from, to string }{
		{"a new From tag", "z", "b"},
		{"the callee's tag in From, a new To tag", "b", "y"},
	} {
		send(pcscf, sip.MethodUpdate, uri(srvC), tags.from, tags.to, uri(srvD), ours)
		relayed("held UPDATE, "+tags.name, pcscf, srvC, uri(srvD))
		send(pcscf, sip.MethodInfo, uri(srvD), "a", "b", "", ours)
		refused("to the Contact of a held UPDATE or its 2xx, "+tags.name, pcscf, srvD)
	}
	for _, side := range []string{peerCaller, peerCallee + "b", peerCallee + "y", peerCallee + "z"} {
		if p, _ := s.Calls.Value(key, side).(peerSide); slices.Contains(p.Targets, targetKey(uri(srvD))) {
			t.Errorf("a held request's Contact was learnt for %s: %v", side, p.Targets)
		}
	}
}

// A dialog an application server answered itself (a voicemail or script
// number, USSI, a conference, a message waiting subscription) ends at this
// node's entry towards the server: ;as, or no parameter as an earlier
// version wrote it. A request from the handset then leaves by a
// Request-URI the handset wrote. On a leg this node tracks (an INVITE the
// server answered) it goes only to the server's Contact; otherwise only to
// the core or to an application server's host, a BYE as well, which may
// also go to a carrier that called (PCSCF-R2-AS).
func TestASDialogHop(t *testing.T) {
	s := newHopSCSCF(t)
	cfg := config.Default()
	cfg.Routing.Trunks = s.Cfg().Routing.Trunks
	cfg.TAS.Enabled, cfg.TAS.Name = true, "sip:as.example.net:7080"
	s.SetConfig(cfg)
	s.Reg = registrar.New()
	s.Reg.SetUnregistered("sip:alice@ims.example", "alice@ims.example", nil, &ifc.Subscription{Profiles: []ifc.ServiceProfile{{
		Identities: []ifc.PublicIdentity{{URI: "sip:alice@ims.example"}},
		IFCs:       []ifc.IFC{{Priority: 1, AS: ifc.AppServer{ServerName: "sip:192.0.2.77:5070"}}},
	}}})
	// The application server by name, outside the core.
	s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts), proxy.HostEntry{Host: "as.example.net", Addresses: []string{"192.0.2.66"}}))
	// This node: the S-CSCF and its TAS on an address of the core.
	s.Node.SetListeners([]*transport.Listener{listenerAt("UDP", "198.51.100.140:6060", "")})
	s.Node.E.NewNode(sideFunction{name: "tas"}, proxy.NodeConfig{}).SetListeners([]*transport.Listener{listenerAt("UDP", "198.51.100.140:7060", "")})
	s.hostAddrs.setLookup(func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.140"), Mask: net.CIDRMask(25, 32)}}, nil
	})
	const core = "198.51.100.137:5060"
	// check checks the code and the destination pinned, and the reason
	// when one is given (R6-ASHOP-TESTS).
	check := func(name string, m *sip.Message, popped []sip.Addr, leg *trackedLeg, code int, dst string, why ...string) {
		t.Helper()
		tg, got, reason := s.dialogHop(context.Background(), m, m, popped, leg)
		pinned := ""
		if tg.Dst != nil {
			pinned = tg.Dst.Addr.String()
		}
		if got != code || pinned != dst || tg.NextHop != "" || len(why) > 0 && reason != why[0] {
			t.Errorf("%s: %d %q dst %q next hop %q, want %d %q dst %q", name, got, reason, pinned, tg.NextHop, code, why, dst)
		}
	}
	for _, route := range []struct{ name, params string }{{"marked", ";as"}, {"an earlier version's", ""}} {
		popped := hopRoute(t, route.params)
		at := func(what string) string { return route.name + ", " + what }
		check(at("to the server's Contact"), hopRequest("INFO", "sip:as-dlg@198.51.100.133:7060", "a", "b", core), popped, nil, 0, "198.51.100.133:7060")
		check(at("rewritten"), hopRequest("INFO", "sip:probe@192.0.2.99:5060", "a", "b", core), popped, nil, 403, "")
		check(at("to loopback"), hopRequest("INFO", "sip:probe@127.0.0.1:5060", "a", "b", core), popped, nil, 403, "")
		check(at("a refresh to the server"), hopRequest("SUBSCRIBE", "sip:as-dlg@198.51.100.133:7060", "a", "b", core), popped, nil, 0, "198.51.100.133:7060")
		check(at("a rewritten refresh"), hopRequest("SUBSCRIBE", "sip:probe@192.0.2.99:5060", "a", "b", core), popped, nil, 403, "")
		check(at("BYE to the server"), hopRequest("BYE", "sip:as-dlg@198.51.100.133:7060", "a", "b", core), popped, nil, 0, "198.51.100.133:7060")
		check(at("BYE elsewhere"), hopRequest("BYE", "sip:probe@192.0.2.99", "a", "b", core), popped, nil, 403, "")
		check(at("BYE to a carrier that called"), hopRequest("BYE", "sip:x@198.51.100.10", "b", "a", core), popped, nil, 0, "198.51.100.10:5060")
		check(at("INFO to that carrier"), hopRequest("INFO", "sip:x@198.51.100.10", "b", "a", core), popped, nil, 403, "")
		check(at("BYE to a carrier whose calls are anchored"), hopRequest("BYE", "sip:x@198.51.100.30", "b", "a", core), popped, nil, 403, "")
		check(at("the application server by name"), hopRequest("INFO", "sip:x@AS.example.net:7090", "a", "b", core), popped, nil, 0, "192.0.2.66:7090")
		check(at("an application server of the user's iFCs"), hopRequest("INFO", "sip:x@192.0.2.77:5090", "a", "b", core), popped, nil, 0, "192.0.2.77:5090")
		check(at("not a SIP URI"), hopRequest("INFO", "tel:+442079460000", "a", "b", core), popped, nil, 416, "")
		// This node: its SIP listeners, never its other services, which
		// listen on its addresses as well.
		check(at("to this node's TAS"), hopRequest("INFO", "sip:as-dlg@198.51.100.140:7060", "a", "b", core), popped, nil, 0, "198.51.100.140:7060")
		check(at("a refresh to this node's TAS"), hopRequest("SUBSCRIBE", "sip:as-dlg@198.51.100.140:7060", "a", "b", core), popped, nil, 0, "198.51.100.140:7060")
		check(at("to this node's other services"), hopRequest("INFO", "sip:x@198.51.100.140:22", "a", "b", core), popped, nil, 403, "")
		check(at("a refresh to this node's other services"), hopRequest("SUBSCRIBE", "sip:x@198.51.100.140:5432;transport=tcp", "a", "b", core), popped, nil, 403, "")
		check(at("BYE to this node's other services"), hopRequest("BYE", "sip:x@198.51.100.140:3868;transport=tcp", "a", "b", core), popped, nil, 403, "")
		check(at("to the broadcast address of the core's network"), hopRequest("INFO", "sip:x@198.51.100.255:5060", "a", "b", core), popped, nil, 403, "", noServerWhy)
		check(at("to the network address of the core's network"), hopRequest("INFO", "sip:x@198.51.100.128:5060", "a", "b", core), popped, nil, 403, "", noServerWhy)
		check(at("to the broadcast address"), hopRequest("INFO", "sip:x@255.255.255.255:500", "a", "b", core), popped, nil, 403, "", noServerWhy)
		check(at("to a zoned address"), hopRequest("INFO", "sip:x@[::%25a]:5432;transport=tcp", "a", "b", core), popped, nil, 403, "", noServerWhy)
		check(at("to this node's other services, by reason"), hopRequest("INFO", "sip:x@198.51.100.140:22", "a", "b", core), popped, nil, 403, "",
			"Forbidden (this node's address outside its SIP listeners)")
		check(at("rewritten, by reason"), hopRequest("INFO", "sip:probe@192.0.2.99:5060", "a", "b", core), popped, nil, 403, "",
			"Forbidden (Request-URI is neither the core's nor an application server's)")
	}

	// An application server's name, or an iFC's server name, at an address
	// no SIP server has: noServer is what refuses it, the name being an
	// application server's (R6-ASHOP-TESTS).
	for _, addr := range []string{"240.0.0.1", "0.0.0.1", "255.255.255.255", "198.51.100.255", "198.51.100.128"} {
		s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts), proxy.HostEntry{Host: "as.example.net", Addresses: []string{addr}}))
		for _, method := range []string{"INFO", "SUBSCRIBE", "BYE"} {
			check("the application server's name at "+addr+", "+method, hopRequest(method, "sip:as-dlg@as.example.net:7080", "a", "b", core),
				hopRoute(t, ";as"), nil, 403, "", noServerWhy)
		}
	}
	s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts), proxy.HostEntry{Host: "as.example.net", Addresses: []string{"192.0.2.66"}}))
	s.Reg = registrar.New()
	s.Reg.SetUnregistered("sip:alice@ims.example", "alice@ims.example", nil, &ifc.Subscription{Profiles: []ifc.ServiceProfile{{
		Identities: []ifc.PublicIdentity{{URI: "sip:alice@ims.example"}},
		IFCs: []ifc.IFC{{Priority: 1, AS: ifc.AppServer{ServerName: "sip:192.0.2.77:5070"}},
			{Priority: 2, AS: ifc.AppServer{ServerName: "sip:255.255.255.255"}}},
	}}})
	check("an iFC's server name at the broadcast address", hopRequest("SUBSCRIBE", "sip:x@255.255.255.255:500", "a", "b", core), hopRoute(t, ";as"), nil, 403, "", noServerWhy)

	// An INVITE the server answered: the caller behind its P-CSCF, the
	// server's 2xx Contact.
	key := calls.Key("scscf", "hop-call", legAS)
	s.Calls.Start(&calls.Call{Key: key, CallID: "hop-call", Function: "scscf", Leg: legAS, FromTag: "a"})
	s.notePeer(key, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(key, peerCallee+"b", true, false, "sip:as-dlg@198.51.100.133:7060")
	leg, popped := &trackedLeg{key: key, fromTag: "a"}, hopRoute(t, ";as")
	check("tracked, to the server's Contact", hopRequest("INFO", "sip:as-dlg@198.51.100.133:7060", "a", "b", core), popped, leg, 0, "198.51.100.133:7060")
	check("tracked, elsewhere in the core", hopRequest("INFO", "sip:x@198.51.100.140:5060", "a", "b", core), popped, leg, 403, "")
	check("tracked, BYE elsewhere in the core", hopRequest("BYE", "sip:x@198.51.100.140:5060", "a", "b", core), popped, leg, 403, "")
	check("tracked, tags swapped", hopRequest("INFO", "sip:ue@203.0.113.200:5060", "b", "a", core), popped, leg, 403, "")
	// A leg carried on from another node knows no party: as untracked.
	adopted := calls.Key("scscf", "adopted-call", legAS)
	s.Calls.Start(&calls.Call{Key: adopted, CallID: "adopted-call", Function: "scscf", Leg: legAS, FromTag: "a"})
	adoptedLeg := &trackedLeg{key: adopted, fromTag: "a"}
	check("adopted, to the core", hopRequest("INFO", "sip:x@198.51.100.150:5060", "a", "b", core), popped, adoptedLeg, 0, "198.51.100.150:5060")
	check("adopted, to this node's other services", hopRequest("INFO", "sip:x@198.51.100.140:5060", "a", "b", core), popped, adoptedLeg, 403, "")
	check("adopted, elsewhere", hopRequest("INFO", "sip:probe@192.0.2.99:5060", "a", "b", core), popped, adoptedLeg, 403, "")

	// Which routes are an application server's: this node's other
	// entries name a leg or carry another function's parameter.
	for _, tc := range []struct {
		routes []string
		as     bool
	}{
		{[]string{";as"}, true},
		{[]string{""}, true},
		{[]string{";transport=tcp"}, true},
		{[]string{";as;th=sealed"}, true},
		{[]string{";as", ";as"}, true},
		{[]string{";as", ";orig"}, false},
		{[]string{";orig;as"}, false},
		{[]string{";as;ingress=b"}, false},
		{[]string{";term"}, false},
		{[]string{";acc=o"}, false},
		{[]string{";tas=o"}, false},
		{nil, false},
	} {
		var popped []sip.Addr
		for _, p := range tc.routes {
			popped = append(popped, hopRoute(t, p)...)
		}
		if got := asDialog(popped); got != tc.as {
			t.Errorf("route %q: an application server's %v, want %v", tc.routes, got, tc.as)
		}
	}
	user, err := sip.ParseAddr("<sip:orig@192.0.2.1:6060;lr>")
	if err != nil {
		t.Fatal(err)
	}
	if asDialog([]sip.Addr{user}) {
		t.Error("a route with a user part taken for an application server's")
	}
	if legs := legsOf(hopRoute(t, ";as")); !slices.Equal(legs, []string{legAS}) {
		t.Errorf("legs of an application server's route: %v", legs)
	}
}

// noServerWhy is the reason a request to an address no SIP server has is
// refused with.
const noServerWhy = "Forbidden (no SIP server's address)"

// Across a trunk, a handset that swaps a dialog's tags (From with the
// carrier's) neither reaches its own side by Request-URI nor names the
// carrier's remote target, for a call to the carrier (;trunk=) and from
// it (;ingress=); the parties' own target refreshes still count
// (PCSCF-R2-SWAP).
func TestTrunkDialogSwappedTags(t *testing.T) {
	s := newHopSCSCF(t)
	const core = "198.51.100.137:5060"
	// A handset's call to the carrier of trunk a, which answered with tag
	// y and does not record-route.
	out := calls.Key("scscf", "out-call", "orig")
	s.Calls.Start(&calls.Call{Key: out, CallID: "out-call", Function: "scscf", Leg: "orig", FromTag: "x", Trunk: "a"})
	s.Calls.Update(out, func(c *calls.Call) { c.Data["trunk"] = &trunkLeg{Trunk: "a"} })
	s.notePeer(out, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(out, peerCallee+"y", true, false, "sip:carrier@198.51.100.10:5060")
	// The carrier of trunk b calling a handset (tag x), its media anchored.
	in := calls.Key("scscf", "in-call", "inbound")
	s.Calls.Start(&calls.Call{Key: in, CallID: "in-call", Function: "scscf", Leg: "inbound", FromTag: "y", Trunk: "b"})
	s.notePeer(in, peerCaller, true, false, "sip:carrier@203.0.113.3:5060")
	s.notePeer(in, peerCallee+"x", true, true, "sip:ue@203.0.113.200:5060")

	for _, tc := range []struct {
		name, route, carrier, from string
		leg                        trackedLeg
		carrierSide                string // the carrier's side of the leg
		trunkHop                   string // where a request for no known target goes
	}{
		{"to the carrier", ";trunk=a", "sip:carrier@198.51.100.10:5060", "198.51.100.10:5060", trackedLeg{key: out, fromTag: "x"}, peerCallee + "y", "sip:198.51.100.10:5060"},
		{"from the carrier", ";term;ingress=b", "sip:carrier@203.0.113.3:5060", "203.0.113.3:5060", trackedLeg{key: in, fromTag: "y"}, peerCaller, "sip:sbc.carrier.example;transport=tcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			popped := hopRoute(t, tc.route)
			req := func(method, ruri, fromTag, toTag, src, contact string) *sip.Message {
				m := hopRequest(method, ruri, fromTag, toTag, src)
				if contact != "" {
					m.Add(sip.HdrContact, "<"+contact+">")
				}
				return m
			}
			hop := func(m *sip.Message) (proxy.Target, int) {
				tg, code, _ := s.dialogHop(context.Background(), m, m, popped, &tc.leg)
				return tg, code
			}
			targets := func(side string) []string {
				p, _ := s.Calls.Value(tc.leg.key, side).(peerSide)
				return p.Targets
			}
			const probe = "sip:probe@192.0.2.99:5060"
			// The two steps: an UPDATE with the tags swapped, its Contact
			// the probe, then an INFO with the dialog's tags to the probe.
			swapped := req("UPDATE", tc.carrier, "y", "x", core, probe)
			if _, code := hop(swapped); code != 403 {
				t.Errorf("UPDATE with the tags swapped: %d, want 403", code)
			}
			s.learnTargets(&proxy.Request{In: swapped, PoppedRoutes: popped}, []trackedLeg{tc.leg})
			if slices.Contains(targets(tc.carrierSide), targetKey(probe)) {
				t.Errorf("the handset named the carrier's target: %v", targets(tc.carrierSide))
			}
			if tg, code := hop(req("INFO", probe, "x", "y", core, "")); code != 0 || tg.NextHop != tc.trunkHop {
				t.Errorf("INFO to the swapped request's Contact: %d next hop %q, want the trunk's %q", code, tg.NextHop, tc.trunkHop)
			}
			// On a call from the carrier, the P-CSCF gives a handset's
			// requests the caller's identity in To: swapped, both tags are
			// the carrier's, and name no party of the leg.
			if _, code := hop(req("UPDATE", tc.carrier, "y", "y", core, probe)); code != 403 {
				t.Errorf("UPDATE with both tags the carrier's: %d, want 403", code)
			}

			// The handset's and the carrier's own requests.
			if tg, code := hop(req("INFO", tc.carrier, "x", "y", core, "")); code != 0 || tg.NextHop != "" {
				t.Errorf("the handset's INFO to the carrier: %d next hop %q", code, tg.NextHop)
			}
			const moved = "sip:carrier@198.51.100.11:5062"
			refresh := req("UPDATE", "sip:ue@203.0.113.200:5060", "y", "x", tc.from, moved)
			s.learnTargets(&proxy.Request{In: refresh, PoppedRoutes: popped}, []trackedLeg{tc.leg})
			if !slices.Contains(targets(tc.carrierSide), targetKey(moved)) {
				t.Errorf("the carrier's target refresh was not learnt: %v", targets(tc.carrierSide))
			}
			if tg, code := hop(req("INFO", moved, "x", "y", core, "")); code != 0 || tg.NextHop != "" {
				t.Errorf("the handset's INFO to the carrier's new target: %d next hop %q", code, tg.NextHop)
			}
			const handset = "sip:ue@203.0.113.201:5070"
			ownSide := peerCaller
			if tc.carrierSide == peerCaller {
				ownSide = peerCallee + "x"
			}
			s.learnTargets(&proxy.Request{In: req("INVITE", tc.carrier, "x", "y", core, handset), PoppedRoutes: popped}, []trackedLeg{tc.leg})
			if !slices.Contains(targets(ownSide), targetKey(handset)) {
				t.Errorf("the handset's target refresh was not learnt: %v", targets(ownSide))
			}
			// A carrier that swaps the tags names no target of the handset.
			s.learnTargets(&proxy.Request{In: req("UPDATE", "sip:ue@203.0.113.200:5060", "x", "y", tc.from, probe), PoppedRoutes: popped}, []trackedLeg{tc.leg})
			if slices.Contains(targets(ownSide), targetKey(probe)) {
				t.Errorf("the carrier named the handset's target: %v", targets(ownSide))
			}
		})
	}
}

// Trunks to one carrier (its main route, a failover route to one of its
// servers, a TLS route) may list the same inbound addresses. A request in a
// dialog across any of them is the carrier's when it comes from one of
// that trunk's own addresses, not only when the first trunk listing the
// address is that trunk (DLG-1-SHARED).
func TestTrunksSharingAddresses(t *testing.T) {
	s := newHopSCSCF(t)
	shared := []string{"203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24"}
	trunks := []config.Trunk{
		{ID: "main", Enabled: true, Address: "out.carrier.example", Transport: "udp", AnchorMedia: true, InboundIPs: shared},
		{ID: "relay", Enabled: true, Address: "203.0.113.21:5060", Transport: "udp", AnchorMedia: true},
		{ID: "secure", Enabled: true, Address: "out.carrier.example:5061", Transport: "tls", AnchorMedia: true, InboundIPs: shared},
	}
	configure := func(trunks []config.Trunk) {
		cfg := config.Default()
		cfg.Routing.Trunks = trunks
		s.SetConfig(cfg)
	}
	configure(trunks)
	s.Node.E.Res.SetHosts([]proxy.HostEntry{{Host: "out.carrier.example", Addresses: []string{"203.0.113.22"}}})
	const core = "198.51.100.137:5060"
	untracked := func(name, method, src, route string, want bool) {
		t.Helper()
		r := &proxy.Request{In: hopRequest(method, "sip:x@198.51.100.133:7060", "y", "x", src), PoppedRoutes: hopRoute(t, route)}
		if got := s.untrackedDialog(r); got != want {
			t.Errorf("%s: relayed %v, want %v", name, got, want)
		}
	}
	untracked("the main trunk's carrier", "UPDATE", "203.0.113.22:5060", ";term;ingress=main", true)
	untracked("the failover trunk's own address", "INVITE", "203.0.113.21:5060", ";term;ingress=relay", true)
	untracked("the TLS trunk's carrier", "INVITE", "203.0.113.23:5061", ";term;ingress=secure", true)
	untracked("the TLS trunk's carrier, towards it", "UPDATE", "203.0.113.24:5061", ";trunk=secure", true)
	untracked("outside", "UPDATE", "192.0.2.99:5060", ";term;ingress=secure", false)
	// The failover trunk lists no inbound addresses: the carrier's other
	// servers are its own only once listed.
	untracked("another server, not listed", "UPDATE", "203.0.113.22:5060", ";term;ingress=relay", false)

	hop := func(name, src, route, nextHop string) {
		t.Helper()
		m := hopRequest("BYE", "sip:as1@198.51.100.133:7060", "y", "x", src)
		tg, code, reason := s.dialogHop(context.Background(), m, m, hopRoute(t, route), nil)
		if code != 0 || tg.NextHop != nextHop {
			t.Errorf("%s: %d %q next hop %q, want %q", name, code, reason, tg.NextHop, nextHop)
		}
	}
	// The carrier's BYE to a core contact (the application server as a
	// caller) goes there, not back to the carrier.
	hop("a carrier's BYE across the failover trunk", "203.0.113.21:5060", ";term;ingress=relay", "")
	hop("a carrier's BYE across the TLS trunk", "203.0.113.23:5061", ";term;ingress=secure", "")
	hop("a BYE from the core across the failover trunk", core, ";term;ingress=relay", "sip:203.0.113.21:5060")

	trunks[1].InboundIPs = shared
	configure(trunks)
	untracked("another server, listed", "UPDATE", "203.0.113.22:5060", ";term;ingress=relay", true)
}

// The P-CSCF's signature covers a handset's Call-ID and route set, not its
// tags. A request whose tags are not those of the leg its Call-ID and route
// name (callFor finds none, so no leg is passed) stays in that leg when
// this node set it up: it goes only to a remote target a party of the leg
// gave, a party reached without other hops, a BYE and an ACK as well. A leg
// that does not know every party, a trunk crossing and a request with a
// Route left keep their rules (R4-TAGS).
func TestDialogHopChangedTags(t *testing.T) {
	s := newHopSCSCF(t)
	const core = "198.51.100.137:5060"
	req := func(method, callID, ruri, fromTag, toTag string) *sip.Message {
		m := hopRequest(method, ruri, fromTag, toTag, core)
		m.Set(sip.HdrCallID, callID)
		return m
	}
	hop := func(m *sip.Message, popped []sip.Addr) (proxy.Target, int, string) {
		return s.dialogHop(context.Background(), m, m, popped, nil)
	}
	refused := func(name string, m *sip.Message, popped []sip.Addr) {
		t.Helper()
		if tg, code, reason := hop(m, popped); code != 403 {
			t.Errorf("%s: %d %q next hop %q dst %v, want 403", name, code, reason, tg.NextHop, tg.Dst)
		}
	}
	forwarded := func(name string, m *sip.Message, popped []sip.Addr) {
		t.Helper()
		if tg, code, reason := hop(m, popped); code != 0 || tg.NextHop != "" {
			t.Errorf("%s: %d %q next hop %q, want it sent to its Request-URI", name, code, reason, tg.NextHop)
		}
	}
	pinned := func(name string, m *sip.Message, popped []sip.Addr, dst string) {
		t.Helper()
		tg, code, reason := hop(m, popped)
		got := ""
		if tg.Dst != nil {
			got = tg.Dst.Addr.String()
		}
		if code != 0 || got != dst {
			t.Errorf("%s: %d %q dst %q, want %q", name, code, reason, got, dst)
		}
	}
	leg := func(callID, name, fromTag string) string {
		key := calls.Key("scscf", callID, name)
		s.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "scscf", Leg: name, FromTag: fromTag})
		return key
	}

	// A call the application server answered itself: the caller behind its
	// P-CSCF, the server's 2xx Contact.
	as := leg("as-call", legAS, "a")
	s.notePeer(as, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(as, peerCallee+"b", true, false, "sip:as-dlg@198.51.100.133:7060")
	asRoute := hopRoute(t, ";as")
	for _, method := range []string{"INFO", "BYE", "ACK"} {
		refused("AS leg, From tag changed, "+method+" elsewhere in the core", req(method, "as-call", "sip:x@198.51.100.140:5060", "z", "b"), asRoute)
		refused("AS leg, From tag changed, "+method+" outside the core", req(method, "as-call", "sip:probe@192.0.2.99:5060", "z", "b"), asRoute)
		forwarded("AS leg, From tag changed, "+method+" to the server's Contact", req(method, "as-call", "sip:as-dlg@198.51.100.133:7060", "z", "b"), asRoute)
	}
	refused("AS leg, both tags changed, elsewhere in the core", req("INFO", "as-call", "sip:x@198.51.100.140:5060", "z", "y"), asRoute)
	forwarded("AS leg, both tags changed, to the server's Contact", req("INFO", "as-call", "sip:other@198.51.100.133:7060", "z", "y"), asRoute)
	refused("AS leg, From tag changed, to the caller behind its P-CSCF", req("INFO", "as-call", "sip:ue@203.0.113.200:5060", "z", "b"), asRoute)

	// A call to another domain's server reached by DNS (TestDialogHop's).
	orig := leg("orig-call", "orig", "a")
	s.notePeer(orig, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(orig, peerCallee+"b", true, false, "<sip:srv@192.0.2.80:5060;ob>")
	origRoute := hopRoute(t, ";orig")
	for _, method := range []string{"INFO", "BYE", "ACK"} {
		refused("orig leg, From tag changed, "+method+" rewritten", req(method, "orig-call", "sip:probe@192.0.2.99:5060", "z", "b"), origRoute)
		refused("orig leg, From tag changed, "+method+" to the core", req(method, "orig-call", "sip:tas@198.51.100.133:7060", "z", "b"), origRoute)
		forwarded("orig leg, From tag changed, "+method+" to the callee's Contact", req(method, "orig-call", "sip:srv@192.0.2.80:5060", "z", "b"), origRoute)
	}
	refused("orig leg, From tag changed, to the caller behind its P-CSCF", req("INFO", "orig-call", "sip:ue@203.0.113.200:5060", "z", "b"), origRoute)
	refused("orig leg, From tag changed, to a carrier", req("INFO", "orig-call", "sip:x@198.51.100.10", "z", "b"), origRoute)
	s.notePeer(orig, peerCallee+"b", false, false, "sip:srv@192.0.2.82:5070")
	forwarded("orig leg, From tag changed, to the callee's refreshed target", req("UPDATE", "orig-call", "sip:srv@192.0.2.82:5070", "z", "b"), origRoute)

	// A call diverted to voicemail: the leg is the terminating one; its
	// caller, a server reached directly, and the platform are its parties.
	vm := leg("vm-call", "term", "c")
	s.notePeer(vm, peerCaller, true, false, "sip:caller@192.0.2.70:5060")
	s.notePeer(vm, peerCallee+"h", true, true, "sip:ue@203.0.113.201:5060")
	s.notePeer(vm, peerCallee+"v", true, false, "sip:vm@198.51.100.150:5070")
	vmRoute := hopRoute(t, ";vm")
	forwarded("voicemail, tags changed, to the platform", req("BYE", "vm-call", "sip:vm@198.51.100.150:5070", "x", "y"), vmRoute)
	forwarded("voicemail, tags changed, to the caller", req("BYE", "vm-call", "sip:caller@192.0.2.70:5060", "x", "y"), vmRoute)
	refused("voicemail, tags changed, to the subscriber behind its P-CSCF", req("BYE", "vm-call", "sip:ue@203.0.113.201:5060", "x", "y"), vmRoute)
	refused("voicemail, tags changed, rewritten", req("BYE", "vm-call", "sip:probe@192.0.2.99", "x", "y"), vmRoute)

	// What is unchanged: a leg carried on from another node knows no party,
	// a leg with more tags than are kept not every one, and a Route left or
	// a trunk crossing decides as before.
	adopted := leg("adopted-call", legAS, "a")
	pinned("adopted AS leg, From tag changed, elsewhere in the core", req("INFO", "adopted-call", "sip:x@198.51.100.140:5060", "z", "b"), asRoute, "198.51.100.140:5060")
	refused("adopted AS leg, From tag changed, outside the core", req("INFO", "adopted-call", "sip:probe@192.0.2.99:5060", "z", "b"), asRoute)
	if _, ok := s.Calls.Get(adopted); !ok {
		t.Fatal("the adopted leg is gone")
	}
	forked := leg("fork-call", "orig", "a")
	s.notePeer(forked, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	for i := 0; i <= maxPeerTags; i++ {
		s.notePeer(forked, peerCallee+strconv.Itoa(i), true, false, fmt.Sprintf("sip:srv@192.0.2.%d", 10+i))
	}
	pinned("more tags than are kept, From tag changed", req("INFO", "fork-call", "sip:probe@192.0.2.99:5060", "z", "b"), origRoute, "192.0.2.99:5060")
	routed := req("INFO", "orig-call", "sip:probe@192.0.2.99:5060", "z", "b")
	routed.Add(sip.HdrRoute, "<sip:198.51.100.7;lr>")
	forwarded("a Route left, From tag changed", routed, origRoute)
	toCarrier := leg("trunk-call", "orig", "x")
	s.Calls.Update(toCarrier, func(c *calls.Call) { c.Trunk = "a" })
	s.notePeer(toCarrier, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(toCarrier, peerCallee+"y", true, false, "sip:+442079460000@media7.carrier.example")
	if tg, code, _ := hop(req("INFO", "trunk-call", "sip:probe@192.0.2.99", "z", "y"), hopRoute(t, ";trunk=a")); code != 0 || tg.NextHop != "sip:198.51.100.10:5060" {
		t.Errorf("across a trunk, From tag changed: %d next hop %q, want the trunk's", code, tg.NextHop)
	}
}

// A peer on a host this node shares (an application server beside the
// P-CSCF) is listed in inbound_ips as ip:port: that port of the host is the
// trunk's, the P-CSCF's and anything else there is not. A handset's request
// through the P-CSCF is then not the carrier's: across the trunk, a
// rewritten Request-URI goes to the trunk's address, and its Contact is not
// learnt as the carrier's target. A trunk disabled during a call still
// knows its carrier (R4-SHARED-HOST).
func TestTrunkOnSharedHost(t *testing.T) {
	s := newHopSCSCF(t)
	const pcscf, peer, probe = "198.51.100.137:5060", "198.51.100.137:5090", "sip:probe@192.0.2.99:5060"
	shared := config.Trunk{ID: "fs", Enabled: true, Address: peer, InboundIPs: []string{peer}}
	configure := func(enabled bool) *config.Trunk {
		cfg := config.Default()
		shared.Enabled = enabled
		cfg.Routing.Trunks = append(slices.Clone(s.Cfg().Routing.Trunks[:3]), shared)
		s.SetConfig(cfg)
		return cfg.Trunk("fs")
	}
	fs := configure(true)
	if tr := s.trunkFrom(netip.MustParseAddrPort(pcscf)); tr != nil {
		t.Errorf("the P-CSCF beside the peer is trunk %s's", tr.ID)
	}
	if tr := s.trunkFrom(netip.MustParseAddrPort(peer)); tr == nil || tr.ID != "fs" {
		t.Errorf("the peer is trunk %v's", tr)
	}
	if s.fromTrunkOf(hopRequest("INFO", probe, "x", "y", pcscf), fs) {
		t.Error("the P-CSCF beside the peer taken for its carrier")
	}
	if !s.fromTrunkOf(hopRequest("INFO", probe, "y", "x", peer), fs) {
		t.Error("the peer not taken for its carrier")
	}

	// A handset's call to the peer, which answered with tag y and does not
	// record-route.
	out := calls.Key("scscf", "fs-call", "orig")
	s.Calls.Start(&calls.Call{Key: out, CallID: "fs-call", Function: "scscf", Leg: "orig", FromTag: "x", Trunk: "fs"})
	s.Calls.Update(out, func(c *calls.Call) { c.Data["trunk"] = &trunkLeg{Trunk: "fs"} })
	s.notePeer(out, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(out, peerCallee+"y", true, false, "sip:fs@"+peer)
	leg := &trackedLeg{key: out, fromTag: "x"}
	toTrunk := "sip:" + peer
	for _, tc := range []struct {
		name, route string
		leg         *trackedLeg
	}{
		{"tracked, to the peer", ";trunk=fs", leg},
		{"untracked, to the peer", ";trunk=fs", nil},
		{"untracked, from the peer", ";term;ingress=fs", nil},
	} {
		m := hopRequest("INFO", probe, "x", "y", pcscf)
		m.Set(sip.HdrCallID, "fs-call")
		if tg, code, reason := s.dialogHop(context.Background(), m, m, hopRoute(t, tc.route), tc.leg); code != 0 || tg.NextHop != toTrunk {
			t.Errorf("%s, a rewritten Request-URI from the P-CSCF: %d %q next hop %q, want the trunk's %q", tc.name, code, reason, tg.NextHop, toTrunk)
		}
		// The rest of the shared host is not the trunk's either: only its
		// own port and the ports inbound_ips lists are (R5-PORT).
		for _, other := range []string{"sip:probe@198.51.100.137:9999", "sip:probe@198.51.100.137:22;transport=tcp"} {
			m := hopRequest("INFO", other, "x", "y", pcscf)
			m.Set(sip.HdrCallID, "fs-call")
			if tg, code, reason := s.dialogHop(context.Background(), m, m, hopRoute(t, tc.route), tc.leg); code != 0 || tg.NextHop != toTrunk {
				t.Errorf("%s, a rewritten Request-URI to %s: %d %q next hop %q, want the trunk's %q", tc.name, other, code, reason, tg.NextHop, toTrunk)
			}
		}
		m = hopRequest("INFO", "sip:fs@"+peer, "x", "y", pcscf)
		m.Set(sip.HdrCallID, "fs-call")
		if tg, code, reason := s.dialogHop(context.Background(), m, m, hopRoute(t, tc.route), tc.leg); code != 0 || tg.NextHop != "" {
			t.Errorf("%s, to the peer's own port: %d %q next hop %q, want its Request-URI", tc.name, code, reason, tg.NextHop)
		}
	}
	// The peer's own BYE to a core contact (an application server as the
	// caller) goes there.
	own := hopRequest("BYE", "sip:as1@198.51.100.133:7060", "y", "x", peer)
	if tg, code, _ := s.dialogHop(context.Background(), own, own, hopRoute(t, ";trunk=fs"), nil); code != 0 || tg.NextHop != "" {
		t.Errorf("the peer's own BYE: %d next hop %q", code, tg.NextHop)
	}
	// The handset's two steps: an UPDATE with the tags swapped and Contact
	// the probe, then an INFO to the probe.
	swapped := hopRequest("UPDATE", "sip:fs@"+peer, "y", "x", pcscf)
	swapped.Add(sip.HdrContact, "<"+probe+">")
	s.learnTargets(&proxy.Request{In: swapped, PoppedRoutes: hopRoute(t, ";trunk=fs")}, []trackedLeg{*leg})
	if p, _ := s.Calls.Value(out, peerCallee+"y").(peerSide); slices.Contains(p.Targets, targetKey(probe)) {
		t.Errorf("the handset named the peer's target: %v", p.Targets)
	}

	// Disabled during the call: no new call is the trunk's, its dialogs'
	// requests still are.
	fs = configure(false)
	if tr := s.trunkFrom(netip.MustParseAddrPort(peer)); tr != nil {
		t.Errorf("a disabled trunk took a request: %s", tr.ID)
	}
	if !s.fromTrunkOf(hopRequest("INFO", probe, "y", "x", peer), fs) || s.fromTrunkOf(hopRequest("INFO", probe, "x", "y", pcscf), fs) {
		t.Error("a trunk disabled during a call does not know its carrier alone")
	}

	// This node's application server on that host (an untracked dialog's
	// remote target is its Contact) is no carrier: an untracked BYE in a
	// call made, or in a call delivered, goes there, pinned to the address
	// checked, whether or not the trunk anchors media. The peer's own port
	// stays the carrier's (R5-PORT), and the rest of the host, this
	// node's, is no SIP server's (R5-LOOPBACK).
	s.Node.E.NewNode(sideFunction{name: "pcscf"}, proxy.NodeConfig{}).SetListeners([]*transport.Listener{listenerAt("UDP", pcscf, "")})
	s.Node.E.NewNode(sideFunction{name: "tas"}, proxy.NodeConfig{}).SetListeners([]*transport.Listener{listenerAt("UDP", "198.51.100.137:7060", "")})
	for _, anchored := range []bool{false, true} {
		shared.AnchorMedia = anchored
		configure(true)
		for _, route := range []string{";orig", ";term"} {
			bye := hopRequest("BYE", "sip:as1234@198.51.100.137:7060", "a", "b", pcscf)
			bye.Set(sip.HdrCallID, "bye-call")
			tg, code, reason := s.dialogHop(context.Background(), bye, bye, hopRoute(t, route), nil)
			dst := ""
			if tg.Dst != nil {
				dst = tg.Dst.Addr.String()
			}
			if code != 0 || dst != "198.51.100.137:7060" || tg.NextHop != "" {
				t.Errorf("anchored %v, %s: untracked BYE to a service beside the peer: %d %q dst %q next hop %q, want it pinned there",
					anchored, route, code, reason, dst, tg.NextHop)
			}
		}
		for _, to := range []string{"sip:x@" + peer, "sip:x@198.51.100.137:9999"} {
			bye := hopRequest("BYE", to, "a", "b", pcscf)
			if _, code, reason := s.dialogHop(context.Background(), bye, bye, hopRoute(t, ";orig"), nil); code != 403 {
				t.Errorf("anchored %v: untracked BYE to %s: %d %q, want 403", anchored, to, code, reason)
			}
		}
	}
}

// A trunk's own address takes in every port of its host, unless an
// ip:port entry of its inbound_ips names that host: the host is then
// shared, and only the trunk's own port (as written, else 5060, or 5061
// over TLS) and the listed ones are the trunk's (R5-PORT).
func TestTrunkHasAddr(t *testing.T) {
	shared := []string{"198.51.100.137:5090"}
	for _, tc := range []struct {
		name  string
		trunk config.Trunk
		addr  string
		want  bool
	}{
		{"own address, another port", config.Trunk{Address: "198.51.100.10:5060"}, "198.51.100.10:5099", true},
		{"own address, plain inbound entries", config.Trunk{Address: "203.0.113.21:5060", InboundIPs: []string{"203.0.113.21", "203.0.113.22"}}, "203.0.113.21:5099", true},
		{"own address, another host pinned", config.Trunk{Address: "198.51.100.10:5060", InboundIPs: []string{"192.0.2.50:5070"}}, "198.51.100.10:5099", true},
		{"another host's pinned port", config.Trunk{Address: "198.51.100.10:5060", InboundIPs: []string{"192.0.2.50:5070"}}, "192.0.2.50:5070", true},
		{"another host's other port", config.Trunk{Address: "198.51.100.10:5060", InboundIPs: []string{"192.0.2.50:5070"}}, "192.0.2.50:5080", false},
		{"shared host, the trunk's port", config.Trunk{Address: "198.51.100.137:5090", InboundIPs: shared}, "198.51.100.137:5090", true},
		{"shared host, another port", config.Trunk{Address: "198.51.100.137:5090", InboundIPs: shared}, "198.51.100.137:9999", false},
		{"shared host, the P-CSCF's port", config.Trunk{Address: "sip:198.51.100.137:5090;transport=tcp", InboundIPs: shared}, "198.51.100.137:5060", false},
		{"shared host, another listed port", config.Trunk{Address: "198.51.100.137:5090", InboundIPs: []string{"198.51.100.137:5090", "198.51.100.137:5091"}}, "198.51.100.137:5091", true},
		{"shared host, its address's port", config.Trunk{Address: "198.51.100.137:5092", InboundIPs: shared}, "198.51.100.137:5092", true},
		{"shared host, no port written", config.Trunk{Address: "198.51.100.137", Transport: "udp", InboundIPs: shared}, "198.51.100.137:5060", true},
		{"shared host, no port written, over TLS", config.Trunk{Address: "198.51.100.137", Transport: "tls", InboundIPs: shared}, "198.51.100.137:5061", true},
		{"shared host, no port written, over TLS, 5060", config.Trunk{Address: "198.51.100.137", Transport: "tls", InboundIPs: shared}, "198.51.100.137:5060", false},
		{"shared host, a range taking it in", config.Trunk{Address: "198.51.100.137:5090", InboundIPs: []string{"198.51.100.137:5090", "198.51.100.128/25"}}, "198.51.100.137:9999", true},
		{"shared host, IPv4-mapped", config.Trunk{Address: "198.51.100.137:5090", InboundIPs: []string{"[::ffff:198.51.100.137]:5090"}}, "198.51.100.137:9999", false},
		{"shared IPv6 host, another port", config.Trunk{Address: "[2001:db8::5]:5090", InboundIPs: []string{"[2001:db8::5]:5090"}}, "[2001:db8::5]:5060", false},
		{"shared IPv6 host, the trunk's port", config.Trunk{Address: "[2001:db8::5]:5090", InboundIPs: []string{"[2001:db8::5]:5090"}}, "[2001:db8::5]:5090", true},
		{"a name: its inbound entries", config.Trunk{Address: "sbc.carrier.example", InboundIPs: []string{"203.0.113.0/28"}}, "203.0.113.9:5099", true},
	} {
		if got := trunkHasAddr(tc.trunk, netip.MustParseAddrPort(tc.addr)); got != tc.want {
			t.Errorf("%s: %s is the trunk's %v, want %v", tc.name, tc.addr, got, tc.want)
		}
	}
}

// A BYE in a dialog this node does not track (set up before a restart, or
// swept) still ends the dialog at the far end, but goes only where the
// dialog's other requests may, as an originating request routed by DNS
// does: pinned to the address checked, never to an address no SIP server
// has, nor to a carrier other than one that may have called (R4-BYE).
func TestDialogHopUntrackedBye(t *testing.T) {
	s := newHopSCSCF(t)
	const core = "198.51.100.137:5060"
	orig, term, vm := hopRoute(t, ";orig"), hopRoute(t, ";term"), hopRoute(t, ";vm")
	for _, tc := range []struct {
		name, ruri string
		popped     []sip.Addr
		code       int
		dst        string // the pinned destination, if any
	}{
		{"to a link-local address", "sip:x@169.254.0.1", orig, 403, ""},
		{"to a link-local IPv6 address", "sip:x@[fe80::1]:5060", orig, 403, ""},
		{"to a multicast address", "sip:x@224.0.1.75", orig, 403, ""},
		{"to the unspecified address", "sip:x@0.0.0.0", orig, 403, ""},
		{"to a carrier's address", "sip:x@198.51.100.10", orig, 403, ""},
		{"to a carrier's inbound range", "sip:x@203.0.113.9", orig, 403, ""},
		{"to a carrier's host", "sip:x@SBC.carrier.example", orig, 403, ""},
		{"to a carrier's host, fully qualified", "sip:x@sbc.carrier.example.", orig, 403, ""},
		{"to loopback", "sip:x@127.0.0.1:15066", orig, 403, ""},
		{"to loopback, IPv4-mapped", "sip:x@[::ffff:127.0.0.1]:5432;transport=tcp", orig, 403, ""},
		{"a delivered call, to loopback", "sip:x@[::1]:3868", term, 403, ""},
		{"to an anchored carrier", "sip:x@198.51.100.30", orig, 403, ""},
		{"to a zoned address", "sip:x@[::%25lo]:5432;transport=tcp", orig, 403, ""},
		{"to a zoned global address", "sip:x@[2001:db8::140%25eth0]:22", orig, 403, ""},
		{"a delivered call, to a zoned address", "sip:x@[::%25a]:3868;transport=tcp", term, 403, ""},
		{"voicemail, to a zoned address", "sip:x@[::%25a]:5432;transport=tcp", vm, 403, ""},
		{"to the broadcast address", "sip:x@255.255.255.255:500", orig, 403, ""},
		{"to a reserved address", "sip:x@240.0.0.1", orig, 403, ""},
		{"to 0.0.0.0/8", "sip:x@0.0.0.1:5060", orig, 403, ""},
		{"not a SIP URI", "tel:+442079460000", orig, 416, ""},
		{"outside", "sip:srv@192.0.2.80:5070", orig, 0, "192.0.2.80:5070"},
		{"in the core", "sip:tas@198.51.100.133:7060", orig, 0, "198.51.100.133:7060"},
		{"to a carrier that called, media not anchored", "sip:x@198.51.100.10", term, 0, "198.51.100.10:5060"},
		{"to a carrier that called, by name", "sip:x@sbc.carrier.example;transport=tcp", term, 0, "192.0.2.40:5060"},
		{"to a carrier that called, by its fully qualified name", "sip:x@SBC.carrier.example.;transport=tcp", term, 0, "192.0.2.40:5060"},
		{"to a carrier that called, media anchored", "sip:x@198.51.100.30", term, 403, ""},
		{"a delivered call to a link-local address", "sip:x@169.254.0.1", term, 403, ""},
		{"a delivered call, outside", "sip:caller@192.0.2.70", term, 0, "192.0.2.70:5060"},
		{"to a carrier whose call went to voicemail", "sip:x@198.51.100.10", vm, 0, "198.51.100.10:5060"},
		{"voicemail, to a link-local address", "sip:x@169.254.0.1", vm, 403, ""},
		{"voicemail, to the platform", "sip:vm@198.51.100.150:5070", vm, 0, "198.51.100.150:5070"},
	} {
		m := hopRequest("BYE", tc.ruri, "a", "b", core)
		m.Set(sip.HdrCallID, "bye-call")
		tg, code, reason := s.dialogHop(context.Background(), m, m, tc.popped, nil)
		dst := ""
		if tg.Dst != nil {
			dst = tg.Dst.Addr.String()
		}
		if code != tc.code || dst != tc.dst || tg.NextHop != "" {
			t.Errorf("untracked BYE %s: %d %q dst %q next hop %q, want %d dst %q", tc.name, code, reason, dst, tg.NextHop, tc.code, tc.dst)
		}
	}
	// Only a BYE clears a call diverted to voicemail at such a carrier.
	m := hopRequest("UPDATE", "sip:x@198.51.100.10", "a", "b", core)
	if _, code, _ := s.dialogHop(context.Background(), m, m, vm, nil); code != 403 {
		t.Errorf("untracked UPDATE to a carrier whose call went to voicemail: %d, want 403", code)
	}
}
