package scscf

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// hopWant is what dialogHop is to do with a request: refuse it with code
// (and why, when given), or forward it to nextHop, or by its Request-URI
// pinned to dst ("" for nothing pinned) and then to alts.
type hopWant struct {
	code    int
	why     string
	nextHop string
	dst     string
	alts    []string
}

func checkHop(t *testing.T, s *SCSCF, name string, m *sip.Message, popped []sip.Addr, leg *trackedLeg, w hopWant) {
	t.Helper()
	tg, code, reason := s.dialogHop(context.Background(), m, m, popped, leg)
	dst := ""
	if tg.Dst != nil {
		dst = tg.Dst.Proto + " " + tg.Dst.Addr.String()
	}
	var alts []string
	for _, a := range tg.DstAlts {
		alts = append(alts, a.Proto+" "+a.Addr.String())
	}
	if code != w.code || w.why != "" && reason != w.why || tg.NextHop != w.nextHop || dst != w.dst || !slices.Equal(alts, w.alts) {
		t.Errorf("%s: %d %q next hop %q dst %q alts %q, want %d %q next hop %q dst %q alts %q",
			name, code, reason, tg.NextHop, dst, alts, w.code, w.why, w.nextHop, w.dst, w.alts)
	}
}

// hostOf is a host lookup giving these addresses (with their prefix
// lengths) and loopback.
func hostOf(prefixes ...string) func() ([]net.Addr, error) {
	return func() ([]net.Addr, error) {
		addrs, _ := loopbackOnly()
		for _, p := range prefixes {
			pp := netip.MustParsePrefix(p)
			addrs = append(addrs, &net.IPNet{IP: pp.Addr().AsSlice(), Mask: net.CIDRMask(pp.Bits(), pp.Addr().BitLen())})
		}
		return addrs, nil
	}
}

// A request that may go to a carrier in a dialog this node does not track
// (a BYE in an application server's dialog, a request to the carrier that
// called, whose media is not anchored), or across a trunk to the carrier,
// goes to that carrier's own addresses only, pinned there: never to an
// address no SIP server has, nor to loopback or this node's other
// services, but for exactly the trunk's endpoint, a carrier beside this
// node. Across the trunk, a request for anywhere else there goes to the
// trunk's address (R6-CARRIER-EXITS).
func TestCarrierExits(t *testing.T) {
	s := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", ""), listenerAt("TCP", "198.51.100.140:6060", "")},
	})
	s.hostAddrs.setLookup(hostOf("198.51.100.140/25"))
	cfg := config.Default()
	cfg.Routing.Trunks = append(slices.Clone(s.Cfg().Routing.Trunks),
		config.Trunk{ID: "lo", Enabled: true, Address: "127.0.0.1:5080", InboundIPs: []string{"127.0.0.1"}},
		config.Trunk{ID: "here", Enabled: true, Address: "198.51.100.140:5090"})
	s.SetConfig(cfg)
	const core = "198.51.100.137:5060"
	for _, tc := range []struct {
		route, method string
	}{
		{";as", "BYE"}, {"", "BYE"}, {";term", "INFO"}, {";term", "BYE"}, {";vm", "BYE"},
	} {
		popped := hopRoute(t, tc.route)
		at := func(what string) string { return tc.route + " " + tc.method + ", " + what }
		req := func(ruri string) *sip.Message { return hopRequest(tc.method, ruri, "b", "a", core) }
		checkHop(t, s, at("loopback, another port"), req("sip:x@127.0.0.1:5432;transport=tcp"), popped, nil, hopWant{code: 403})
		checkHop(t, s, at("loopback, the trunk's endpoint"), req("sip:x@127.0.0.1:5080"), popped, nil, hopWant{dst: "UDP 127.0.0.1:5080"})
		checkHop(t, s, at("loopback, the trunk's port over TCP"), req("sip:x@127.0.0.1:5080;transport=tcp"), popped, nil, hopWant{code: 403})
		checkHop(t, s, at("this node, another port"), req("sip:x@198.51.100.140:22;transport=tcp"), popped, nil, hopWant{code: 403})
		checkHop(t, s, at("this node, the trunk's endpoint"), req("sip:x@198.51.100.140:5090"), popped, nil, hopWant{dst: "UDP 198.51.100.140:5090"})
		// A name as DNS takes it, at the address the hosts table gives it,
		// which the carrier's is.
		checkHop(t, s, at("by its name, fully qualified"), req("sip:x@SBC.CARRIER.EXAMPLE.:22;transport=tcp"), popped, nil, hopWant{dst: "TCP 192.0.2.40:22"})
		checkHop(t, s, at("the carrier"), req("sip:x@198.51.100.10"), popped, nil, hopWant{dst: "UDP 198.51.100.10:5060"})
	}

	// Across the trunk: a URI that names the carrier at a place refused goes
	// to the trunk's address.
	for _, tc := range []struct {
		name, route, ruri string
		w                 hopWant
	}{
		{"loopback, another port", ";trunk=lo", "sip:x@127.0.0.1:5432;transport=tcp", hopWant{nextHop: "sip:127.0.0.1:5080"}},
		{"loopback, the trunk's endpoint", ";trunk=lo", "sip:x@127.0.0.1:5080", hopWant{dst: "UDP 127.0.0.1:5080"}},
		{"this node, another port", ";trunk=here", "sip:x@198.51.100.140:22;transport=tcp", hopWant{nextHop: "sip:198.51.100.140:5090"}},
		{"this node, the trunk's endpoint", ";trunk=here", "sip:x@198.51.100.140:5090", hopWant{dst: "UDP 198.51.100.140:5090"}},
		{"another carrier beside this node", ";trunk=a", "sip:x@127.0.0.1:5432;transport=tcp", hopWant{nextHop: "sip:198.51.100.10:5060"}},
		{"the carrier by name, fully qualified", ";term;ingress=b", "sip:x@SBC.CARRIER.EXAMPLE.:22;transport=tcp", hopWant{dst: "TCP 192.0.2.40:22"}},
	} {
		checkHop(t, s, "across a trunk, "+tc.name, hopRequest("INFO", tc.ruri, "a", "b", core), hopRoute(t, tc.route), nil, tc.w)
	}
}

// A remote target a party of a tracked leg gave is where the other party's
// requests go only if a request routed by DNS may go there, and they are
// pinned to it: a party cannot send them to loopback, this node's other
// services, an address no SIP server has, or a carrier outside the trunk
// path. A carrier whose media is not anchored is a party of the calls it
// makes, and the target it gave stays its own. Across a trunk, a target
// the carrier gave that is refused takes a request to the trunk's address
// (R6-PARTY-TARGETS).
func TestPartyTargets(t *testing.T) {
	s := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", "")},
		"tas":   {listenerAt("UDP", "198.51.100.140:7060", "")},
	})
	s.hostAddrs.setLookup(hostOf("198.51.100.140/25"))
	const core = "198.51.100.137:5060"
	// A handset's call that another network's party answered with a
	// Contact, then refreshed it any number of times.
	orig := calls.Key("scscf", "party-call", "orig")
	s.Calls.Start(&calls.Call{Key: orig, CallID: "party-call", Function: "scscf", Leg: "orig", FromTag: "a"})
	s.notePeer(orig, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	leg := &trackedLeg{key: orig, fromTag: "a"}
	origRoute := hopRoute(t, ";orig")
	for _, tc := range []struct {
		name, target string
		w            hopWant
	}{
		{"loopback", "sip:x@127.0.0.1:5432;transport=tcp", hopWant{code: 403, why: "Forbidden (a loopback address)"}},
		{"a zoned address", "sip:x@[::%25a]:5432;transport=tcp", hopWant{code: 403, why: noServerWhy}},
		{"this node's other services", "sip:x@198.51.100.140:22", hopWant{code: 403, why: "Forbidden (this node's address outside its SIP listeners)"}},
		{"a carrier", "sip:x@198.51.100.10", hopWant{code: 403, why: "Forbidden (carriers are reached through the routing rules)"}},
		{"a carrier by name", "sip:x@sbc.carrier.example", hopWant{code: 403}},
		{"loopback through NAT64", "sip:x@[64:ff9b::7f00:1]:5432", hopWant{code: 403}},
		{"another network's server", "sip:srv@192.0.2.80:5060", hopWant{dst: "UDP 192.0.2.80:5060"}},
		{"this node's TAS", "sip:as-dlg@198.51.100.140:7060", hopWant{dst: "UDP 198.51.100.140:7060"}},
	} {
		s.notePeer(orig, peerCallee+"b", true, false, tc.target)
		checkHop(t, s, "tracked, "+tc.name, hopRequest("INFO", tc.target, "a", "b", core), origRoute, leg, tc.w)
		// The same with tags the leg does not have: held to its parties.
		m := hopRequest("BYE", tc.target, "z", "b", core)
		m.Set(sip.HdrCallID, "party-call")
		checkHop(t, s, "held, "+tc.name, m, origRoute, nil, tc.w)
	}
	// (Held indeed: to a target no party gave, where an untracked request
	// would go.)
	m := hopRequest("BYE", "sip:srv@192.0.2.81:5060", "z", "b", core)
	m.Set(sip.HdrCallID, "party-call")
	checkHop(t, s, "held, a target no party gave", m, origRoute, nil, hopWant{code: 403, why: "Forbidden (Request-URI is not the dialog's remote target)"})

	// A call the carrier of trunk a made, its media not anchored: the
	// handset's requests go to the target the carrier gave, pinned.
	term := calls.Key("scscf", "carrier-call", "term")
	s.Calls.Start(&calls.Call{Key: term, CallID: "carrier-call", Function: "scscf", Leg: "term", FromTag: "c"})
	s.notePeer(term, peerCaller, true, false, "sip:+441@198.51.100.10:5060")
	s.notePeer(term, peerCallee+"h", true, true, "sip:ue@203.0.113.201:5060")
	termLeg := &trackedLeg{key: term, fromTag: "c"}
	for _, method := range []string{"BYE", "INVITE", "INFO"} {
		checkHop(t, s, "to the carrier that called, "+method, hopRequest(method, "sip:+441@198.51.100.10:5060", "h", "c", core), hopRoute(t, ";term"), termLeg,
			hopWant{dst: "UDP 198.51.100.10:5060"})
	}

	// Across a trunk: the carrier's target, wherever it is but where no
	// relayed request goes.
	toCarrier := calls.Key("scscf", "trunk-call", "orig")
	s.Calls.Start(&calls.Call{Key: toCarrier, CallID: "trunk-call", Function: "scscf", Leg: "orig", FromTag: "x", Trunk: "a"})
	s.notePeer(toCarrier, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	trunkLeg := &trackedLeg{key: toCarrier, fromTag: "x"}
	for _, tc := range []struct {
		name, target string
		w            hopWant
	}{
		{"another of its servers", "sip:+442079460000@192.0.2.46:5060", hopWant{dst: "UDP 192.0.2.46:5060"}},
		{"loopback", "sip:x@127.0.0.1:5432;transport=tcp", hopWant{nextHop: "sip:198.51.100.10:5060"}},
		{"this node's other services", "sip:x@198.51.100.140:22;transport=tcp", hopWant{nextHop: "sip:198.51.100.10:5060"}},
		{"a zoned address", "sip:x@[::%25a]:5432;transport=tcp", hopWant{nextHop: "sip:198.51.100.10:5060"}},
	} {
		s.notePeer(toCarrier, peerCallee+"y", true, false, tc.target)
		checkHop(t, s, "across a trunk, the carrier's target at "+tc.name, hopRequest("INFO", tc.target, "x", "y", core), hopRoute(t, ";trunk=a"), trunkLeg, tc.w)
	}
}

// A trunk configured by name is the carrier at every address its name
// resolves to (through the engine's resolver, a pool here): a request
// routed by DNS goes to none of them, by whatever name. The requests never
// look the name up: they read what the last lookups gave (watchTrunkEnds:
// TestTrunkNameLookups). A failed lookup keeps the addresses known; with
// none known, the name alone is the carrier's (R6-NAME-TRUNKS,
// R7-TRUNK-LOOKUPS).
func TestTrunkNameAddresses(t *testing.T) {
	var lookups atomic.Int32
	var at atomic.Pointer[string]
	pool := func(host string, port int, proto, key string) ([]transport.Target, bool) {
		if host != "sbc.carrier.example" {
			return nil, false
		}
		lookups.Add(1)
		a := at.Load()
		if a == nil {
			return nil, true // does not resolve
		}
		return []transport.Target{{Proto: proto, Addr: netip.AddrPortFrom(netip.MustParseAddr(*a), 5060)}}, true
	}
	set := func(a string) { at.Store(&a) }
	refresh := func(s *SCSCF) { s.refreshTrunkEnds(context.Background()) }
	byRequests := func(name string) {
		t.Helper()
		if n := lookups.Swap(0); n != 0 {
			t.Errorf("%s: %d lookups of the trunk's name by requests", name, n)
		}
	}
	s := newHopSCSCF(t)
	s.Node.E.Res.SetPools(pool)
	set("192.0.2.41")
	s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts), proxy.HostEntry{Host: "other.example", Addresses: []string{"192.0.2.41"}}))
	refresh(s)
	if n := lookups.Swap(0); n != 1 {
		t.Errorf("%d lookups of the trunk's name, want 1", n)
	}
	checkOffnet(t, "the name's address", s, map[string]int{
		"sip:x@192.0.2.41":      403,
		"sip:x@192.0.2.41:5099": 403,
		"sip:x@other.example":   403,
		"sip:x@192.0.2.42":      0,
	})
	byRequests("the name's address")
	// Moved: known once the name is looked up again.
	set("192.0.2.42")
	checkOffnet(t, "moved, not looked up yet", s, map[string]int{"sip:x@192.0.2.41": 403, "sip:x@192.0.2.42": 0})
	byRequests("moved, not looked up yet")
	refresh(s)
	lookups.Store(0)
	checkOffnet(t, "moved", s, map[string]int{"sip:x@192.0.2.41": 0, "sip:x@192.0.2.42": 403})
	byRequests("moved")
	// A failed lookup keeps them.
	at.Store(nil)
	refresh(s)
	lookups.Store(0)
	checkOffnet(t, "not resolving", s, map[string]int{"sip:x@192.0.2.42": 403, "sip:x@192.0.2.42:5070": 403})
	byRequests("not resolving")
	// What is kept is for the trunks configured.
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "a", Enabled: true, Address: "198.51.100.10:5060"}}
	s.SetConfig(cfg)
	refresh(s)
	if m := *s.trunkEnds.known.Load(); len(m) != 0 {
		t.Errorf("kept %v for a trunk no longer configured", m)
	}

	// None known: the name alone, and no lookup by the requests.
	fresh := newHopSCSCF(t)
	fresh.trunkEnds.known.Store(nil)
	fresh.Node.E.Res.SetPools(pool)
	checkOffnet(t, "not looked up yet", fresh, map[string]int{"sip:x@192.0.2.40": 0, "sip:x@sbc.carrier.example": 403})
	byRequests("not looked up yet")
	refresh(fresh)
	lookups.Store(0)
	checkOffnet(t, "never resolved", fresh, map[string]int{"sip:x@192.0.2.42": 0, "sip:x@sbc.carrier.example": 403, "sip:x@192.0.2.43": 0})
	byRequests("never resolved")

	// A host the trunk shares (an ip:port entry names its address) is the
	// carrier's at the port its name resolves with only.
	shared := newHopSCSCF(t)
	shared.Node.E.Res.SetPools(pool)
	set("192.0.2.47")
	cfg = config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "b", Enabled: true, Address: "sip:sbc.carrier.example;transport=tcp", InboundIPs: []string{"192.0.2.47:5070"}}}
	shared.SetConfig(cfg)
	refresh(shared)
	checkOffnet(t, "a shared host", shared, map[string]int{"sip:x@192.0.2.47": 403, "sip:x@192.0.2.47:5070": 403, "sip:x@192.0.2.47:5080": 0})
}

// An application server beside this node at a port where no SIP listener
// of its is (one an iFC or tas.name names) keeps its dialogs: a request in
// one goes to exactly the endpoint where this node sends the server its
// initial requests, over that transport, and to no other port of this
// node (R6-AS-ENDPOINT).
func TestASEndpoint(t *testing.T) {
	s := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", "")},
		"tas":   {listenerAt("UDP", "198.51.100.140:7060", "")},
	})
	s.hostAddrs.setLookup(hostOf("198.51.100.140/25"))
	s.Reg = registrar.New()
	s.Reg.SetUnregistered("sip:alice@ims.example", "alice@ims.example", nil, &ifc.Subscription{Profiles: []ifc.ServiceProfile{{
		Identities: []ifc.PublicIdentity{{URI: "sip:alice@ims.example"}},
		IFCs:       []ifc.IFC{{Priority: 1, AS: ifc.AppServer{ServerName: "sip:198.51.100.140:5096"}}},
	}}})
	const core = "198.51.100.137:5060"
	as := hopRoute(t, ";as")
	for _, method := range []string{"SUBSCRIBE", "BYE", "INFO"} {
		checkHop(t, s, "the server's endpoint, "+method, hopRequest(method, "sip:fs@198.51.100.140:5096", "a", "b", core), as, nil,
			hopWant{dst: "UDP 198.51.100.140:5096"})
		checkHop(t, s, "another port, "+method, hopRequest(method, "sip:fs@198.51.100.140:22", "a", "b", core), as, nil,
			hopWant{code: 403, why: "Forbidden (this node's address outside its SIP listeners)"})
		checkHop(t, s, "the server's port over TCP, "+method, hopRequest(method, "sip:fs@198.51.100.140:5096;transport=tcp", "a", "b", core), as, nil,
			hopWant{code: 403})
	}
	// Not for a request whose parties have no such server.
	m := hopRequest("SUBSCRIBE", "sip:fs@198.51.100.140:5096", "a", "b", core)
	m.Set(sip.HdrFrom, "<sip:mallory@ims.example>;tag=a")
	checkHop(t, s, "another user's", m, as, nil, hopWant{code: 403})
	// A tracked leg the server answered.
	key := calls.Key("scscf", "fs-call", legAS)
	s.Calls.Start(&calls.Call{Key: key, CallID: "fs-call", Function: "scscf", Leg: legAS, FromTag: "a"})
	s.notePeer(key, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(key, peerCallee+"b", true, false, "sip:fs@198.51.100.140:5096")
	tracked := hopRequest("INFO", "sip:fs@198.51.100.140:5096", "a", "b", core)
	tracked.Set(sip.HdrCallID, "fs-call")
	checkHop(t, s, "tracked, the server's Contact", tracked, as, &trackedLeg{key: key, fromTag: "a"}, hopWant{dst: "UDP 198.51.100.140:5096"})

	// A lab whose listeners are all on loopback, its application server on
	// another address of the host.
	lab := newHostSCSCF(t, map[string][]*transport.Listener{"scscf": {listenerAt("UDP", "127.0.0.1:6060", "")}})
	lab.hostAddrs.setLookup(hostOf("192.0.2.45/24"))
	cfg := config.Default()
	cfg.Routing.Trunks = lab.Cfg().Routing.Trunks
	cfg.TAS.Enabled, cfg.TAS.Name = true, "sip:192.0.2.45:5090"
	lab.SetConfig(cfg)
	checkHop(t, lab, "a lab's server, a refresh", hopRequest("SUBSCRIBE", "sip:as-dlg@192.0.2.45:5090", "a", "b", core), as, nil,
		hopWant{dst: "UDP 192.0.2.45:5090"})
	checkHop(t, lab, "a lab's server, another port", hopRequest("SUBSCRIBE", "sip:as-dlg@192.0.2.45:22", "a", "b", core), as, nil, hopWant{code: 403})
	checkOffnet(t, "a lab's server by DNS", lab, map[string]int{"sip:conf@192.0.2.45:5090": 0, "sip:conf@192.0.2.45:5432": 403})
}

// An application server's name, or a name of the core, with an address a
// request may not go to keeps its others: the request is pinned to the
// first allowed one and fails over to the rest in order, as a request to a
// name does; it is refused only when none is allowed (R6-AS-PIN).
func TestASPin(t *testing.T) {
	s := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", "")},
		"smsc":  {listenerAt("UDP", "198.51.100.140:5070", "")},
		"pcscf": {listenerAt("UDP", "[2001:db8::140]:5060", "")},
	})
	s.hostAddrs.setLookup(hostOf("198.51.100.140/25", "2001:db8::140/64"))
	cfg := config.Default()
	cfg.Routing.Trunks = s.Cfg().Routing.Trunks
	cfg.SMS.Enabled, cfg.SMS.Name = true, "sip:smsc.example:5070"
	cfg.TAS.Enabled, cfg.TAS.Name = true, "sip:as.example.net:7080"
	s.SetConfig(cfg)
	s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts),
		proxy.HostEntry{Host: "smsc.example", Addresses: []string{"198.51.100.140", "2001:db8::140"}},
		proxy.HostEntry{Host: "as.example.net", Addresses: []string{"192.0.2.66", "192.0.2.67", "tcp:192.0.2.68"}},
		proxy.HostEntry{Host: "core.example", Addresses: []string{"198.51.100.140", "240.0.0.1", "192.0.2.99", "198.51.100.150"}},
		proxy.HostEntry{Host: "this.example", Addresses: []string{"198.51.100.140", "240.0.0.1", "192.0.2.99"}},
	))
	const core = "198.51.100.137:5060"
	as := hopRoute(t, ";as")
	for _, method := range []string{"INFO", "BYE"} {
		// Where this node sends the SMS server its initial requests, both
		// addresses: the first, then the other.
		checkHop(t, s, "the SMS server, dual-stack, "+method, hopRequest(method, "sip:x@smsc.example:5070", "a", "b", core), as, nil,
			hopWant{dst: "UDP 198.51.100.140:5070", alts: []string{"UDP [2001:db8::140]:5070"}})
		// Another port of that name: only its SIP listener's address.
		checkHop(t, s, "the SMS server's name, another port, "+method, hopRequest(method, "sip:x@smsc.example:6060", "a", "b", core), as, nil,
			hopWant{dst: "UDP 198.51.100.140:6060"})
		checkHop(t, s, "the application server, three addresses, "+method, hopRequest(method, "sip:x@as.example.net:7090", "a", "b", core), as, nil,
			hopWant{dst: "UDP 192.0.2.66:7090", alts: []string{"UDP 192.0.2.67:7090", "TCP 192.0.2.68:7090"}})
		// A name of the core: its addresses no SIP server has, outside the
		// core or at this node's other services are dropped.
		checkHop(t, s, "a name of the core, "+method, hopRequest(method, "sip:x@core.example:5060", "a", "b", core), as, nil,
			hopWant{dst: "UDP 198.51.100.150:5060"})
		checkHop(t, s, "a name with no address allowed, "+method, hopRequest(method, "sip:x@this.example:22", "a", "b", core), as, nil,
			hopWant{code: 403, why: "Forbidden (this node's address outside its SIP listeners)"})
	}
	// A request routed by DNS has every address of the name checked, and
	// fails over to them in order.
	s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts), proxy.HostEntry{Host: "far.example", Addresses: []string{"192.0.2.80", "192.0.2.81"}}))
	checkHop(t, s, "an untracked dialog's far end by DNS", hopRequest("INFO", "sip:x@far.example", "a", "b", core), hopRoute(t, ";orig"), nil,
		hopWant{dst: "UDP 192.0.2.80:5060", alts: []string{"UDP 192.0.2.81:5060"}})
}

// A refresh of this host's addresses is done by the one request that finds
// them old, while the others use those known: none waits for another's
// read of the interfaces, and none holds a lock while reading
// (R6-SNAPSHOT).
func TestHostAddrsRefresh(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.161")
	release := make(chan struct{})
	var reads atomic.Int32
	h := &hostAddrs{}
	h.setLookup(func() ([]net.Addr, error) {
		if reads.Add(1) > 1 {
			<-release
		}
		return []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.161"), Mask: net.CIDRMask(24, 32)}}, nil
	})
	if !h.has(addr) {
		t.Fatal("first read")
	}
	expire(h)
	refreshed := make(chan bool)
	go func() { refreshed <- h.has(addr) }()
	for reads.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	// The refresh is under way: others use the snapshot they have.
	done := make(chan bool)
	go func() { done <- h.has(addr) && h.broadcast(netip.MustParseAddr("198.51.100.255")) }()
	select {
	case ok := <-done:
		if !ok {
			t.Error("the addresses known were not used during a refresh")
		}
	case <-time.After(2 * time.Second):
		t.Error("a request waited for another's read of the interfaces")
	}
	close(release)
	if !<-refreshed {
		t.Error("the refresh lost the addresses")
	}
	if n := reads.Load(); n != 2 {
		t.Errorf("%d reads, want 2", n)
	}
}

// The hop tests see a host with loopback addresses only, whatever host
// runs them, and a test that gives other addresses after a first read has
// them at once (R6-TEST-STUBS).
func TestHostStubs(t *testing.T) {
	s := newHopSCSCF(t)
	if s.hostAddrs.lookup == nil {
		t.Fatal("newHopSCSCF reads the interfaces of the host running the test")
	}
	addrs, err := s.hostAddrs.lookup()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if p, ok := a.(*net.IPNet); !ok || !p.IP.IsLoopback() {
			t.Errorf("newHopSCSCF's host has %v", a)
		}
	}
	addr := netip.MustParseAddr("192.0.2.46")
	if s.hostAddrs.has(addr) {
		t.Fatal("an address of no interface")
	}
	s.hostAddrs.setLookup(hostOf("192.0.2.46/24"))
	if !s.hostAddrs.has(addr) || !s.hostAddrs.broadcast(netip.MustParseAddr("192.0.2.255")) {
		t.Error("addresses given after a first read are not used")
	}
}

// A SIP listener takes the requests of its own transport only: another
// service may have its port over the other protocol, also beside a
// listener bound to every address, where loopback is not otherwise
// reachable (R6-PROTO).
func TestHostAddrTransport(t *testing.T) {
	node := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", ""), listenerAt("TCP", "198.51.100.140:6060", "")},
		"tas":   {listenerAt("UDP", "198.51.100.140:7080", "")},
		"acc":   {listenerAt("TLS", "198.51.100.140:5061", ""), listenerAt("WSS", "198.51.100.140:7443", "")},
		"pcscf": {listenerAt("UDP", "198.51.100.142:5062", "203.0.113.140")},
	})
	node.Node.E.Res.SetHosts(append(slices.Clone(hopHosts), proxy.HostEntry{Host: "tas.example", Addresses: []string{"tcp:198.51.100.140:7080"}}))
	checkOffnet(t, "transports", node, map[string]int{
		"sip:x@198.51.100.140:7080":               0,
		"sip:x@198.51.100.140:7080;transport=tcp": 403,
		"sips:x@198.51.100.140:7080":              403,
		"sip:x@tas.example:7080":                  403,
		"sip:x@198.51.100.140:6060;transport=tcp": 0,
		"sip:x@198.51.100.140:6060;transport=tls": 403,
		"sips:x@198.51.100.140:5061":              0,
		"sip:x@198.51.100.140:5061;transport=tcp": 0, // a TCP port of a SIP listener
		"sip:x@198.51.100.140:5061":               403,
		"sip:x@198.51.100.140:7443;transport=ws":  403,
		"sip:x@203.0.113.140:5062":                0,
		"sip:x@203.0.113.140:5062;transport=tcp":  403,
	})
	wild := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "127.0.0.1:6060", "")},
		"pcscf": {listenerAt("UDP", "0.0.0.0:5060", "198.51.100.160")},
	})
	wild.hostAddrs.setLookup(hostOf("198.51.100.161/24"))
	checkOffnet(t, "a UDP listener bound to every address", wild, map[string]int{
		"sip:x@127.0.0.1:5060":                    0,
		"sip:x@127.0.0.9:5060":                    0,
		"sip:x@127.0.0.1:5060;transport=tcp":      403,
		"sip:x@127.0.0.9:5060;transport=tcp":      403,
		"sip:x@198.51.100.161:5060;transport=tcp": 403,
		"sip:x@198.51.100.161:5060":               0,
	})
}

// An IPv6 address that stands for an IPv4 one is checked as that IPv4
// address, or refused where that cannot be done: the IPv4-compatible and
// IPv4-translated forms, and NAT64's local-use prefix. Through NAT64's
// well-known prefix and 6to4, the IPv4 address must be one on the internet
// and not this node's but at its SIP listeners (R6-V6-EMBED).
func TestEmbeddedIPv4(t *testing.T) {
	s := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", "")},
		"pcscf": {listenerAt("UDP", "[2001:db8::140]:5060", "")},
	})
	checkOffnet(t, "embedded IPv4", s, map[string]int{
		"sip:x@[::127.0.0.1]:5432;transport=tcp": 403,
		"sip:x@[::198.51.100.140]:22":            403,
		"sip:x@[::192.0.2.80]:5060":              403,
		"sip:x@[::ffff:0:7f00:1]:5432":           403,
		"sip:x@[::ffff:0:c000:250]:5060":         403,
		"sip:x@[64:ff9b::7f00:1]:5432":           403,
		"sip:x@[64:ff9b::c633:648c]:22":          403, // this node's 198.51.100.140
		"sip:x@[64:ff9b::a14:5]:5060":            403, // a private address
		"sip:x@[64:ff9b::6440:1]:5060":           403, // a shared address
		"sip:x@[64:ff9b::ffff:ffff]:500":         403,
		"sip:x@[64:ff9b:1::c000:250]:5060":       403, // local-use
		"sip:x@[2002:7f00:1::1]:5432":            403,
		"sip:x@[2002:c633:648c::1]:22":           403,
		"sip:x@[64:ff9b::c633:648c]:6060":        0, // its SIP listener
		"sip:x@[64:ff9b::c000:250]:5060":         0, // 192.0.2.80, outside
		"sip:x@[2002:c000:250::1]:5060":          0,
		"sip:x@[::1]:5060":                       403,
		"sip:x@[2001:db8::140]:5060":             0,
		"sip:x@[2001:db8::80]:5060":              0,
	})
}

// The first address of each IPv4 network of this host, /30 or wider, is a
// broadcast address to Linux before 5.14, as the last one is to any: a
// request to either would reach every host of the link (R6-NETADDR).
func TestNetworkAddresses(t *testing.T) {
	s := newHostSCSCF(t, map[string][]*transport.Listener{"scscf": {listenerAt("UDP", "198.51.100.140:6060", "")}})
	s.hostAddrs.setLookup(hostOf("198.51.100.140/24", "192.0.2.201/30", "192.0.2.120/31"))
	checkOffnet(t, "network addresses", s, map[string]int{
		"sip:x@198.51.100.0:500":   403,
		"sip:x@198.51.100.255:500": 403,
		"sip:x@192.0.2.200:51832":  403,
		"sip:x@192.0.2.203:51832":  403,
		"sip:srv@192.0.2.202:5060": 0,
		"sip:srv@192.0.2.121:5060": 0, // a /31 has neither
		"sip:srv@198.51.100.1":     0,
	})
}
