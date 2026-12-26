package scscf

import (
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// newExitSCSCF is an S-CSCF on 198.51.100.140 (a /25), with its TAS there
// on UDP only, alice's initial filter criteria naming an application
// server beside it (port 5096), a name with two addresses, one with
// loopback among its addresses, and one that does not resolve.
func newExitSCSCF(t *testing.T) *SCSCF {
	t.Helper()
	s := newHostSCSCF(t, map[string][]*transport.Listener{
		"scscf": {listenerAt("UDP", "198.51.100.140:6060", ""), listenerAt("TCP", "198.51.100.140:6060", "")},
		"tas":   {listenerAt("UDP", "198.51.100.140:7060", "")},
	})
	s.hostAddrs.setLookup(hostOf("198.51.100.140/25"))
	s.Reg = registrar.New()
	s.Reg.SetUnregistered("sip:alice@ims.example", "alice@ims.example", nil, &ifc.Subscription{Profiles: []ifc.ServiceProfile{{
		Identities: []ifc.PublicIdentity{{URI: "sip:alice@ims.example"}},
		IFCs:       []ifc.IFC{{Priority: 1, AS: ifc.AppServer{ServerName: "sip:198.51.100.140:5096"}}},
	}}})
	s.Node.E.Res.SetHosts(append(slices.Clone(hopHosts),
		proxy.HostEntry{Host: "far.example", Addresses: []string{"192.0.2.80", "192.0.2.81"}},
		proxy.HostEntry{Host: "mixed.example", Addresses: []string{"127.0.0.1", "192.0.2.82"}},
	))
	s.Node.E.Res.SetPools(func(host string, port int, proto, key string) ([]transport.Target, bool) {
		return nil, host == "gone.example" // a pool with no member alive
	})
	return s
}

// The carrier's own requests across a trunk (towards the core side of its
// dialog), and requests across a trunk no longer configured or that the
// route does not name, leave by their Request-URI as a request in an
// application server's dialog does: never to an address no SIP server
// has, nor to loopback or this node's addresses but at its SIP listeners,
// over their own transport, at an application server's own endpoint or at
// a configured trunk's own. They are pinned to the addresses checked, with
// the others of a name to fail over to. The core side's servers, the
// core's other nodes and the far end on the internet stay reachable
// (R7-TRUNK-EXITS).
func TestTrunkExits(t *testing.T) {
	s := newExitSCSCF(t)
	const core, carrier = "198.51.100.137:5060", "198.51.100.10:5060"
	// An inbound call from trunk a's carrier that the TAS beside this node
	// answered: the carrier's requests go to the TAS by Request-URI.
	in := calls.Key("scscf", "hop-call", "inbound")
	s.Calls.Start(&calls.Call{Key: in, CallID: "hop-call", Function: "scscf", Leg: "inbound", FromTag: "c", Trunk: "a"})
	s.notePeer(in, peerCaller, true, false, "sip:+441@198.51.100.10:5060")
	s.notePeer(in, peerCallee+"t", true, false, "sip:as-dlg@198.51.100.140:7060")
	inLeg := &trackedLeg{key: in, fromTag: "c"}
	for _, x := range []struct {
		name, route, src string
		leg              *trackedLeg
	}{
		{"the carrier's own", ";trunk=a", carrier, nil},
		{"the carrier's own, its call", ";term;ingress=a", carrier, nil},
		{"the carrier's own, its call tracked", ";term;ingress=a", carrier, inLeg},
		{"a trunk no longer configured", ";trunk=gone", core, nil},
		{"a trunk no longer configured, from its carrier", ";trunk=gone", carrier, nil},
		{"a route naming no trunk", ";trunk", core, nil},
		{"an earlier version's route of a carrier's call", ";term;ingress", core, nil},
		{"an earlier version's route, from the carrier", ";term;ingress", carrier, nil},
	} {
		popped := hopRoute(t, x.route)
		for _, method := range []string{"BYE", "INFO", "ACK"} {
			at := func(what string) string { return x.name + ", " + method + " " + what }
			req := func(ruri string) *sip.Message { return hopRequest(method, ruri, "c", "t", x.src) }
			for _, tc := range []struct {
				what, ruri string
				w          hopWant
			}{
				{"to loopback", "sip:x@127.0.0.1:5432;transport=tcp", hopWant{code: 403, why: "Forbidden (a loopback address)"}},
				{"to this node's other services", "sip:x@198.51.100.140:22;transport=tcp", hopWant{code: 403, why: "Forbidden (this node's address outside its SIP listeners)"}},
				{"to the TAS's port over TCP", "sip:as-dlg@198.51.100.140:7060;transport=tcp", hopWant{code: 403}},
				{"to the broadcast address of this node's network", "sip:x@198.51.100.255:500", hopWant{code: 403, why: noServerWhy}},
				{"to the broadcast address", "sip:x@255.255.255.255:500", hopWant{code: 403, why: noServerWhy}},
				{"to a zoned address", "sip:x@[::%25a]:5432;transport=tcp", hopWant{code: 403, why: noServerWhy}},
				{"to loopback through NAT64", "sip:x@[64:ff9b::7f00:1]:5432", hopWant{code: 403}},
				{"to a name that does not resolve", "sip:x@gone.example", hopWant{code: 503}},
				{"to a tel URI", "tel:+442079460000", hopWant{code: 416}},
				{"to the TAS", "sip:as-dlg@198.51.100.140:7060", hopWant{dst: "UDP 198.51.100.140:7060"}},
				{"to the S-CSCF over TCP", "sip:x@198.51.100.140:6060;transport=tcp", hopWant{dst: "TCP 198.51.100.140:6060"}},
				{"to another node of the core", "sip:x@198.51.100.133:7060", hopWant{dst: "UDP 198.51.100.133:7060"}},
				{"to the far end", "sip:+441@192.0.2.80:5070", hopWant{dst: "UDP 192.0.2.80:5070"}},
				{"to a carrier", "sip:x@198.51.100.10", hopWant{dst: "UDP 198.51.100.10:5060"}},
				{"to a name", "sip:x@far.example", hopWant{dst: "UDP 192.0.2.80:5060", alts: []string{"UDP 192.0.2.81:5060"}}},
				{"to a name with loopback among its addresses", "sip:x@mixed.example", hopWant{dst: "UDP 192.0.2.82:5060"}},
				// alice (From) has an application server at this node's port 5096.
				{"to alice's application server", "sip:fs@198.51.100.140:5096", hopWant{dst: "UDP 198.51.100.140:5096"}},
				{"to another port beside it", "sip:fs@198.51.100.140:5097", hopWant{code: 403}},
			} {
				checkHop(t, s, at(tc.what), req(tc.ruri), popped, x.leg, tc.w)
			}
		}
	}
	// The trunk's own rules still hold for the core's requests across a
	// configured trunk: a Request-URI that names no carrier goes to the
	// trunk's address.
	checkHop(t, s, "the core's request across trunk a, to loopback", hopRequest("INFO", "sip:x@127.0.0.1:5432;transport=tcp", "c", "t", core),
		hopRoute(t, ";trunk=a"), nil, hopWant{nextHop: "sip:198.51.100.10:5060"})

	// A carrier beside this node, at a port of its address where no SIP
	// listener is: its trunk's own endpoint is reached, over the trunk's
	// transport, and no other port.
	cfg := config.Default()
	cfg.Routing.Trunks = append(slices.Clone(s.Cfg().Routing.Trunks), config.Trunk{ID: "beside", Enabled: true, Address: "198.51.100.140:5080"})
	s.SetConfig(cfg)
	for _, route := range []string{";trunk=gone", ";term;ingress"} {
		for _, tc := range []struct {
			ruri string
			w    hopWant
		}{
			{"sip:x@198.51.100.140:5080", hopWant{dst: "UDP 198.51.100.140:5080"}},
			{"sip:x@198.51.100.140:5080;transport=tcp", hopWant{code: 403}},
			{"sip:x@198.51.100.140:5081", hopWant{code: 403}},
		} {
			checkHop(t, s, "a carrier beside this node, "+route+", "+tc.ruri, hopRequest("BYE", tc.ruri, "c", "t", core), hopRoute(t, route), nil, tc.w)
		}
	}
}
