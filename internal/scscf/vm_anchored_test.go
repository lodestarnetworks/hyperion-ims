package scscf

import (
	"context"
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// carriersWhy is why a request that a party may send by DNS does not go to
// a carrier.
const carriersWhy = "Forbidden (carriers are reached through the routing rules)"

// vmAnchoredHosts are newHopSCSCF's hosts table with the name of trunk w,
// a voicemail platform's carrier known by name.
var vmAnchoredHosts = append(slices.Clone(hopHosts), proxy.HostEntry{Host: "vm.carrier.example", Addresses: []string{"192.0.2.60"}})

// newVMAnchoredSCSCF is newHopSCSCF's S-CSCF with two more trunks whose
// media is anchored (anchor_media: true), as trunk c's is: v by address
// and w by name. routing.voicemail.trunk names vm ("" for none).
func newVMAnchoredSCSCF(t *testing.T, vm string) *SCSCF {
	t.Helper()
	s := newHopSCSCF(t)
	s.Node.E.Res.SetHosts(vmAnchoredHosts)
	setVoicemailTrunk(s, vm)
	// Trunk w's name, looked up as watchTrunkEnds does.
	s.refreshTrunkEnds(context.Background())
	return s
}

// setVoicemailTrunk configures newVMAnchoredSCSCF's trunks, with
// routing.voicemail.trunk naming vm.
func setVoicemailTrunk(s *SCSCF, vm string) {
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "a", Enabled: true, Address: "198.51.100.10:5060"},
		{ID: "b", Enabled: true, Address: "sip:sbc.carrier.example;transport=tcp", InboundIPs: []string{"203.0.113.0/28", "192.0.2.50:5070"}},
		{ID: "c", Enabled: true, Address: "198.51.100.30:5060", AnchorMedia: true},
		{ID: "v", Enabled: true, Address: "198.51.100.20:5060", AnchorMedia: true},
		{ID: "w", Enabled: true, Address: "vm.carrier.example", AnchorMedia: true},
	}
	cfg.Routing.Voicemail = config.Voicemail{Trunk: vm}
	s.SetConfig(cfg)
}

// vmLeg starts a call leg this node tracks: a handset's call (caller tag
// a, behind its P-CSCF) diverted to voicemail, which the platform answered
// with tag p and the target given.
func vmLeg(s *SCSCF, callID, target string) *trackedLeg {
	key := calls.Key("scscf", callID, "orig")
	s.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "scscf", Leg: "orig", FromTag: "a"})
	s.notePeer(key, peerCaller, true, true, "sip:ue@203.0.113.200:5060")
	s.notePeer(key, peerCallee+"p", true, false, target)
	return &trackedLeg{key: key, fromTag: "a"}
}

// A call diverted to voicemail through a trunk whose media is anchored
// (anchor_media: true): toVoicemail never anchors a call, and its route
// names no trunk, only ;vm, so the platform at the voicemail trunk's
// carrier is a party of the call as a carrier whose media is not anchored
// is of the calls it makes. The caller's requests go there, pinned and
// vetted: the ACK, a target refresh and the BYE of a leg this node tracks,
// one whose tags were changed, and the BYE of a dialog it no longer
// tracks; the ACK takes the same decision (OnAck). Another anchored
// trunk's carrier is still refused on such a leg, the voicemail trunk's
// carrier is refused where no voicemail trunk is configured, and on a leg
// that is no voicemail diversion (term, an application server's) nothing
// changes (R10-VM-ANCHORED).
func TestVoicemailAnchoredTrunk(t *testing.T) {
	const core = "198.51.100.137:5060"
	vm := hopRoute(t, ";vm")
	refused := func(why string) exitWant { return exitWant{code: 403, why: why} }
	for _, tc := range []struct {
		trunk, target, dst string
	}{
		{"v", "sip:vm@198.51.100.20:5060", "UDP 198.51.100.20:5060"},
		{"w", "sip:vm@vm.carrier.example", "UDP 192.0.2.60:5060"},
		{"w", "sip:vm@192.0.2.60", "UDP 192.0.2.60:5060"},
	} {
		s := newVMAnchoredSCSCF(t, tc.trunk)
		at := func(what string) string { return "voicemail trunk " + tc.trunk + ", " + tc.target + ", " + what }
		sent := exitWant{dst: tc.dst, vetted: true}
		leg := vmLeg(s, "vm-call", tc.target)
		req := func(method, from, to string) *sip.Message {
			m := hopRequest(method, tc.target, from, to, core)
			m.Set(sip.HdrCallID, "vm-call")
			return m
		}
		for _, method := range []string{"ACK", "INVITE", "UPDATE", "INFO", "BYE"} {
			checkExit(t, s, at("tracked "+method), req(method, "a", "p"), vm, leg, sent)
		}
		// Tags the leg does not have: held to its parties, the platform one.
		checkExit(t, s, at("held BYE"), req("BYE", "z", "p"), vm, nil, sent)
		// A dialog this node no longer tracks: only a BYE goes there.
		untracked := func(method string) *sip.Message { return hopRequest(method, tc.target, "a", "p", core) }
		checkExit(t, s, at("untracked BYE"), untracked("BYE"), vm, nil, sent)
		checkExit(t, s, at("untracked UPDATE"), untracked("UPDATE"), vm, nil, refused(carriersWhy))
		checkExit(t, s, at("untracked ACK"), untracked("ACK"), vm, nil, refused(carriersWhy))

		// The ACK through OnAck: relayed, not refused (this node has no
		// listener to send it from here).
		lan, other := s.M.Sessions.With("scscf", "dialog", "lan_refused"), s.M.Sessions.With("scscf", "dialog", "target_refused")
		lan0, other0 := lan.Value(), other.Value()
		ack := req("ACK", "a", "p")
		s.OnAck(&proxy.Ack{Node: s.Node, In: ack, Out: ack, PoppedRoutes: vm})
		if lan.Value() != lan0 || other.Value() != other0 {
			t.Errorf("%s: refused (lan_refused +%d, target_refused +%d)", at("ACK through OnAck"), lan.Value()-lan0, other.Value()-other0)
		}

		// Another trunk whose media is anchored, not the voicemail trunk:
		// refused on a voicemail leg, whatever the request, through OnAck
		// as well.
		other0 = other.Value()
		otherLeg := vmLeg(s, "vm-call-c", "sip:vm@198.51.100.30:5060")
		for _, method := range []string{"ACK", "UPDATE", "BYE"} {
			m := hopRequest(method, "sip:vm@198.51.100.30:5060", "a", "p", core)
			m.Set(sip.HdrCallID, "vm-call-c")
			checkExit(t, s, at("another anchored trunk, tracked "+method), m, vm, otherLeg, refused(carriersWhy))
		}
		checkExit(t, s, at("another anchored trunk, untracked BYE"), hopRequest("BYE", "sip:vm@198.51.100.30:5060", "a", "p", core), vm, nil,
			refused(carriersWhy))
		ack = hopRequest("ACK", "sip:vm@198.51.100.30:5060", "a", "p", core)
		ack.Set(sip.HdrCallID, "vm-call-c")
		s.OnAck(&proxy.Ack{Node: s.Node, In: ack, Out: ack, PoppedRoutes: vm})
		if other.Value() != other0+1 {
			t.Errorf("%s: target_refused +%d, want +1", at("another anchored trunk, ACK through OnAck"), other.Value()-other0)
		}

		// No voicemail trunk configured: the platform's carrier is refused
		// as before.
		setVoicemailTrunk(s, "")
		checkExit(t, s, at("no voicemail trunk, tracked ACK"), req("ACK", "a", "p"), vm, leg, refused(carriersWhy))
		checkExit(t, s, at("no voicemail trunk, untracked BYE"), untracked("BYE"), vm, nil, refused(carriersWhy))
		setVoicemailTrunk(s, tc.trunk)

		// On a call this node delivered that went to no voicemail (term),
		// or that an application server answered, nothing changes: there a
		// carrier whose media is anchored names its trunk in the route
		// (;ingress=), and one whose route names none is not that carrier.
		term := calls.Key("scscf", "term-call", "term")
		s.Calls.Start(&calls.Call{Key: term, CallID: "term-call", Function: "scscf", Leg: "term", FromTag: "c"})
		s.notePeer(term, peerCaller, true, false, tc.target)
		s.notePeer(term, peerCallee+"h", true, true, "sip:ue@203.0.113.201:5060")
		termRoute := hopRoute(t, ";term")
		for _, method := range []string{"ACK", "UPDATE", "BYE"} {
			m := hopRequest(method, tc.target, "h", "c", core)
			m.Set(sip.HdrCallID, "term-call")
			checkExit(t, s, at("a delivered call, tracked "+method), m, termRoute, &trackedLeg{key: term, fromTag: "c"}, refused(carriersWhy))
			checkExit(t, s, at("a delivered call, untracked "+method), hopRequest(method, tc.target, "h", "c", core), termRoute, nil, refused(carriersWhy))
		}
		as := calls.Key("scscf", "as-call", legAS)
		s.Calls.Start(&calls.Call{Key: as, CallID: "as-call", Function: "scscf", Leg: legAS, FromTag: "c"})
		s.notePeer(as, peerCaller, true, false, tc.target)
		s.notePeer(as, peerCallee+"s", true, false, "sip:as@198.51.100.133:7060")
		asRoute := hopRoute(t, ";as")
		m := hopRequest("BYE", tc.target, "s", "c", core)
		m.Set(sip.HdrCallID, "as-call")
		checkExit(t, s, at("an application server's call, tracked BYE"), m, asRoute, &trackedLeg{key: as, fromTag: "c"}, refused(carriersWhy))
		checkExit(t, s, at("an application server's call, untracked BYE"), hopRequest("BYE", tc.target, "s", "c", core), asRoute, nil, refused(""))
		checkExit(t, s, at("a call made, untracked BYE"), hopRequest("BYE", tc.target, "a", "p", core), hopRoute(t, ";orig"), nil, refused(carriersWhy))
	}
}
