package scscf

import (
	"context"
	"strconv"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A party's route set beyond this node is read from Record-Route entries
// as name-addrs (RFC 3261 §20.30), as the proxy routes by them: a URI in a
// quoted display name is only a name. It neither makes a party reached
// through other hops one reached directly, which would let a request with
// no Route go to that party's Contact, nor the reverse (R7-RR-PARSE).
func TestRecordRouteNameAddrs(t *testing.T) {
	s := newHopSCSCF(t)
	s.Node.SetConfig(proxy.NodeConfig{Aliases: []string{"192.0.2.1:6060"}})
	const (
		core          = "198.51.100.137:5060"
		callerContact = "sip:alice@192.0.2.30:5060"
		calleeContact = "sip:bob@192.0.2.31:5060"
		own           = "<sip:192.0.2.1:6060;lr;orig>"
	)
	posing := func(host string) string { return `"<sip:192.0.2.1:6060;lr>" <sip:` + host + `;lr>` }
	for i, tc := range []struct {
		name           string
		offer, answer  []string // Record-Route of the INVITE as received, and of the 2xx
		caller, callee bool     // whether each is reached through other hops
	}{
		{"no hop beyond", nil, []string{own}, false, false},
		{"hops beyond", []string{"<sip:192.0.2.7;lr>"}, []string{"<sip:192.0.2.8;lr>", own}, true, true},
		{"this node's URI as a display name", []string{posing("192.0.2.7")}, []string{posing("192.0.2.8"), own}, true, true},
		{"this node's entry with a display name", []string{`"scscf" <sip:192.0.2.1:6060;lr>`}, []string{`"<sip:192.0.2.8;lr>" ` + own}, false, false},
	} {
		key := calls.Key("scscf", "rr-call-"+strconv.Itoa(i), "orig")
		s.Calls.Start(&calls.Call{Key: key, CallID: "hop-call", Function: "scscf", Leg: "orig", FromTag: "a"})
		inv := hopRequest(sip.MethodInvite, "sip:bob@other.example", "a", "", core)
		inv.Set(sip.HdrTo, "<sip:bob@other.example>")
		inv.Add(sip.HdrContact, "<"+callerContact+">")
		for _, rr := range tc.offer {
			inv.Add(sip.HdrRecordRoute, rr)
		}
		r := &proxy.Request{In: inv}
		s.watchPeers(r, key)
		resp := sip.NewResponse(inv, 200, "OK", "b")
		resp.Add(sip.HdrContact, "<"+calleeContact+">")
		for _, rr := range tc.answer {
			resp.Add(sip.HdrRecordRoute, rr)
		}
		r.OnReply(&proxy.Branch{}, resp)

		for side, want := range map[string]bool{peerCaller: tc.caller, peerCallee + "b": tc.callee} {
			if p, ok := s.Calls.Value(key, side).(peerSide); !ok || p.Beyond != want {
				t.Errorf("%s: %s recorded %+v, want reached through other hops %v", tc.name, side, p, want)
			}
		}
		// A request with no Route goes to a party's Contact only if that
		// party is reached directly.
		leg := &trackedLeg{key: key, fromTag: "a"}
		for _, req := range []struct {
			to     string
			m      *sip.Message
			beyond bool
			dst    string
		}{
			{"the callee", hopRequest(sip.MethodInfo, calleeContact, "a", "b", core), tc.callee, "192.0.2.31:5060"},
			{"the caller", hopRequest(sip.MethodInfo, callerContact, "b", "a", core), tc.caller, "192.0.2.30:5060"},
		} {
			tg, code, reason := s.dialogHop(context.Background(), req.m, req.m, hopRoute(t, ";orig"), leg)
			dst := ""
			if tg.Dst != nil {
				dst = tg.Dst.Addr.String()
			}
			switch {
			case req.beyond && (code != 403 || reason != notRemoteTarget):
				t.Errorf("%s: to %s with no Route: %d %q dst %q, want 403 %q", tc.name, req.to, code, reason, dst, notRemoteTarget)
			case !req.beyond && (code != 0 || dst != req.dst):
				t.Errorf("%s: to %s with no Route: %d %q dst %q, want it pinned to %s", tc.name, req.to, code, reason, dst, req.dst)
			}
		}
	}

	// The caller of a call an application server answered itself: the
	// same reading of its route set (watchAS).
	for i, tc := range []struct {
		name   string
		offer  []string
		beyond bool
	}{
		{"no hop beyond", nil, false},
		{"hops beyond", []string{"<sip:192.0.2.7;lr>"}, true},
		{"this node's URI as a display name", []string{posing("192.0.2.7")}, true},
		{"this node's entry with a display name", []string{`"scscf" <sip:192.0.2.1:6060;lr>`}, false},
	} {
		callID := "as-rr-call-" + strconv.Itoa(i)
		inv := hopRequest(sip.MethodInvite, "sip:vm@ims.example", "a", "", core)
		inv.Set(sip.HdrTo, "<sip:vm@ims.example>")
		inv.Set(sip.HdrCallID, callID)
		inv.Add(sip.HdrContact, "<"+callerContact+">")
		for _, rr := range tc.offer {
			inv.Add(sip.HdrRecordRoute, rr)
		}
		r := &proxy.Request{In: inv}
		hop := &asBranch{caller: "sip:alice@ims.example", callee: "sip:vm@ims.example"}
		s.watchAS(r, hop)
		sent := inv.Clone()
		sent.Prepend(sip.HdrRecordRoute, "<sip:192.0.2.1:6060;lr;as>")
		resp := sip.NewResponse(inv, 200, "OK", "as1")
		for _, rr := range sent.Values(sip.HdrRecordRoute) {
			resp.Add(sip.HdrRecordRoute, rr)
		}
		resp.Add(sip.HdrContact, "<sip:vm@192.0.2.32:5060>")
		r.OnReply(&proxy.Branch{Data: hop, Req: sent}, resp)
		p, ok := s.Calls.Value(calls.Key("scscf", callID, legAS), peerCaller).(peerSide)
		if !ok || p.Beyond != tc.beyond {
			t.Errorf("an application server's call, %s: the caller recorded %v %+v, want reached through other hops %v", tc.name, ok, p, tc.beyond)
		}
	}
}
