package scscf

import (
	"context"
	"strconv"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A subsequent request with no Route left leaves by its Request-URI, which
// forwarding reads as the URI between a '<' and the next '>' wherever they
// stand (proxy.Node.nextHops, sip.StripAngle). dialogHop checks it as
// forwarding reads it: one that is not a bare URI (RFC 3261 §25.1), or
// that does not parse, is refused with 400 on every route that ends at
// this node (an application server's, a call's, voicemail's, a trunk
// crossing's), on a leg it tracks or not, whatever the method, and nothing
// is pinned or sent on. The requests are handed over unparsed, as a
// co-located function hands them over in memory (R6-PARSE).
func TestDialogHopRequestURIForms(t *testing.T) {
	s := newHopSCSCF(t)
	const core = "198.51.100.137:5060"
	forms := []string{
		// Not a URI as written; forwarding reads loopback's port 5432.
		":<sip:127.0.0.1:5432;transport=tcp>",
		"sip:x@[<sip:127.0.0.1:5432;transport=tcp>",
		// Trunk a's carrier (media not anchored) as written, loopback's
		// port 5432 as forwarding reads it.
		"sip:x@198.51.100.10;p=<sip:127.0.0.1:5432;transport=tcp>",
		`sip:x@198.51.100.10;p="<sip:127.0.0.1:5432;transport=tcp>"`,
		"sip:x@198.51.100.10;transport=tcp\t",
		"sip:x@198.51.100.10\x00.example.com",
		"sip:x@ 198.51.100.10",
		"sip:",
	}
	routes := []struct{ name, params, leg, trunk string }{
		{"an application server's", ";as", legAS, ""},
		{"an earlier version's, to an application server", "", legAS, ""},
		{"a call made", ";orig", "orig", ""},
		{"a call delivered", ";term", "term", ""},
		{"a call diverted to voicemail", ";vm", "term", ""},
		{"a call to trunk a", ";trunk=a", "orig", "a"},
		{"a call from trunk b's carrier", ";term;ingress=b", "inbound", "b"},
	}
	for i, rt := range routes {
		callID := "uri-call-" + strconv.Itoa(i)
		key := calls.Key("scscf", callID, rt.leg)
		s.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "scscf", Leg: rt.leg, FromTag: "a", Trunk: rt.trunk})
		handset, carrier := "sip:ue@203.0.113.200:5060", "sip:carrier@198.51.100.10:5060"
		if rt.leg == "inbound" {
			s.notePeer(key, peerCaller, true, false, "sip:carrier@203.0.113.3:5060")
			s.notePeer(key, peerCallee+"b", true, true, handset)
		} else {
			if rt.trunk != "" {
				s.Calls.Update(key, func(c *calls.Call) { c.Data["trunk"] = &trunkLeg{Trunk: rt.trunk} })
			}
			s.notePeer(key, peerCaller, true, true, handset)
			s.notePeer(key, peerCallee+"b", true, false, carrier)
		}
		popped := hopRoute(t, rt.params)
		for _, leg := range []*trackedLeg{nil, {key: key, fromTag: "a"}} {
			for _, method := range []string{sip.MethodInfo, sip.MethodSubscribe, sip.MethodBye, sip.MethodAck} {
				for _, ruri := range forms {
					m := hopRequest(method, ruri, "a", "b", core)
					m.Set(sip.HdrCallID, callID)
					tg, code, reason := s.dialogHop(context.Background(), m, m, popped, leg)
					if code != 400 || tg.Dst != nil || tg.NextHop != "" {
						dst := ""
						if tg.Dst != nil {
							dst = tg.Dst.Proto + ":" + tg.Dst.Addr.String()
						}
						t.Errorf("%s, tracked %v, %s %q: %d %q dst %q next hop %q, want 400 and nothing pinned",
							rt.name, leg != nil, method, ruri, code, reason, dst, tg.NextHop)
					}
				}
			}
		}
	}

	// Bare URIs, escaped characters among them, are checked as before.
	for _, tc := range []struct {
		name, method, ruri, route string
	}{
		{"to the core, an application server's dialog", sip.MethodInfo, "sip:as-dlg@198.51.100.133:7060", ";as"},
		{"outside, a call made", sip.MethodInfo, "sip:srv@192.0.2.80:5070", ";orig"},
		{"an escaped '<' outside, a call made", sip.MethodInfo, "sip:%3Cx%3E@192.0.2.80:5070", ";orig"},
		{"to the carrier that called", sip.MethodBye, "sip:x@198.51.100.10", ";term"},
		{"to trunk a's carrier", sip.MethodInfo, "sip:carrier@198.51.100.10:5060", ";trunk=a"},
	} {
		m := hopRequest(tc.method, tc.ruri, "b", "a", core)
		if _, code, reason := s.dialogHop(context.Background(), m, m, hopRoute(t, tc.route), nil); code != 0 {
			t.Errorf("%s: %d %q, want 0", tc.name, code, reason)
		}
	}
	m := hopRequest(sip.MethodInfo, "sip:x@127.0.0.1:5432;transport=tcp", "b", "a", core)
	if _, code, reason := s.dialogHop(context.Background(), m, m, hopRoute(t, ";orig"), nil); code != 403 {
		t.Errorf("a bare URI at loopback: %d %q, want 403", code, reason)
	}
}
