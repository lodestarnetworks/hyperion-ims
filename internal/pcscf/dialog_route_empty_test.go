package pcscf

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Forwarding takes the first value of the first Route field, and the
// Request-URI when that is empty (proxy.Node.nextHops). The signature over
// a handset's route set covers its non-empty values, and the Request-URI
// only when none is left, so an empty value ahead of the rest would send
// the request where nothing checked: it is refused, as coreHop refuses it
// in the legacy window. An empty value further on leaves the next hop the
// signed one (R6-PARSE).
func TestHandsetRouteEmptyValue(t *testing.T) {
	p := routeTestPCSCF(t)
	recorded := []string{"<sip:s.test:6060;lr;orig>", "<sip:s.test:6060;lr;term>"}
	entry := p.signedEntry("sip:10.0.0.1:5060;lr;ue;orig", "call-1", recorded, "sip:callee@192.0.2.9:5070")
	own := []string{"<" + entry + ">", "<sip:p.test:5060;lr;orig>"}
	check := func(what, callID, ruri string, own, fields []string, want int) {
		t.Helper()
		popped, m := dialogRequest(t, p, callID, ruri, own)
		if len(popped) != len(own) {
			t.Fatalf("%s: %d of this node's entries removed, want %d", what, len(popped), len(own))
		}
		for _, f := range fields {
			m.Add(sip.HdrRoute, f)
		}
		if _, code := p.handsetRoute(popped, m); code != want {
			t.Errorf("%s: %d, want %d", what, code, want)
		}
	}
	const probe = "sip:probe@127.0.0.1:5432;transport=tcp"
	check("as recorded", "call-1", probe, own, recorded, 0)
	check("in one field", "call-1", probe, own, []string{strings.Join(recorded, ", ")}, 0)
	check("an empty value ahead", "call-1", probe, own, []string{", " + recorded[0], recorded[1]}, 403)
	check("an empty field ahead", "call-1", probe, own, []string{"", recorded[0], recorded[1]}, 403)
	check("empty fields ahead", "call-1", probe, own, []string{"", " ", strings.Join(recorded, ",")}, 403)
	check("an empty value further on", "call-1", probe, own, []string{recorded[0] + ", ", recorded[1]}, 0)

	// With no route set behind the P-CSCF, the Request-URI is what the
	// signature covers and what forwarding goes by, an empty field or not.
	sub := p.signedEntry("sip:10.0.0.1:5060;lr;ue;orig", "sub-1", nil, "sip:scscf.test:6060")
	ownSub := []string{"<" + sub + ">", "<sip:p.test:5060;lr;orig>"}
	check("no route set, an empty field", "sub-1", "sip:scscf.test:6060", ownSub, []string{""}, 0)
	check("no route set, an empty field, elsewhere", "sub-1", probe, ownSub, []string{""}, 403)
}
