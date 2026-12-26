package tas

import (
	"strings"
	"testing"
)

const cdivRule = `<cp:rule xmlns:cp="urn:ietf:params:xml:ns:common-policy" xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap" id="call-diversion-unconditional">` +
	`<cp:conditions/><cp:actions><forward-to><target>TARGET</target></forward-to></cp:actions></cp:rule>`

const cdivNode = `communication-diversion/ruleset/rule[@id="call-diversion-unconditional"]`

// TestForwardingTargetsBarred (TAS-02): a subscriber cannot set forwarding
// to a number they are barred from calling, over Ut or with a service
// code, while other targets and voicemail stay allowed.
func TestForwardingTargetsBarred(t *testing.T) {
	server := testUtDocument(t)
	svc := Defaults(server.Cfg())
	svc.Barring.Premium = true
	svc.Barring.International = true
	if err := server.Store.Set("test", svc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		want   int
	}{
		{"tel:+449012345678", 409},   // premium rate
		{"tel:+88212345678", 409},    // international
		{"tel:+447700900123", 200},   // a mobile at home
		{"tel:+441632960001", 200},   // a geographic number at home
		{"tel:+449012345679", 409},   // premium again, after a good one
		{"tel:+447700900123", 200},   // the same target again
		{"tel:+33123456789", 409},    // international
		{"sip:+447700900124@x", 200}, // a SIP URI at home
	} {
		got := requestUtDocument(server, "PUT", cdivNode, strings.Replace(cdivRule, "TARGET", tc.target, 1), nil)
		if got.Code != tc.want {
			t.Fatalf("CDIV to %s: status %d, want %d: %s", tc.target, got.Code, tc.want, got.Body)
		}
	}
	const kept = "sip:+447700900124@x;user=phone"
	if s, _ := server.Services("test"); s.Forwarding.Unconditional != kept {
		t.Fatalf("forwarding after refused changes: %+v", s.Forwarding)
	}

	s := served{key: "test"}
	for _, tc := range []struct{ code, want, forwarding string }{
		{"*21*09012345678#", "cannot be forwarded", kept},
		{"*21*0088212345678#", "cannot be forwarded", kept},
		{"*67*+449012345678#", "cannot be forwarded", kept},
		{"*21*07700900123#", "is on", "+447700900123"},
		{"*21#", "is on", "voicemail"},
	} {
		text, ok := server.mmi(s, tc.code)
		got, _ := server.Services("test")
		if !ok || !strings.Contains(text, tc.want) || got.Forwarding.Unconditional != tc.forwarding {
			t.Fatalf("%s: %q, forwarding %+v", tc.code, text, got.Forwarding)
		}
	}
}
