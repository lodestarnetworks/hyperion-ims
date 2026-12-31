package scscf

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestPassStoppedTAS: the entries of a TAS that has stopped come off the
// route, one after the other, and nothing else does.
func TestPassStoppedTAS(t *testing.T) {
	s := &SCSCF{StoppedTAS: func(u *sip.URI) bool { return u.Host == "192.0.2.1" }}
	for _, tc := range []struct{ name, body, route, want string }{
		{"stopped", "", "<sip:192.0.2.1:7060;lr;tas=o>|<sip:scscf.pool:6060;lr;orig>", "<sip:scscf.pool:6060;lr;orig>"},
		{"twice", "", "<sip:192.0.2.1:7060;lr;tas=o>|<sip:192.0.2.1:7060;lr;tas=t>|<sip:p.test;lr>", "<sip:p.test;lr>"},
		{"another node's", "", "<sip:192.0.2.2:7060;lr;tas=o>|<sip:scscf.pool:6060;lr;orig>", "<sip:192.0.2.2:7060;lr;tas=o>|<sip:scscf.pool:6060;lr;orig>"},
		{"no TAS entry", "", "<sip:192.0.2.1:7060;lr>|<sip:p.test;lr>", "<sip:192.0.2.1:7060;lr>|<sip:p.test;lr>"},
		{"the last entry", "", "<sip:192.0.2.1:7060;lr;tas=o>", "<sip:192.0.2.1:7060;lr;tas=o>"},
		{"a malicious call report", "application/vnd.etsi.mcid+xml", "<sip:192.0.2.1:7060;lr;tas=o>|<sip:p.test;lr>", "<sip:192.0.2.1:7060;lr;tas=o>|<sip:p.test;lr>"},
	} {
		m := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:x@y"}
		for _, r := range strings.Split(tc.route, "|") {
			m.Add(sip.HdrRoute, r)
		}
		m.Add(core.HdrAccount, "secret")
		if tc.body != "" {
			m.Add(sip.HdrContentType, tc.body)
		}
		s.passStoppedTAS(m)
		if got := strings.Join(m.Values(sip.HdrRoute), "|"); got != tc.want {
			t.Errorf("%s: route %s, want %s", tc.name, got, tc.want)
		}
		if passed := tc.route != tc.want; passed == (m.Get(core.HdrAccount) != "") {
			t.Errorf("%s: account header present %v after the route changed %v", tc.name, m.Get(core.HdrAccount) != "", passed)
		}
	}
}
