package proxy

import (
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestBestResponseAfterChallenge: a challenge that was answered with credentials
// counts no more, whatever came of them. One that nobody has answered is the
// caller's, and before other refusals.
func TestBestResponseAfterChallenge(t *testing.T) {
	req := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:b@example.invalid"}
	answered := func(b *Branch) *Branch { b.Retried = true; return b }
	refused := func(code int, challenge string) *Branch {
		resp := sip.NewResponse(req, code, "", "b")
		if challenge != "" {
			resp.Set(sip.HdrProxyAuthenticate, challenge)
		}
		return &Branch{Final: resp, done: true}
	}
	for _, tc := range []struct {
		name     string
		branches []*Branch
		code     int
		asks     []string
	}{
		{"busy after the credentials", []*Branch{answered(refused(407, "x")), refused(486, "")}, 486, nil},
		{"out of order after the credentials", []*Branch{answered(refused(407, "x")), refused(503, "")}, 503, nil},
		{"the second next hop asks, then refuses", []*Branch{refused(503, ""), answered(refused(407, "x")), refused(404, "")}, 404, nil},
		{"both next hops ask, the second refuses", []*Branch{answered(refused(407, "x")), refused(503, ""), answered(refused(407, "y")), refused(486, "")}, 486, nil},
		{"asked again", []*Branch{answered(refused(407, "x")), refused(407, "y")}, 407, []string{"y"}},
		{"a fork asks, another is busy", []*Branch{refused(486, ""), refused(407, "x")}, 407, []string{"x"}},
		{"two forks ask", []*Branch{refused(407, "x"), refused(407, "y")}, 407, []string{"x", "y"}},
	} {
		r := &Request{In: req, branches: tc.branches}
		best := r.bestLocked()
		if best.StatusCode != tc.code || !slices.Equal(best.GetAll(sip.HdrProxyAuthenticate), tc.asks) {
			t.Errorf("%s: %d %q, want %d %q", tc.name, best.StatusCode, best.GetAll(sip.HdrProxyAuthenticate), tc.code, tc.asks)
		}
	}
}
