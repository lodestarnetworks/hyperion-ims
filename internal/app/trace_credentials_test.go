package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
)

// TestTraceWithholdsAKAKeys: with tracing on, an IMS AKA registration
// works as before, and the trace keeps neither the CK and IK the S-CSCF
// gives the P-CSCF in its 401 nor the phone's Digest response.
func TestTraceWithholdsAKAKeys(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) { cfg.Trace.Enabled = true })
	u := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := u.Register(ctx, 600); err != nil {
		t.Fatalf("register: %v", err)
	}
	challenges, answers := 0, 0
	for _, e := range a.Trace.Recent(trace.Filter{Limit: 2000}) {
		for _, l := range strings.Split(e.Text, "\r\n") {
			low := strings.ToLower(l)
			switch {
			case strings.HasPrefix(low, "www-authenticate:") && strings.Contains(low, "ck="):
				challenges++
				if !strings.Contains(low, `ck="withheld"`) || !strings.Contains(low, `ik="withheld"`) {
					t.Errorf("%s -> %s: %s", e.Local, e.Remote, l)
				}
			case strings.HasPrefix(low, "authorization:") && strings.Contains(low, "response="):
				answers++
				if !strings.Contains(low, `response="withheld"`) {
					t.Errorf("%s -> %s: %s", e.Local, e.Remote, l)
				}
			}
		}
	}
	if challenges == 0 || answers == 0 {
		t.Fatalf("the trace has %d challenges with keys and %d answers: the registration did not pass through it", challenges, answers)
	}
}
