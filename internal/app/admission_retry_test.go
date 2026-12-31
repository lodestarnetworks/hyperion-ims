package app

import (
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Fill one retained transaction slot. Changing the admission settings
// must update the next refusal without evicting the admitted request.
func TestAdmissionRetryAfterReload(t *testing.T) {
	a, dst := compatProbeNode(t, 30*time.Second)
	c := compatSocket(t)
	cfg := *a.Env.Cfg()
	cfg.Admission.Server = 1
	a.applyGuard(&cfg)
	first, branch := compatOptions(c, dst, sip.NewCallID(""))
	initial := compatAsk(t, c, dst, first, branch)
	if initial.StatusCode == 503 {
		t.Fatal("first request refused")
	}
	req, next := compatOptions(c, dst, sip.NewCallID(""))
	for _, limit := range []int{0, 1, 20, 0} {
		cfg.Admission.RetryAfterMaxSeconds = limit
		a.applyGuard(&cfg)
		r := compatAsk(t, c, dst, req, next)
		if r.StatusCode != 503 {
			t.Fatalf("got %d under pressure", r.StatusCode)
		}
		if limit == 0 {
			if r.Count(sip.HdrRetryAfter) != 0 {
				t.Fatal("unexpected Retry-After when disabled")
			}
		} else if n, err := strconv.Atoi(r.Get(sip.HdrRetryAfter)); err != nil || n < 1 || n > limit || r.Count(sip.HdrRetryAfter) != 1 {
			t.Fatalf("Retry-After %q outside 1..%d", r.Get(sip.HdrRetryAfter), limit)
		}
	}
	if r := compatAsk(t, c, dst, first, branch); r.StatusCode != initial.StatusCode {
		t.Fatalf("retained transaction changed from %d to %d", initial.StatusCode, r.StatusCode)
	}
}
