package app

import (
	"log/slog"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestACKHealth(t *testing.T) {
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.ApplyDefaults()
	a, err := New(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	a.applyTransport(cfg)
	a.applyTransport(cfg)

	const id = "sample-ack-private"
	check := func(want ...string) {
		t.Helper()
		found := false
		for _, c := range a.Checks() {
			if c.ID != "ack_handling" {
				continue
			}
			if found || c.Status != "ok" || c.Hint == "" || strings.Contains(c.Detail+c.Hint, id) {
				t.Fatalf("invalid aggregate check %+v", c)
			}
			found = true
			for _, s := range want {
				if !strings.Contains(c.Detail, s) {
					t.Fatalf("missing %q in %q", s, c.Detail)
				}
			}
		}
		if found != (len(want) != 0) {
			t.Fatalf("ACK check present=%t, expected details %q", found, want)
		}
	}
	check()
	func() {
		release := make(chan struct{})
		defer close(release)
		m := &sip.Message{Method: sip.MethodAck}
		m.Set(sip.HdrCallID, id)
		m.Set(sip.HdrFrom, "<sip:a@test>;tag=from")
		a.TL.DispatchAck(m, func() { <-release })
		check("this process is 1", "500 ms")
		if got, ok := metric(t, a, "ims_transaction_ack_pending"); !ok || got != 1 {
			t.Errorf("pending ACKs = %d, present=%v", got, ok)
		}
	}()
	eventuallyApp(t, "ACK completion", func() bool { return a.TL.PendingACKs() == 0 })
	check()
	a.TL.Stats.ACKWaitExpired.Add(3)
	check("this process is 0", "reached 3 times")
	a.TL.Stats.ACKYields.Add(7)
	check("this process is 0", "Since startup", "CPU 7 times", "reached 3 times")
	var b strings.Builder
	a.Env.M.Reg.WriteProm(&b)
	if strings.Contains(b.String(), id) {
		t.Fatal("metrics disclosed a call identifier")
	}
	for name, want := range map[string]int{
		"ims_transaction_ack_pending":      0,
		"ims_transaction_ack_yields":       7,
		"ims_transaction_ack_wait_expired": 3,
	} {
		if n := strings.Count(b.String(), "# TYPE "+name+" "); n != 1 {
			t.Errorf("%s registered %d times", name, n)
		}
		if v, ok := metric(t, a, name); !ok || v != want {
			t.Errorf("%s = %d (present=%v), want %d", name, v, ok, want)
		}
	}
}
