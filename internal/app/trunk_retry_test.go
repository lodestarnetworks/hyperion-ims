package app

import (
	"context"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Run distinct calls through the same two SIP peers. A single downstream
// refusal should protect subsequent calls without diverting established
// dialogs or treating an individual busy subscriber as a carrier outage.
func TestCarrierRetryAfter(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	primary, alternate := newCarrier(t), newOCCarrier(t)
	a, newUE := startIMS(t, hss, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{
			{ID: "a", Name: "First", Enabled: true, Address: primary.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
			{ID: "b", Name: "Second", Enabled: true, Address: alternate.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
		}
		c.Routing.Rules = []config.Rule{
			{ID: "fixed", Name: "Fixed", Priority: 10, Enabled: true, Match: config.Match{Direction: "originating", Number: "^442079460001$"}, Action: "route", Trunks: []string{"a"}},
			{ID: "outside", Name: "Outside", Priority: 100, Enabled: true, Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"a", "b"}},
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	phone := newUE("001010000000001")
	if err := phone.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	reject := func(code int, after string) {
		primary.mu.Lock()
		primary.reject, primary.retryAfter = code, after
		primary.mu.Unlock()
	}
	const dst = "tel:+442079460000"
	call := func(to string) *ua.Dialog {
		t.Helper()
		d, resp, err := phone.Call(ctx, to)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("INVITE: %v %+v", err, resp)
		}
		return d
	}
	end := func(d *ua.Dialog) {
		t.Helper()
		if resp, err := phone.Hangup(ctx, d); err != nil || resp.StatusCode != 200 {
			t.Fatalf("BYE: %v %+v", err, resp)
		}
	}
	reject(486, "30")
	if _, resp, err := phone.Call(ctx, dst); err == nil || resp == nil || resp.StatusCode != 486 {
		t.Fatalf("busy was not preserved: %v %+v", err, resp)
	}
	reject(503, "")
	end(call(dst))
	reject(503, "invalid")
	end(call(dst))
	reject(0, "")
	held := call(dst)
	if primary.inviteCount() != 4 || alternate.invites.Load() != 2 {
		t.Fatalf("unexpected attempts before advice A=%d B=%d", primary.inviteCount(), alternate.invites.Load())
	}
	eventuallyApp(t, "only the existing call remains", func() bool {
		return a.Env.Routing().Trunk("a").Active.Load() == 1 && a.Env.Routing().Trunk("b").Active.Load() == 0
	})
	beforeA, beforeB := primary.inviteCount(), alternate.invites.Load()
	reject(503, "30 (maintenance);duration=120")
	const calls = 33
	start := time.Now()
	for i := range calls {
		d := call(dst)
		if i == 0 {
			if n := a.Env.Routing().Trunk("a").Active.Load(); n != 1 {
				t.Errorf("failed attempt consumed capacity on A: %d calls, want just the existing dialog", n)
			}
			if n := a.Env.Routing().Trunk("b").Active.Load(); n != 1 {
				t.Errorf("B has %d calls, want one", n)
			}
		}
		end(d)
	}
	gotA, gotB := primary.inviteCount()-beforeA, alternate.invites.Load()-beforeB
	t.Logf("calls=%d answered_and_released=%d primary_invites=%d alternate_invites=%d elapsed=%s", calls, calls, gotA, gotB, time.Since(start))
	if gotA != 1 || gotB != calls {
		t.Errorf("want one initial refusal and %d alternate answers, got A=%d B=%d", calls, gotA, gotB)
	}
	end(held)
	select {
	case m := <-primary.byes:
		if m.CallID() != held.CallID {
			t.Fatal("wrong established dialog released")
		}
	case <-ctx.Done():
		t.Fatal("established call lost its original path")
	}
	reject(0, "")
	count := primary.inviteCount()
	end(call("tel:+442079460001"))
	if primary.inviteCount() != count+1 || alternate.invites.Load() != beforeB+calls {
		t.Error("single-trunk rule changed")
	}
	eventuallyApp(t, "all carrier call legs released", func() bool {
		live, _ := a.Calls.Count()
		return live == 0 && a.Env.Routing().Trunk("a").Active.Load() == 0 && a.Env.Routing().Trunk("b").Active.Load() == 0
	})
}
