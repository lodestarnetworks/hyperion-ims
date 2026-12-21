package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// TestOfflineCharging: an answered call is reported to the CDF as START
// then STOP (Rf), with INTERIM records while it lasts.
func TestOfflineCharging(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Rf"}
		cfg.SCSCF.Charging.Offline = config.OfflineCharging{Enabled: true, Interim: config.D(300 * time.Millisecond)}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []any{alice, bob} {
		_ = u
	}
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	time.Sleep(700 * time.Millisecond)
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		hss.mu.Lock()
		var types []string
		for _, x := range hss.acrs {
			types = append(types, map[uint32]string{2: "START", 3: "INTERIM", 4: "STOP"}[x])
		}
		hss.mu.Unlock()
		got := strings.Join(types, ",")
		if strings.HasPrefix(got, "START,INTERIM") && strings.HasSuffix(got, ",STOP") {
			break
		}
		if time.Now().After(deadline) {
			var b strings.Builder
			a.Env.M.Reg.WriteProm(&b)
			t.Fatalf("CDF saw %q; metrics:\n%s", got, grepLines(b.String(), "rf_"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if a.Rf.Live() != 0 {
		t.Fatalf("%d calls still being accounted", a.Rf.Live())
	}
}

// TestMessageCharging: each MESSAGE a subscriber sends is debited (Ro
// event charging); with no credit it is refused with 402.
func TestMessageCharging(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Ro"}
		cfg.SCSCF.Charging.Enabled, cfg.SCSCF.Charging.Scope, cfg.SCSCF.Charging.Messages = true, "all", true
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if res, err := alice.SendMessage(ctx, "tel:+447700900102", "hello"); err != nil || res.StatusCode != 200 {
		t.Fatalf("message with credit: %v %+v", err, res)
	}
	hss.mu.Lock()
	events := 0
	for _, x := range hss.ccrs {
		if x == 4 {
			events++
		}
	}
	hss.denyEvents = true
	hss.mu.Unlock()
	if events != 1 {
		t.Fatalf("%d event charging requests for one message", events)
	}
	if res, err := alice.SendMessage(ctx, "tel:+447700900102", "no credit"); err == nil && res.StatusCode != 402 || res == nil {
		t.Fatalf("message without credit: %v %+v", err, res)
	}
}
