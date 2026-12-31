package app

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// Answer observers run unlocked. Simulate the genuine hangup at the
// earliest instant that observer can see the answered leg.
func TestRFEndBeforeAnswerPublication(t *testing.T) {
	h := &fakeHSS{}
	h.start(t)
	a, _ := startIMS(t, h, func(cfg *config.Config) {
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Rf"}
		cfg.SCSCF.Charging.Offline = config.OfflineCharging{Enabled: true, CDFRealm: testDomain, CDFHost: "hss.test", Legs: []string{"orig"}}
	})
	key := calls.Key("scscf", "reordered.example.invalid", "orig")
	observed := false
	prev := a.Calls.Observe
	a.Calls.Observe = func(step string, c calls.Call) {
		if prev != nil {
			prev(step, c)
		}
		if step == "answered" && c.Key == key {
			_, observed = a.Calls.End(key, 200, "", "callee")
		}
	}
	a.Calls.Start(&calls.Call{Key: key, Function: "scscf", Leg: "orig", CallID: "reordered.example.invalid", FromTag: "caller"})
	a.Calls.Answer(key, "answer")
	if !observed || a.Rf.Live() != 0 {
		a.Rf.Leave(key)
		t.Fatal("late answer left a billing writer after the hang-up")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		got := append([]uint32(nil), h.acrs...)
		h.mu.Unlock()
		if len(got) >= 2 || time.Now().After(deadline) {
			if len(got) != 2 || got[0] != 2 || got[1] != 4 {
				t.Fatalf("want START then STOP, got %v", got)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
