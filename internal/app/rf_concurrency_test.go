package app

import (
	"fmt"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"sync"
	"testing"
	"time"
)

func TestRFImmediateHangup(t *testing.T) {
	h := &fakeHSS{}
	h.start(t)
	a, _ := startIMS(t, h, func(c *config.Config) {
		c.Diameter.Peers[0].Applications = []string{"Cx", "Rf"}
		c.SCSCF.Charging.Offline = config.OfflineCharging{Enabled: true, CDFRealm: testDomain, CDFHost: "hss.test", Legs: []string{"orig"}}
	})
	const count = 64
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := fmt.Sprintf("isolated-%d@example.invalid", i)
			c := calls.Call{Key: key, CallID: key, Function: "scscf", Leg: "orig", Created: time.Now(), Answered: time.Now()}
			a.Rf.Answered(c)
			c.Ended = time.Now()
			a.Rf.Ended(c)
		}(i)
	}
	wg.Wait()
	if a.Rf.Live() != 0 {
		t.Fatalf("accounting sessions still active %d", a.Rf.Live())
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		types := append([]uint32(nil), h.acrs...)
		h.mu.Unlock()
		if len(types) >= 2*count || time.Now().After(deadline) {
			var starts, stops int
			for _, typ := range types {
				switch typ {
				case 2:
					starts++
				case 4:
					stops++
				default:
					t.Errorf("unexpected ACR type %d", typ)
				}
			}
			if starts != count || stops != count {
				t.Fatalf("got %d START and %d STOP for %d answered legs", starts, stops, count)
			}
			t.Logf("concurrent immediate hangups: %d START, %d STOP, 0 live sessions", starts, stops)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
