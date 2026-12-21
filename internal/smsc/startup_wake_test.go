package smsc

import (
	"testing"
	"testing/synctest"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
)

// Reload a durable message and drive the real queue worker. All RP references
// are occupied, making an attempted send observable in LastError without SIP.
// The worker, holdoff and reconcile timer use the same virtual clock.
func TestStartupWake(t *testing.T) {
	for _, tc := range []struct {
		name              string
		smma, slow, local bool
	}{
		{"register_peer_finished", false, false, false},
		{"memory_available_peer_finished", true, false, false},
		{"slow_reconcile_after_holdoff", false, true, false},
		{"local_after_reconcile_before_holdoff", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				s := &SMSC{Env: &core.Env{M: core.NewMetrics()}}
				k := new(compiled)
				k.cfg.Queue.Retry = []config.Duration{{Duration: time.Hour}}
				s.conf.Store(k)
				s.corr.init()
				for _, dest := range []string{"old", "fresh"} {
					for ref := range 256 {
						if !s.corr.claim(corrKey(dest, byte(ref)), new(pending)) {
							t.Fatal("duplicate fixture reference")
						}
					}
				}
				msg := func(id string) *qmsg {
					now := time.Now()
					return &qmsg{ID: id, To: id, Created: now, Next: now, Expires: now.Add(time.Hour), Parts: []qpart{{TPDU: []byte{1}}}}
				}
				open := func() *queue {
					q, err := openQueue(dir, nil, s)
					if err != nil {
						t.Fatal(err)
					}
					return q
				}
				old := msg("old")
				old.MemoryFull = tc.smma
				s.q = open()
				if err := s.q.add(old); err != nil {
					t.Fatal(err)
				}
				s.q = open()
				q := s.q
				if q.msgs["old"] == nil {
					t.Fatal("stored message absent after restart")
				}
				reconciled := false
				share := Share{Self: "local",
					State: func(id string) (string, bool, bool) {
						if tc.slow {
							time.Sleep(ShareHoldoff)
						}
						reconciled = true
						if tc.local {
							return "local", false, true
						}
						return "peer", true, true
					},
					Put:    func(string, []byte, time.Time) {},
					Delete: func(string) {},
				}
				if err := s.ShareQueue(share, make([]byte, 32)); err != nil {
					t.Fatal(err)
				}
				stop := make(chan struct{})
				defer close(stop)
				go q.run(stop)
				inspect := func(id string) (held, attempted bool) {
					synctest.Wait()
					q.mu.Lock()
					defer q.mu.Unlock()
					m := q.msgs[id]
					return m != nil, m != nil && m.LastError != ""
				}
				heldOnly := func() {
					t.Helper()
					if held, attempted := inspect("old"); !held || attempted {
						t.Fatal("stored message reached delivery before startup checks finished")
					}
				}
				if tc.local {
					time.Sleep(ShareHoldoff - ShareHoldoff/20)
					synctest.Wait()
					if !reconciled {
						t.Fatal("reconcile did not run")
					}
				}
				s.Woken("old", tc.smma)
				heldOnly()
				if tc.local {
					time.Sleep(2 * time.Second)
					if held, attempted := inspect("old"); !held || !attempted {
						t.Fatal("still-owned message did not resume")
					}
					return
				}
				if err := q.add(msg("fresh")); err != nil {
					t.Fatal(err)
				}
				if held, attempted := inspect("fresh"); !held || !attempted {
					t.Fatal("fresh queue work blocked by startup")
				}
				time.Sleep(ShareHoldoff + time.Second)
				if tc.slow {
					heldOnly()
					s.Woken("old", false)
					heldOnly()
					time.Sleep(ShareHoldoff)
				}
				if held, _ := inspect("old"); held || !reconciled {
					t.Fatal("peer completion was not reconciled")
				}
				if q.delivered.Load() != 0 {
					t.Fatal("unexpected local completion")
				}
			})
		})
	}
}
