package timerwheel

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestStopReleases: a stopped timer lets go of its callback at once, so
// what the callback refers to can be collected before the timer's slot
// comes round.
func TestStopReleases(t *testing.T) {
	w := New(time.Millisecond)
	defer w.Stop()
	big := make([]byte, 1<<20)
	tm := w.AfterFunc(time.Hour, func() { _ = big[0] })
	if !tm.Stop() {
		t.Fatal("a pending timer must stop")
	}
	if tm.fn != nil {
		t.Fatal("a stopped timer keeps its callback")
	}
	if tm.Stop() {
		t.Fatal("a timer stops only once")
	}
	var nilTimer *Timer
	if nilTimer.Stop() {
		t.Fatal("a nil timer is not pending")
	}
}

// TestStopOrFire: with timers stopped while they fire, each is either
// stopped or fired, exactly once.
func TestStopOrFire(t *testing.T) {
	w := New(time.Millisecond)
	defer w.Stop()
	const n = 4000
	var fired, stopped atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		tm := w.AfterFunc(time.Duration(i%25)*time.Millisecond, func() { fired.Add(1) })
		if i%2 == 0 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(i%13) * time.Millisecond)
				if tm.Stop() {
					stopped.Add(1)
				}
			}()
		}
	}
	wg.Wait()
	deadline := time.Now().Add(2 * time.Second)
	for fired.Load()+stopped.Load() < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := fired.Load() + stopped.Load(); got != n {
		t.Fatalf("%d fired and %d stopped of %d", fired.Load(), stopped.Load(), n)
	}
	if fired.Load() < n/2 {
		t.Fatalf("only %d fired", fired.Load())
	}
}
