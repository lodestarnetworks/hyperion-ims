package timerwheel

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// A callback that panics is logged and counted, not passed over in
// silence, and the wheel goes on firing the other timers.
func TestPanickingCallbackIsCounted(t *testing.T) {
	w := New(time.Millisecond)
	defer w.Stop()
	before := safe.Panics()
	w.AfterFunc(time.Millisecond, func() { panic("callback failed") })
	fired := make(chan struct{})
	w.AfterFunc(20*time.Millisecond, func() { close(fired) })
	select {
	case <-fired:
	case <-time.After(3 * time.Second):
		t.Fatal("the wheel stopped firing timers")
	}
	for deadline := time.Now().Add(3 * time.Second); safe.Panics() == before && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if safe.Panics() != before+1 {
		t.Fatalf("panics counted: %d, want 1", safe.Panics()-before)
	}
}
