package gopool

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// A task that panics ends there: the panic is counted, and the pool and
// its worker go on running tasks.
func TestPanickingTaskIsContained(t *testing.T) {
	p := New(time.Second, 4)
	before := safe.Panics()
	ran := make(chan int, 2)
	p.Go(func() {
		ran <- 1
		panic("task failed")
	})
	select {
	case <-ran:
	case <-time.After(3 * time.Second):
		t.Fatal("the task did not run")
	}
	for deadline := time.Now().Add(3 * time.Second); safe.Panics() == before && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if safe.Panics() != before+1 {
		t.Fatalf("panics counted: %d, want 1", safe.Panics()-before)
	}
	p.Go(func() { ran <- 2 })
	select {
	case <-ran:
	case <-time.After(3 * time.Second):
		t.Fatal("the pool stopped running tasks")
	}
}
