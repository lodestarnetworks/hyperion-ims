package timerwheel

import (
	"testing"
	"time"
)

// A slow transport send must not freeze every other SIP and charging timer.
func TestBlockedCallbackIsolation(t *testing.T) {
	w := New(2 * time.Millisecond)
	defer w.Stop()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	w.AfterFunc(2*time.Millisecond, func() { close(entered); <-release })
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first timer did not start")
	}
	start := time.Now()
	w.AfterFunc(25*time.Millisecond, func() { close(done) })
	select {
	case <-done:
		if time.Since(start) < 25*time.Millisecond {
			t.Fatal("early timer")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("unrelated network timer stalled")
	}
}

// Deliberately delay the sweep without sleeping through a full revolution.
func TestElapsedDeadlines(t *testing.T) {
	w := New(time.Second)
	defer w.Stop()
	a := w.AfterFunc(10*time.Second, func() {})
	b := w.AfterFunc((slots+10)*time.Second, func() {})
	if a.due != 11 || b.due != slots+11 {
		t.Fatal("bad deadline")
	}
	d := w.sweep(11, nil)
	if len(d) != 1 || d[0] != a {
		t.Fatal("skipped or premature deadline")
	}
	d = w.sweep(2*slots+11, nil)
	if len(d) != 1 || d[0] != b {
		t.Fatal("lost overdue timer")
	}
}
