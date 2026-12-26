package safe

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecoverStopsPanicAndCounts(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	before := Panics()
	func() {
		defer Recover(log, "unit")
		var m map[string]int
		m["x"] = 1 // panics: assignment to entry in nil map
	}()
	if Panics() != before+1 {
		t.Fatalf("Panics() = %d, want %d", Panics(), before+1)
	}
	if out := buf.String(); !strings.Contains(out, "where=unit") || !strings.Contains(out, "nil map") {
		t.Fatalf("log = %q", out)
	}
}

func TestRecoverWithoutPanicDoesNothing(t *testing.T) {
	before := Panics()
	func() { defer Recover(nil, "quiet") }()
	if Panics() != before {
		t.Fatal("counted a panic that did not happen")
	}
}

func TestHandleRunsCleanUpOnlyAfterPanic(t *testing.T) {
	cleaned := 0
	func() {
		defer Handle(nil, "ok", func(any) { cleaned++ })
	}()
	if cleaned != 0 {
		t.Fatal("clean-up ran without a panic")
	}
	var got any
	func() {
		defer Handle(nil, "bad", func(p any) { cleaned++; got = p })
		panic("boom")
	}()
	if cleaned != 1 || got != "boom" {
		t.Fatalf("cleaned=%d got=%v", cleaned, got)
	}
}

func TestGoRecovers(t *testing.T) {
	before := Panics()
	var wg sync.WaitGroup
	wg.Add(1)
	Go(nil, "goroutine", func() {
		defer wg.Done()
		panic("boom")
	})
	wg.Wait()
	// fn's deferred wg.Done runs before the wrapper's Recover, so wait for
	// the count rather than assume it.
	for deadline := time.Now().Add(5 * time.Second); Panics() == before && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if Panics() != before+1 {
		t.Fatalf("Panics() = %d, want %d", Panics(), before+1)
	}
}

func TestRunReportsOutcome(t *testing.T) {
	if !Run(nil, "fine", func() {}) {
		t.Fatal("Run reported a panic for a normal return")
	}
	if Run(nil, "divide", func() {
		zero := 0
		_ = 1 / zero
	}) {
		t.Fatal("Run reported success after a panic")
	}
}
