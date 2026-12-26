package tas

import (
	"bytes"
	"log/slog"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
)

// TestPlainTargetSkipCounted (R8-TAS-LOGCAP): a callee's handset names a
// call deflection's target in its 3xx Contact, so it can name a new one
// that is not a plain URI on every call. Each is counted, none is logged
// or kept, and the warning about stored targets the operator must set
// again is not silenced by them.
func TestPlainTargetSkipCounted(t *testing.T) {
	c := config.Default()
	c.ApplyDefaults()
	var logged bytes.Buffer
	s := &TAS{Env: core.NewEnv(c, slog.New(slog.NewTextHandler(&logged, nil)), nil, events.NewBus(16), nil)}
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}

	// 512 distinct targets of 64 KB, a Contact as large as a datagram.
	const deflections = 512
	pad := strings.Repeat("a", 64<<10)
	before := heap()
	for i := 0; i < deflections; i++ {
		v := "sip:" + strconv.Itoa(i) + pad + "@example.com;x=<sip:192.0.2.1>"
		if s.plainTarget("cd", "447700900001", v, s.targetURI(v)) {
			t.Fatal("a deflection target that is not plain was used")
		}
	}
	if grew := heap() - before; grew > 4<<20 {
		t.Errorf("the heap grew by %d bytes over %d distinct deflection targets", grew, deflections)
	}
	if n := s.M.Sessions.With("tas", "cd", "target_not_plain").Value(); n != deflections {
		t.Errorf("%d deflections counted, want %d", n, deflections)
	}
	if strings.Contains(logged.String(), "level=WARN") {
		t.Errorf("deflection targets were logged:\n%.300s", logged.String())
	}

	for i := 0; i < 3; i++ {
		s.plainTarget("cdiv", "447700900002", notPlain[0], s.targetURI(notPlain[0]))
		s.plainTarget("fa", "447700900002", notPlain[2], s.targetURI(notPlain[2]))
	}
	if n := strings.Count(logged.String(), "forwarding target not used"); n != 1 {
		t.Errorf("stored targets logged %d times after the deflections, want once:\n%s", n, logged.String())
	}
	for _, leg := range []string{"cdiv", "fa"} {
		if n := s.M.Sessions.With("tas", leg, "target_not_plain").Value(); n != 3 {
			t.Errorf("leg %s: %d skips counted, want 3", leg, n)
		}
	}
}

// The warning about skipped targets comes at most once every ten seconds
// and says how many were skipped since the line before.
func TestSkipLogPaced(t *testing.T) {
	var l skipLog
	t0 := time.Now()
	if n, ok := l.skip(t0); !ok || n != 1 {
		t.Fatalf("first skip: %d %v", n, ok)
	}
	for i := 1; i <= 5; i++ {
		if _, ok := l.skip(t0.Add(time.Duration(i) * time.Second)); ok {
			t.Fatalf("logged again %d s later", i)
		}
	}
	if n, ok := l.skip(t0.Add(11 * time.Second)); !ok || n != 6 {
		t.Fatalf("eleven seconds later: %d %v, want 6 true", n, ok)
	}
}
