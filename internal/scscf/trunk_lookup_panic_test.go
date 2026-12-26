package scscf

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// slowLog is a log handler that takes its time over each record before it
// keeps the record's message and where it was logged from, as a log on a
// slow disk does.
type slowLog struct {
	delay time.Duration
	mu    sync.Mutex
	kept  []string
}

func (h *slowLog) Enabled(context.Context, slog.Level) bool { return true }

func (h *slowLog) Handle(_ context.Context, r slog.Record) error {
	time.Sleep(h.delay)
	where := ""
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "where" {
			where = a.Value.String()
		}
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.kept = append(h.kept, r.Message+": "+where)
	return nil
}

func (h *slowLog) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *slowLog) WithGroup(string) slog.Handler { return h }

func (h *slowLog) records() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.kept)
}

// A round of lookups of the trunks' names ends only once a panic in one of
// them has been recovered, counted and logged, however long the log takes:
// what reads the count when the round has ended reads it with the panic
// counted (R10-TRUNK-LOOKUP-FLAKE).
func TestTrunkNameLookupPanicCounted(t *testing.T) {
	s := newHopSCSCF(t)
	logged := &slowLog{delay: 250 * time.Millisecond}
	s.Log = slog.New(logged)
	s.Node.E.Res.SetPools(func(host string, port int, proto, key string) ([]transport.Target, bool) {
		if host == "panic.example" {
			panic("a lookup that fails badly")
		}
		return nil, false
	})
	nameTrunks(s, "panic.example")
	before := safe.Panics()
	s.refreshTrunkEnds(context.Background())
	if safe.Panics() == before {
		t.Error("the round ended before the panic was counted")
	}
	if got := logged.records(); !slices.Contains(got, "recovered from panic: trunk name lookup") {
		t.Errorf("the round ended before the panic was logged: %q", got)
	}
}
