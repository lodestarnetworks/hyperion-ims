package calls

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func BenchmarkCallTableCount(b *testing.B) {
	for _, n := range []int{1000, 50000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			t := NewTable(1, "")
			for i := range n {
				id := fmt.Sprint(i)
				t.Start(&Call{Key: id, CallID: id})
				if i%2 == 0 {
					t.Answer(id, "tag")
				}
			}
			for b.Loop() {
				live, answered := t.Count()
				if live != n || answered != n/2 {
					b.Fatal("incorrect counts")
				}
			}
		})
	}
}

// Synthetic leg lifecycle including JSON encoding, local append, flush,
// sync and shutdown. Use -benchtime=50000x for a single 50k-record run.
func BenchmarkCDRBatch(b *testing.B) {
	tb := NewTable(5000, b.TempDir())
	b.ResetTimer()
	for i := range b.N {
		id := strconv.Itoa(i)
		c := &Call{Key: id, CallID: id, Caller: "441632960000", Callee: "442079460000", Function: "scscf", Leg: "orig", Trunk: "mock", Charged: true}
		tb.Start(c)
		tb.Answer(id, "answered")
		tb.End(id, 200, "OK", "caller")
	}
	tb.Flush()
	tb.Close()
	b.StopTimer()
	st := tb.Stats()
	if st.Errors != 0 || st.Dropped != 0 || st.Written != uint64(b.N) || st.Pending != 0 {
		b.Fatal(st)
	}
	b.ReportMetric(float64(st.Written), "records")
	b.ReportMetric(float64(st.Dropped), "drops")
	b.ReportMetric(float64(st.Errors), "writer_errors")
}

func TestCDRNetworkCapacity(t *testing.T) {
	tb := NewTable(1, t.TempDir())
	defer tb.Close()
	// A simultaneous release can produce four records per call. The
	// writer may be in a sync and unable to drain during that burst.
	if s := tb.Stats(); !s.Enabled || s.Capacity < 4*50_000 {
		t.Fatalf("insufficient network release capacity: %+v", s)
	}
}

// BenchmarkCDRFullQueueShutdown exercises the production shutdown watchdog.
// Run with -benchtime=1x. Pause the real file open until the queue fills,
// then time a direct Close (no preceding Flush) including append and sync.
func BenchmarkCDRFullQueueShutdown(b *testing.B) {
	for range b.N {
		b.StopTimer()
		dir := b.TempDir()
		gate := make(chan struct{})
		tb := NewTable(1, "")
		tb.cdr = newCDRWriter(cdrCapacity, func(day string) (cdrFile, error) {
			<-gate
			return openCDR(dir, day)
		})
		end := time.Now().UTC()
		stats := media.DirStats{Packets: 6000, Bytes: 1032000, Lost: 1, JitterMs: 1.25}
		for i := range cdrCapacity + 1 {
			id := "call-" + strconv.Itoa(i) + "@example.invalid"
			tb.cdr.enqueue(Call{CallID: id, Key: Key("accounts", id, "o"), Function: "accounts", Leg: "orig",
				FromTag: "a", ToTag: "b", Caller: "+441632960000", Callee: "sip:+441632960001@example.invalid",
				Created: end.Add(-123 * time.Second), Answered: end.Add(-120 * time.Second), Ended: end, Duration: 120,
				State: "ended", Code: 200, Reason: "OK", EndedBy: "caller", Media: "builtin",
				MediaStats: &media.Stats{FromCaller: stats, FromCallee: stats}})
		}
		full := tb.Stats()
		b.StartTimer()
		close(gate)
		tb.Close()
		b.StopTimer()
		if full.Pending != cdrCapacity || full.Written != 0 || full.Dropped != 1 || !full.Degraded {
			b.Fatalf("expected one rejection before release: %+v", full)
		}
		s := tb.Stats()
		if s.Written != cdrCapacity || s.Errors != 0 || s.Pending != 0 || s.Dropped != 1 {
			b.Fatalf("shutdown lost an admitted record: %+v", s)
		}
		b.ReportMetric(float64(s.Written), "drained")
		b.ReportMetric(float64(s.Dropped), "overflow")
		b.ReportMetric(float64(s.Errors), "writer_errors")
	}
}
