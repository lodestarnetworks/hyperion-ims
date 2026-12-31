package calls

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeCDR struct {
	bytes.Buffer
	write             func([]byte) (int, error)
	syncErr, closeErr error
}

func (f *fakeCDR) Write(b []byte) (int, error) {
	if f.write != nil {
		return f.write(b)
	}
	return f.Buffer.Write(b)
}
func (f *fakeCDR) Close() error { return f.closeErr }
func (f *fakeCDR) Sync() error  { return f.syncErr }

func writerFixture(t *testing.T, capacity int, f *fakeCDR) *Table {
	t.Helper()
	tb := NewTable(2000, "")
	tb.cdr = newCDRWriter(capacity, func(string) (cdrFile, error) { return f, nil })
	t.Cleanup(tb.Close)
	return tb
}

func record(tb *Table, id string) {
	tb.Start(&Call{Key: id, CallID: id})
	tb.Answer(id, "tag")
	tb.End(id, 200, "OK", "caller")
}

func readIDs(t *testing.T, b []byte) []string {
	t.Helper()
	if !bytes.HasSuffix(b, []byte{'\n'}) {
		t.Fatal("missing final newline")
	}
	var ids []string
	for _, line := range bytes.Split(bytes.TrimSuffix(b, []byte{'\n'}), []byte{'\n'}) {
		var c Call
		if err := json.Unmarshal(line, &c); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.CallID)
	}
	return ids
}

func TestCDRPartialWrite(t *testing.T) {
	for _, name := range []string{"short", "disk_error", "all_bytes_error"} {
		t.Run(name, func(t *testing.T) {
			f := &fakeCDR{}
			f.write = func(p []byte) (int, error) {
				f.write = nil
				n := len(p) / 2
				var err error
				if name != "short" {
					err = io.ErrClosedPipe
				}
				if name == "all_bytes_error" {
					n = len(p)
				}
				f.Buffer.Write(p[:n])
				return n, err
			}
			tb := writerFixture(t, 32, f)
			for _, id := range []string{"a", "b", "c"} {
				record(tb, id)
			}
			tb.Flush()
			tb.Flush()
			tb.Close()
			if got := strings.Join(readIDs(t, f.Bytes()), ""); got != "abc" {
				t.Fatalf("order or duplication: %s", got)
			}
			s := tb.Stats()
			if s.Errors != 1 || s.Dropped != 0 || s.Pending != 0 || s.Written != 3 || s.Degraded != (name == "all_bytes_error") {
				t.Fatal(s)
			}
		})
	}
}

func TestCDRBoundedAndIndependent(t *testing.T) {
	f := &fakeCDR{}
	entered, release := make(chan struct{}), make(chan struct{})
	f.write = func(b []byte) (int, error) {
		f.write = nil
		close(entered)
		<-release
		return f.Buffer.Write(b)
	}
	tb := writerFixture(t, 3, f)
	var unblock sync.Once
	defer unblock.Do(func() { close(release) })
	record(tb, "first")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no write")
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for _, id := range []string{"second", "third", "fourth"} {
			record(tb, id)
		}
		tb.Start(&Call{Key: "still-live"})
		tb.Answer("still-live", "tag")
		if live, answered := tb.Count(); live != 1 || answered != 1 {
			t.Error("writer stalled live state")
		}
	}()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("disk blocked signaling")
	}
	s := tb.Stats()
	if live, answered, pending, degraded := tb.DrainCounts(); live != 1 || answered != 1 || pending != 3 || !degraded {
		t.Fatal("maintenance did not see congested writer")
	}
	if s.Pending != 3 || s.Capacity != 3 || s.Dropped != 1 || !s.Degraded || len(tb.Recent(10, "")) != 4 {
		t.Fatal(s)
	}
	unblock.Do(func() { close(release) })
	tb.Close()
	if got := strings.Join(readIDs(t, f.Bytes()), ","); got != "first,second,third" {
		t.Fatalf("wrong eviction: %s", got)
	}
	record(tb, "after-close")
	if s := tb.Stats(); s.Dropped != 2 || s.Written != 3 || s.Pending != 0 {
		t.Fatal(s)
	}
}

func TestCDRStorageRecovery(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "cdr")
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	tb := NewTable(5, dir)
	defer tb.Close()
	var written atomic.Int32
	tb.OnWritten = func(c Call) {
		if c.State == "ended" {
			written.Add(1)
		}
	}
	record(tb, "a")
	record(tb, "b")
	tb.Flush()
	if s := tb.Stats(); s.Pending != 2 || s.Errors == 0 || !s.Degraded || s.Dropped != 0 || written.Load() != 0 {
		t.Fatal(s, written.Load())
	}
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(3 * time.Second)
	for tb.Stats().Pending != 0 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	tb.Flush()
	if s := tb.Stats(); s.Pending != 0 || s.Written != 2 || s.Degraded {
		t.Fatal(s)
	}
	for written.Load() != 2 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if n := written.Load(); n != 2 {
		t.Errorf("told of %d records on the disk", n)
	}
	nowhere := NewTable(5, "") // nothing to wait for
	nowhere.OnWritten = tb.OnWritten
	if record(nowhere, "c"); written.Load() != 3 {
		t.Error("not told that a call is over whose record is kept nowhere")
	}
	tb.Close()
	recovered := NewTable(5, dir)
	defer recovered.Close()
	recovered.LoadRecent()
	if got := recovered.Recent(10, ""); len(got) != 2 || got[0].CallID != "b" || got[1].CallID != "a" {
		t.Fatal("restart lost order")
	}
}

func TestCDRShutdownFailures(t *testing.T) {
	f := &fakeCDR{write: func([]byte) (int, error) { return 0, io.ErrClosedPipe }, syncErr: io.ErrShortWrite, closeErr: io.ErrClosedPipe}
	tb := writerFixture(t, 16, f)
	record(tb, "a")
	record(tb, "b")
	tb.Close()
	tb.Close()
	if s := tb.Stats(); s.Written != 0 || s.Pending != 0 || s.Dropped != 2 || s.Errors < 4 || !s.Degraded {
		t.Fatal(s)
	}
}

func TestCDRTornTailAndRotation(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "cdr-2026-01-01.jsonl")
	if err := os.WriteFile(name, []byte("fragment"), 0600); err != nil {
		t.Fatal(err)
	}
	tb := NewTable(2, dir)
	for i, d := range []int{1, 2, 1} {
		tb.cdr.enqueue(Call{CallID: fmt.Sprint(i), Ended: time.Date(2026, 1, d, 1, 2, 3, 0, time.UTC)})
	}
	tb.Close()
	got, err := os.ReadFile(name)
	if err != nil || !bytes.HasPrefix(got, []byte("fragment\n")) {
		t.Fatal("torn line not separated")
	}
	if strings.Join(readIDs(t, got[len("fragment\n"):]), "") != "02" {
		t.Fatal("day one failed")
	}
	got, err = os.ReadFile(filepath.Join(dir, "cdr-2026-01-02.jsonl"))
	if err != nil || strings.Join(readIDs(t, got), "") != "1" {
		t.Fatal("day two failed")
	}
	if s := tb.Stats(); s.Errors != 1 || !s.Degraded || s.Written != 3 || s.Dropped != 0 {
		t.Fatal(s)
	}
}

func TestCDRInvalidAndMutableFields(t *testing.T) {
	f := &fakeCDR{}
	tb := writerFixture(t, 16, f)
	tb.Start(&Call{Key: "bad", Duration: math.NaN()})
	tb.End("bad", 400, "", "")
	tb.Start(&Call{Key: "good", CallID: "good"})
	tb.OnCleanup("good", func(c *Call) { c.MediaStats = &media.Stats{Recording: "at cleanup"} })
	tb.OnEnd = func(c Call) { c.MediaStats.Recording = "later" }
	tb.End("good", 200, "", "")
	tb.Close()
	if s := tb.Stats(); s.Dropped != 1 || s.Written != 1 || s.Errors != 1 || !s.Degraded {
		t.Fatal(s)
	}
	if !strings.Contains(f.String(), "at cleanup") || strings.Contains(f.String(), "later") {
		t.Fatal("mutable callback leaked into CDR")
	}
}

func TestCDRConcurrentOrder(t *testing.T) {
	f := &fakeCDR{}
	tb := writerFixture(t, 2048, f)
	var wg sync.WaitGroup
	var seq atomic.Int64
	for range 8 {
		wg.Go(func() {
			for i := range 200 {
				record(tb, fmt.Sprint(seq.Add(1)))
				if i%55 == 0 {
					tb.Flush()
				}
				tb.Stats()
				tb.Count()
			}
		})
	}
	wg.Wait()
	for range 4 {
		wg.Go(tb.Flush)
		wg.Go(tb.Close)
	}
	wg.Wait()
	ids := readIDs(t, f.Bytes())
	calls := tb.Recent(2000, "")
	if len(ids) != 1600 || len(ids) != len(calls) || tb.Stats().Dropped != 0 {
		t.Fatal("missing records")
	}
	for i, id := range ids {
		if calls[len(calls)-i-1].CallID != id {
			t.Fatal("writer reordered records")
		}
	}
}

func TestLiveCountTransitions(t *testing.T) {
	tb := NewTable(2, "")
	test := func(wantLive, wantAnswered int) {
		t.Helper()
		if live, answered := tb.Count(); live != wantLive || answered != wantAnswered || tb.LiveCount() != live {
			t.Fatalf("got %d,%d want %d,%d", live, answered, wantLive, wantAnswered)
		}
	}
	a := tb.Start(&Call{Key: "a", State: "answered"})
	tb.Start(&Call{Key: "a", State: "answered"})
	test(1, 1)
	tb.Start(&Call{Key: "b"})
	tb.Early("b")
	test(2, 1)
	tb.Update("a", func(c *Call) { c.State = "setup" })
	test(2, 0)
	if !tb.AttachResource("a", a, func(c *Call) { c.State = "answered" }, func(*Call) {}) {
		t.Fatal("resource attachment failed")
	}
	tb.Answer("b", "x")
	tb.Answer("b", "x")
	test(2, 2)
	tb.End("b", 200, "", "")
	tb.End("a", 200, "", "")
	test(0, 0)
	if tb.Stats().Enabled {
		t.Fatal("unexpected writer")
	}
}

func TestCDRCloseWaitsForAdmittedCleanup(t *testing.T) {
	f := &fakeCDR{}
	tb := writerFixture(t, 10, f)
	entered, release := make(chan struct{}), make(chan struct{})
	tb.Start(&Call{Key: "cleanup", CallID: "cleanup"})
	tb.OnCleanup("cleanup", func(c *Call) { close(entered); <-release; c.MediaStats = &media.Stats{Recording: "done"} })
	go tb.End("cleanup", 200, "", "")
	<-entered
	if live, answered, pending, degraded := tb.DrainCounts(); live != 0 || answered != 0 || pending != 1 || degraded {
		t.Error("cleanup in progress went missing")
	}
	closed := make(chan struct{})
	go func() { tb.Close(); close(closed) }()
	select {
	case <-closed:
		close(release)
		t.Fatal("shutdown skipped active finalizer")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("shutdown stalled")
	}
	if s := tb.Stats(); s.Written != 1 || s.Dropped != 0 || !strings.Contains(f.String(), "done") {
		t.Fatal(s)
	}
}
