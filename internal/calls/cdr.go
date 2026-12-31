package calls

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Allow a simultaneous release of 50,000 calls with up to four tracked
// legs each and 62,144 records of headroom. Only the pointer slots (2 MiB
// on a 64-bit host) are allocated up front. The bound includes the record
// being written, even during a disk outage. A full queue rejects newest
// records without holding up signaling. This RAM buffer is not a billing
// ledger or durable grant journal.
const cdrCapacity = 1 << 18

type CDRStats struct {
	Enabled  bool   `json:"enabled"`
	Degraded bool   `json:"degraded"`
	Pending  int    `json:"pending"`
	Capacity int    `json:"capacity"`
	Written  uint64 `json:"written"`
	Errors   uint64 `json:"errors"`
	Dropped  uint64 `json:"dropped"`
}

type cdrFile interface {
	io.WriteCloser
	Sync() error
}

type cdrWriter struct {
	mu                sync.Mutex // counters and admission only; never held for I/O
	stats             CDRStats
	closed, uncertain bool
	records           chan *Call
	flush             chan chan struct{}
	stop, done        chan struct{}
	open              func(day string) (cdrFile, error)
	wrote             func(Call) // set before the first record comes, if anybody wants to know

	// Only the writer goroutine accesses the following fields.
	file      cdrFile
	day       string
	rec       *Call
	remaining []byte
}

func newCDRWriter(capacity int, open func(string) (cdrFile, error)) *cdrWriter {
	w := &cdrWriter{records: make(chan *Call, capacity), open: open, flush: make(chan chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	w.stats = CDRStats{Enabled: true, Capacity: capacity}
	go w.run()
	return w
}

// Stats reports local writer state. Written counts accepted complete JSONL
// lines. Errors count failed I/O attempts, including retries and sync errors.
func (t *Table) Stats() CDRStats {
	if t.cdr == nil {
		return CDRStats{}
	}
	return t.cdr.snapshot()
}

func (w *cdrWriter) snapshot() CDRStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.stats
	s.Degraded = s.Degraded || w.uncertain || s.Dropped > 0 || s.Pending == s.Capacity
	return s
}

// enqueue runs in the same order as insertion in the recent-call ring.
// The sender never waits for disk, JSON encoding, retry or log output.
func (w *cdrWriter) enqueue(c Call) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.stats.Pending >= w.stats.Capacity {
		w.stats.Dropped++
		return w.stats.Dropped
	}
	if c.MediaStats != nil {
		snap := *c.MediaStats
		c.MediaStats = &snap
	}
	w.stats.Pending++
	w.records <- &c
	return 0
}

func reportCDRDrops(dropped uint64) {
	if dropped != 0 && dropped&(dropped-1) == 0 {
		slog.Error("CDR queue full or closed; records dropped", "dropped", dropped)
	}
}

func (w *cdrWriter) fault(err error, uncertain bool) {
	w.mu.Lock()
	w.stats.Errors++
	n := w.stats.Errors
	first := !w.stats.Degraded
	w.stats.Degraded = true
	w.uncertain = w.uncertain || uncertain
	w.mu.Unlock()
	if first || n&(n-1) == 0 {
		slog.Error("CDR writer error", "errors", n, "err", err)
	}
}

func (w *cdrWriter) sync() {
	if w.file != nil {
		if err := w.file.Sync(); err != nil {
			w.fault(err, true)
		}
	}
}

func (w *cdrWriter) rotate() {
	if w.file == nil {
		return
	}
	w.sync()
	if err := w.file.Close(); err != nil {
		w.fault(err, true)
	}
	w.file = nil
}

// Leave a pre-existing torn tail intact for investigation, on its own line.
// Never fuse a new CDR to a fragment left by a process or host crash.
var errPartialTail = errors.New("previous CDR file ends in an incomplete line")

func openCDR(dir, day string) (cdrFile, error) {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "cdr-"+day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0640)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && st.Size() > 0 {
		var tail [1]byte
		if _, err = f.ReadAt(tail[:], st.Size()-1); err == nil && tail[0] != '\n' {
			if _, err = f.Write([]byte{'\n'}); err == nil {
				return f, errPartialTail
			}
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Acknowledge only an entire line. Keep any unaccepted suffix at the head
// across retries so partial writes cannot duplicate prefixes or reorder CDRs.
func (w *cdrWriter) writeOne() error {
	if w.remaining == nil {
		b, err := json.Marshal(w.rec)
		if err != nil {
			w.fault(errors.New("CDR cannot be encoded"), true)
			w.mu.Lock()
			w.stats.Pending--
			w.stats.Dropped++
			w.mu.Unlock()
			w.rec = nil
			return nil
		}
		w.remaining = append(b, '\n')
	}
	day := w.rec.Ended.UTC().Format("2006-01-02")
	if w.file == nil || day != w.day {
		w.rotate()
		f, err := w.open(day)
		if errors.Is(err, errPartialTail) {
			w.fault(err, true)
		} else if err != nil {
			return err
		}
		w.file, w.day = f, day
	}
	n, err := w.file.Write(w.remaining)
	w.remaining = w.remaining[n:]
	if len(w.remaining) > 0 {
		if err == nil {
			err = io.ErrShortWrite
		}
		return err
	}
	if err != nil {
		w.fault(err, true)
	} // bytes accepted, outcome uncertain; never duplicate
	rec := *w.rec
	w.remaining, w.rec = nil, nil
	w.mu.Lock()
	w.stats.Written++
	w.stats.Pending--
	w.stats.Degraded = false
	w.mu.Unlock()
	if w.wrote != nil {
		w.wrote(rec)
	}
	return nil
}

// drain snapshots the barrier so a continuous stream of calls cannot
// indefinitely postpone a flush.
func (w *cdrWriter) drain() error {
	n := w.snapshot().Pending
	for range n {
		if w.rec == nil {
			w.rec = <-w.records
		}
		if err := w.writeOne(); err != nil {
			return err
		}
	}
	return nil
}

func (w *cdrWriter) run() {
	defer close(w.done)
	defer w.rotate()
	var retry <-chan time.Time
	delay := 100 * time.Millisecond
	for {
		incoming := w.records
		if retry != nil || w.rec != nil {
			incoming = nil
		}
		var barrier chan struct{}
		select {
		case <-w.stop:
			// No further records are admitted. A final retry handles a
			// recovered disk even when shutdown arrives during backoff.
			if err := w.drain(); err != nil {
				w.fault(err, false)
				if err = w.drain(); err != nil {
					w.fault(err, true)
					w.mu.Lock()
					n := w.stats.Pending
					w.stats.Dropped += uint64(n)
					w.stats.Pending = 0
					w.mu.Unlock()
					slog.Error("CDR storage unavailable at shutdown; records dropped", "count", n)
					w.rec, w.remaining = nil, nil
					for len(w.records) > 0 {
						<-w.records
					}
				}
			}
			return
		case barrier = <-w.flush:
		case <-retry:
		case w.rec = <-incoming:
		}
		var err error
		if barrier != nil {
			err = w.drain()
			w.sync()
		} else {
			err = w.writeOne()
		}
		if err != nil {
			w.fault(err, false)
			retry = time.After(delay)
			delay = min(5*time.Second, delay*2)
		} else {
			retry = nil
			delay = 100 * time.Millisecond
		}
		if barrier != nil {
			close(barrier)
		}
	}
}

// Flush waits for a write and sync attempt for every previously admitted
// record. On failure the remaining records stay queued in original order.
func (t *Table) Flush() {
	w := t.cdr
	if w == nil {
		return
	}
	done := make(chan struct{})
	timeout := time.After(2 * time.Second)
	select {
	case <-w.done:
		return
	case <-timeout:
		w.fault(errors.New("CDR flush request timed out"), false)
		return
	case w.flush <- done:
	}
	select {
	case <-done:
	case <-timeout:
		w.fault(errors.New("CDR flush timed out"), false)
	}
}

func (w *cdrWriter) shutdown() {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.stop)
	}
	w.mu.Unlock()
}

// Close drains the writer once. A stalled device must not hang shutdown;
// a timeout is surfaced and outstanding records remain counted as pending.
func (t *Table) Close() {
	w := t.cdr
	if w == nil {
		return
	}
	t.mu.Lock()
	t.closing = true
	if t.finishing == 0 {
		w.shutdown()
	}
	t.mu.Unlock()
	select {
	case <-w.done:
	case <-time.After(5 * time.Second):
		w.fault(errors.New("CDR shutdown drain timed out"), true)
	}
}

// Ending reports whether legs that have ended still release what they held.
func (t *Table) Ending() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.finishing > 0
}

// DrainCounts covers the interval between a leg leaving the live table
// and the writer accepting its record. Lock order matches end.
func (t *Table) DrainCounts() (live, answered, pending int, degraded bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.Stats()
	return len(t.live), t.answered, t.finishing + s.Pending, s.Degraded
}
