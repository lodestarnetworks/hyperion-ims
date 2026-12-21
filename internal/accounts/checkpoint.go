package accounts

import (
	"io"
	"sync"
	"time"
)

// SnapshotStatus reports only aggregate state for the local contact cache.
// DirtySince stays set through a pending write, including after an I/O
// failure. A change during a write is conservatively counted for the next.
type SnapshotStatus struct {
	DirtySince, LastSuccess       time.Time
	Duration                      time.Duration
	Publications, Failures, Bytes uint64
}

type snapshotMonitor struct {
	mu      sync.Mutex
	status  SnapshotStatus
	writing bool
	again   time.Time
}

func (m *snapshotMonitor) mark() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status.DirtySince.IsZero() {
		m.status.DirtySince = time.Now()
	}
	if m.writing && m.again.IsZero() {
		m.again = time.Now()
	}
}
func (m *snapshotMonitor) start() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writing = true
	m.again = time.Time{}
	return time.Now()
}
func (m *snapshotMonitor) end(start time.Time, n uint64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writing = false
	m.status.Duration = time.Since(start)
	if err != nil {
		m.status.Failures++
		if m.status.DirtySince.IsZero() {
			m.status.DirtySince = start
		}
		return
	}
	m.status.Bytes += n
	m.status.Publications++
	m.status.LastSuccess = time.Now()
	m.status.DirtySince = m.again
}
func (a *Accounts) SnapshotStatus() SnapshotStatus {
	a.checkpoint.mu.Lock()
	defer a.checkpoint.mu.Unlock()
	return a.checkpoint.status
}

type snapshotBytes struct {
	io.Writer
	n uint64
}

func (w *snapshotBytes) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.n += uint64(n)
	return n, err
}

func (a *Accounts) snapshotDelay() time.Duration {
	if a.Env != nil && a.Cfg() != nil {
		if d := a.Cfg().Accounts.BindingSnapshotInterval.Duration; d > 0 {
			return d
		}
	}
	return 500 * time.Millisecond
}
