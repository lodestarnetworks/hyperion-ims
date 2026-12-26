// Package timerwheel is a sharded hashed timing wheel for transaction
// timers. SIP timers need ~10ms precision but there are several per
// transaction; runtime timers would put every one of them through the
// scheduler's timer heaps. Cancellation is a flag checked at expiry; a
// cancelled timer lets go of its callback at once, so whatever the callback
// refers to (a finished transaction, its messages) is not kept alive until
// the timer's slot comes round, up to 32 seconds later.
package timerwheel

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

const (
	slots  = 1024
	shards = 32
)

// Timer is a scheduled callback.
type Timer struct {
	// fn belongs to whoever first sets cancelled: Stop clears it, the
	// wheel runs it, and nothing else touches it.
	fn        func()
	due       int64
	cancelled atomic.Bool
}

// Stop cancels the timer. It reports whether it was still pending.
func (t *Timer) Stop() bool {
	if t == nil || t.cancelled.Swap(true) {
		return false
	}
	t.fn = nil
	return true
}

type slot struct {
	mu     sync.Mutex
	timers []*Timer
}

type shard struct {
	slots [slots]slot
}

// Wheel schedules timers with a fixed tick.
type Wheel struct {
	tick      time.Duration
	epoch     time.Time
	running   chan struct{}
	saturated atomic.Uint64
	missed    atomic.Uint64
	pos       atomic.Int64 // current slot index (monotonic)
	shards    [shards]shard
	stop      chan struct{}
}

// New starts a wheel with the given resolution.
func New(tick time.Duration) *Wheel {
	if tick <= 0 {
		tick = 10 * time.Millisecond
	}
	w := &Wheel{tick: tick, epoch: time.Now(), running: make(chan struct{}, 64), stop: make(chan struct{})}
	go w.run()
	return w
}

// Default is the process-wide wheel (10ms resolution).
var Default = New(10 * time.Millisecond)

// AfterFunc runs fn after d (rounded up to the tick).
func (w *Wheel) AfterFunc(d time.Duration, fn func()) *Timer {
	// Use elapsed monotonic time, not the count of ticker events. A ticker
	// may skip notifications under CPU load or during a scheduler pause.
	delta := time.Now().Add(d).Sub(w.epoch)
	due := int64(delta / w.tick)
	if delta%w.tick > 0 {
		due++
	}
	t := &Timer{fn: fn}
	sh := &w.shards[rand.Uint32()%shards]
	for {
		t.due = max(due, w.pos.Load()+1)
		s := &sh.slots[t.due%slots]
		s.mu.Lock()
		// Never insert behind the sweep. Otherwise a short timer can miss
		// its slot, adding an entire revolution to its deadline.
		if w.pos.Load() < t.due {
			s.timers = append(s.timers, t)
			s.mu.Unlock()
			return t
		}
		s.mu.Unlock()
	}
}

func (w *Wheel) run() {
	tk := time.NewTicker(w.tick)
	defer tk.Stop()
	var due []*Timer
	for {
		select {
		case <-w.stop:
			return
		case <-tk.C:
		}
		target := int64(time.Since(w.epoch) / w.tick)
		if delta := target - w.pos.Load(); delta > 1 {
			w.missed.Add(uint64(delta - 1))
			// Every bucket will be visited in the last revolution.
			if delta > slots {
				w.pos.Store(target - slots)
			}
		}
		for w.pos.Load() < target {
			pos := w.pos.Add(1)
			due = w.sweep(pos, due[:0])
			for i, t := range due {
				due[i] = nil
				if !t.cancelled.Swap(true) {
					fn := t.fn
					t.fn = nil
					w.dispatch(fn)
				}
			}
		}
	}
}

func (w *Wheel) sweep(pos int64, due []*Timer) []*Timer {
	idx := pos % slots
	for i := range w.shards {
		s := &w.shards[i].slots[idx]
		s.mu.Lock()
		keep := s.timers[:0]
		for _, t := range s.timers {
			switch {
			case t.cancelled.Load():
			case t.due > pos:
				keep = append(keep, t)
			default:
				due = append(due, t)
			}
		}
		clear(s.timers[len(keep):])
		s.timers = keep
		s.mu.Unlock()
	}
	return due
}

// Do not head-of-line block unrelated transaction and credit timers on
// one socket write. Bound concurrent jobs and apply backpressure without
// dropping callbacks when all workers are occupied.
func (w *Wheel) dispatch(fn func()) {
	select {
	case w.running <- struct{}{}:
		gopool.Default.Go(func() { defer func() { <-w.running }(); fire(fn) })
	default:
		w.saturated.Add(1)
		fire(fn)
	}
}

// Stats counts elapsed ticks caught up and synchronous overflow callbacks.
func (w *Wheel) Stats() (uint64, uint64) { return w.missed.Load(), w.saturated.Load() }

// fire runs a callback; panics are contained so one bad callback cannot
// stop every timer, and logged and counted (package safe) so that none
// goes unnoticed.
func fire(fn func()) {
	safe.Run(nil, "timer callback", fn)
}

// Stop ends the wheel's goroutine.
func (w *Wheel) Stop() { close(w.stop) }
