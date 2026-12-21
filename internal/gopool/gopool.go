// Package gopool runs short-lived tasks on reusable goroutines. A request
// handler's stack grows to several kilobytes; reusing warm goroutines avoids
// growing (copying) a fresh stack for every SIP transaction. When no worker
// is idle a new one is started, so blocking handlers never starve the pool.
package gopool

import (
	"sync/atomic"
	"time"
)

// Pool is a goroutine pool.
type Pool struct {
	tasks   chan func()
	workers atomic.Int64
	idleFor time.Duration
	max     int64
}

// New creates a pool whose idle workers exit after idleFor; at most max
// workers wait for work (0 = unlimited).
func New(idleFor time.Duration, max int64) *Pool {
	return &Pool{tasks: make(chan func()), idleFor: idleFor, max: max}
}

// Default is the process-wide pool.
var Default = New(20*time.Second, 4096)

// Go runs f on an idle worker or a new goroutine.
func (p *Pool) Go(f func()) {
	select {
	case p.tasks <- f:
	default:
		go p.worker(f)
	}
}

func (p *Pool) worker(f func()) {
	f()
	if p.max > 0 && p.workers.Add(1) > p.max {
		p.workers.Add(-1)
		return
	}
	defer p.workers.Add(-1)
	t := time.NewTimer(p.idleFor)
	defer t.Stop()
	for {
		select {
		case f = <-p.tasks:
			f()
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			t.Reset(p.idleFor)
		case <-t.C:
			return
		}
	}
}

// Workers returns the number of pooled goroutines.
func (p *Pool) Workers() int64 { return p.workers.Load() }
