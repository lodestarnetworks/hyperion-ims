package n5

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"time"
)

// Apply backpressure to new creates, never to the release of a live session.
const maxPendingDeletes = 4096

// A non-nil cancel means one caller owns the current attempt. Its result
// becomes immutable on closing done. A retry always gets its own entry.
type deletion struct {
	claimable, recorded, unpublished bool
	terminated                       atomic.Bool
	cancel                           context.CancelFunc
	done                             chan struct{}
	err                              error
	next                             time.Time
	failures                         int
}

func (c *Client) deletingLocked(sid string) bool { return c.deletes[sid] != nil }

func (c *Client) PendingDeletes() int {
	c.smu.Lock()
	defer c.smu.Unlock()
	return len(c.deletes)
}

// Both successful release and PCF-initiated termination are definitive.
// A concurrent slow HTTP request must not resurrect the resource.
func (c *Client) forgetSessionLocked(sid string) {
	if c.journal != nil {
		delete(c.journal.owners, c.sessions[sid])
	}
	delete(c.sessions, sid)
	if d := c.deletes[sid]; d != nil {
		delete(c.deletes, sid)
		if d.cancel != nil {
			d.cancel()
			close(d.done)
		}
	}
}

func (c *Client) deleteSession(ctx context.Context, sid string, expected *deletion) error {
	c.smu.Lock()
	resource, old := c.sessions[sid], c.deletes[sid]
	if resource == "" || expected != nil && old != expected {
		c.smu.Unlock()
		return nil
	}
	if old != nil && old.cancel != nil {
		c.smu.Unlock()
		select {
		case <-old.done:
			return old.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d := &deletion{done: make(chan struct{}), cancel: cancel}
	if old != nil {
		d.failures = old.failures
		d.recorded, d.unpublished = old.recorded, old.unpublished
		d.terminated.Store(old.terminated.Load())
	}
	c.deletes[sid] = d
	c.smu.Unlock()

	err := c.release(ctx, d, sid, resource)
	c.smu.Lock()
	defer c.smu.Unlock()
	if c.deletes[sid] != d {
		return nil
	} // PCF /terminate won
	if err == nil {
		c.forgetSessionLocked(sid)
		return nil
	}
	d.err, d.cancel = err, nil
	d.next = time.Now().Add(30 * time.Second << min(d.failures, 5))
	d.failures++
	close(d.done)
	return err
}

// Up to three attempts within the caller's deadline. A lost confirmation
// followed by a 404 is a completed release. No background retry goroutines.
func (c *Client) sendDelete(ctx context.Context, resource string) error {
	timeout := c.conf().Timeout
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		budget := timeout
		if until, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(until)/time.Duration(3-attempt))
		}
		req, cancel := context.WithTimeout(ctx, budget)
		code, _, err := c.do(req, http.MethodPost, resource+"/delete", "application/json", nil, nil)
		cancel()
		if err == nil {
			if code/100 == 2 || code == 404 {
				return nil
			}
			err = fmt.Errorf("n5: delete answered %d", code)
			if code < 500 && code != 408 && code != 429 {
				return err
			}
		}
		if attempt == 2 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond << attempt):
		}
	}
}

// RetryPending visits at most limit due releases, oldest deadline first.
// The housekeeping caller owns the time budget. Explicit STR remains able
// to retry immediately, even during the scheduled backoff.
func (c *Client) RetryPending(ctx context.Context, limit int) {
	if limit <= 0 || ctx.Err() != nil {
		return
	}
	type due struct {
		sid string
		d   *deletion
	}
	var ready []due
	now := time.Now()
	c.smu.Lock()
	for sid, d := range c.deletes {
		if d.cancel == nil && !d.next.After(now) {
			ready = append(ready, due{sid, d})
		}
	}
	c.smu.Unlock()
	slices.SortFunc(ready, func(a, b due) int { return a.d.next.Compare(b.d.next) })
	for _, item := range ready[:min(len(ready), limit)] {
		if ctx.Err() != nil {
			return
		}
		_ = c.deleteSession(ctx, item.sid, item.d)
	}
}
