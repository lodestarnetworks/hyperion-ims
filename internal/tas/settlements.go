package tas

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// RatingStatus covers one node. Pending includes jobs in a worker or waiting
// for retry. No customer identifiers or charging commands are exposed.
type RatingStatus struct {
	TrackGrants           bool   `json:"track_grants,omitempty"`
	Unresolved            int    `json:"unresolved,omitempty"`
	Enabled               bool   `json:"enabled"`
	Durable               bool   `json:"durable"`
	Blocked               bool   `json:"blocked"`
	Degraded              bool   `json:"degraded"`
	MaxAuthorizing        int    `json:"max_authorizing"`
	CompletionWorkers     int    `json:"completion_workers"`
	MaxOutstanding        int    `json:"max_outstanding"`
	Authorizing           int    `json:"authorizing"`
	Active                int    `json:"active"`
	Pending               int    `json:"pending"`
	Retrying              int    `json:"retrying"`
	Completing            int    `json:"completing"`
	Rejected              uint64 `json:"rejected"`
	AuthorizationFailures uint64 `json:"authorization_failures"`
	CompletionFailures    uint64 `json:"completion_failures"`
	Completed             uint64 `json:"completed"`
	Recovered             uint64 `json:"recovered"`
	StorageErrors         uint64 `json:"storage_errors"`
}

type settlement struct {
	id       string // the random operator-independent grant UUID
	seconds  int
	command  []string // same program and arguments that authorized the call
	attempts int
}

type ratingQueue struct {
	mu                       sync.Mutex
	state                    RatingStatus
	dir                      string
	command                  []string
	ready, closed            bool
	authorizationUnavailable bool
	jobs                     chan *settlement
	retries                  map[*settlement]*time.Timer
	workers                  sync.WaitGroup
	cancel                   context.CancelFunc
}

// RatingStatus takes a constant-time snapshot for telemetry.
func (t *TAS) RatingStatus() RatingStatus {
	q := &t.rating.queue
	cfg := t.Cfg().TAS.Rating
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.state
	s.Enabled = len(cfg.Command) > 0
	s.Blocked = s.Blocked || (s.Enabled && (!q.ready || !q.matches(cfg)))
	s.Degraded = s.Blocked || s.Unresolved > 0 || q.authorizationUnavailable || s.Retrying > 0 || (!s.Durable && s.CompletionFailures > 0)
	if s.Enabled && (s.Authorizing >= s.MaxAuthorizing || s.Authorizing+s.Active+s.Pending+s.Unresolved >= s.MaxOutstanding) {
		s.Degraded = true
	}
	return s
}

// Runtime changes must never silently downgrade durability or direct an
// existing grant to a different provider. Restart to change those settings.
func (q *ratingQueue) matches(cfg config.Rating) bool {
	return q.state.TrackGrants == cfg.TrackGrants && (!cfg.TrackGrants || cfg.DurableCompletion) && q.state.Durable == cfg.DurableCompletion && (!q.state.Durable || slices.Equal(q.command, cfg.Command))
}

func (t *TAS) initRating(cfg config.Rating) {
	q := &t.rating.queue
	q.dir = filepath.Join(t.dir, "rating-completions")
	q.command = cfg.Command
	q.state = RatingStatus{TrackGrants: cfg.TrackGrants, Durable: cfg.DurableCompletion, MaxAuthorizing: cfg.MaxAuthorizing, MaxOutstanding: cfg.MaxOutstanding, CompletionWorkers: cfg.CompletionWorkers}
	q.jobs = make(chan *settlement, cfg.MaxOutstanding)
	q.retries = make(map[*settlement]*time.Timer)
}

func (t *TAS) startRating() {
	q := &t.rating.queue
	ctx, cancel := context.WithCancel(context.Background())
	q.cancel = cancel
	// Recovery is bounded by admission capacity. A bad spool only blocks
	// rated grants; emergency, on-net and other traffic must still work.
	if err := q.recover(); err != nil {
		t.ratingFault(err)
	}
	for range q.state.CompletionWorkers {
		q.workers.Go(func() { t.completionWorker(ctx) })
	}
	q.mu.Lock()
	q.ready = true
	q.mu.Unlock()
}

func (t *TAS) stopRating() {
	q := &t.rating.queue
	q.mu.Lock()
	q.closed = true
	q.ready = false
	for _, timer := range q.retries {
		timer.Stop()
	}
	close(q.jobs)
	q.mu.Unlock()
	if q.cancel == nil {
		return
	}
	// Try to drain first; leave any unacknowledged durable records on disk.
	deadline := time.AfterFunc(4*time.Second, q.cancel)
	q.workers.Wait()
	deadline.Stop()
	q.cancel()
}

// A slot remains reserved through authorization, answer, BYE, helper
// acknowledgement and any retries. A stalled downstream cannot make the
// completion queue grow without bound. Admission never waits on a worker.
func (q *ratingQueue) admit(cfg config.Rating) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := &q.state
	if !q.ready || s.Blocked || !q.matches(cfg) || len(cfg.Command) == 0 ||
		s.Authorizing >= s.MaxAuthorizing || s.Authorizing+s.Active+s.Pending+s.Unresolved >= s.MaxOutstanding {
		s.Rejected++
		return false
	}
	s.Authorizing++
	return true
}

func (q *ratingQueue) authorized(allowed, failed bool) {
	q.authorizationResult(allowed, failed, false)
}

func (q *ratingQueue) authorizationResult(allowed, failed, uncertain bool) {
	q.mu.Lock()
	q.state.Authorizing--
	if uncertain {
		q.state.Unresolved++
	}
	q.authorizationUnavailable = failed
	if allowed {
		q.state.Active++
	}
	if failed {
		q.state.AuthorizationFailures++
	}
	q.mu.Unlock()
}

func (t *TAS) ratingFault(err error) {
	q := &t.rating.queue
	q.mu.Lock()
	q.state.Blocked = true
	q.state.StorageErrors++
	q.mu.Unlock()
	t.Log.Error("rating completion storage fault; new rated calls blocked until restart", "err", err)
}

func (t *TAS) submitSettlement(j *settlement) {
	q := &t.rating.queue
	// Publish before handing a job to another goroutine. Even if the local
	// disk has failed, try to deliver this final duration to the helper.
	if q.state.Durable {
		if err := q.publish(j); err != nil {
			t.ratingFault(err)
			t.Log.Error("rating completion could not be made durable", "call", j.id, "seconds", j.seconds)
		}
	}
	q.mu.Lock()
	q.state.Active--
	q.state.Pending++
	if !q.closed {
		q.jobs <- j // space was reserved by admit
		q.mu.Unlock()
		return
	}
	q.mu.Unlock()
	if !q.state.Durable {
		t.Log.Error("late rating completion during shutdown; settle by hand", "call", j.id, "seconds", j.seconds)
	}
}

func (t *TAS) completionWorker(ctx context.Context) {
	defer safe.Recover(t.Log, "tas rating completion worker")
	q := &t.rating.queue
	for j := range q.jobs {
		if ctx.Err() != nil && q.state.Durable {
			return
		}
		t.complete(ctx, j)
	}
}

// errCompletionStopped is the failure of a completion that stopped on a
// panic.
var errCompletionStopped = errors.New("the completion stopped on an error")

// complete tells the rating helper how long one call lasted. A panic in
// it (in a log or event hook, say) ends that job only, logged and
// counted, and the worker goes on with the next. A job whose outcome was
// not yet counted is counted then, by the helper's answer, as it would
// have been: one the helper took is complete (a durable record it could
// not acknowledge stays on disk, as after a storage fault); one it did
// not take, or that stopped before it answered, has failed, to be
// settled by hand or, durable, tried again later.
func (t *TAS) complete(ctx context.Context, j *settlement) {
	q := &t.rating.queue
	q.mu.Lock()
	q.state.Completing++
	q.mu.Unlock()
	err, counted := errCompletionStopped, false
	defer safe.Handle(t.Log, "tas rating completion", func(any) {
		if !counted && q.completed(j, err == nil) && err != nil {
			safe.Run(t.Log, "tas rating completion", func() { t.completionFailed(j, err) })
		}
	})
	_, err = runRating(ctx, j.command, "complete", j.id, strconv.Itoa(j.seconds))
	if err == nil && q.state.Durable {
		if e := q.acknowledge(j); e != nil {
			t.ratingFault(e)
		}
	}
	counted = true
	if firstFailure := q.completed(j, err == nil); err != nil && firstFailure {
		t.completionFailed(j, err)
	}
}

// completed counts a job's outcome (ok: the helper took it) and reports
// whether the job has failed at most once.
func (q *ratingQueue) completed(j *settlement, ok bool) (firstFailure bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.state.Completing--
	if ok {
		q.state.Completed++
		q.state.Pending--
		if j.attempts > 0 {
			q.state.Retrying--
		}
	} else {
		q.state.CompletionFailures++
		if !q.state.Durable {
			q.state.Pending--
		} else if !q.closed {
			q.retry(j)
		}
	}
	return j.attempts <= 1
}

// completionFailed reports a job's first failure.
func (t *TAS) completionFailed(j *settlement, err error) {
	action := "settle by hand"
	if t.rating.queue.state.Durable {
		action = "queued for retry"
	}
	t.Log.Error("rating completion failed: "+action, "call", j.id, "seconds", j.seconds, "err", err)
	t.Emit("tas.rating", "tas", j.id, fmt.Sprintf("Completion of call %s (%d s) failed: %s", j.id, j.seconds, action), nil)
}

// Back off per UUID. A bad record cannot occupy a worker during its wait
// or prevent successful completions for unrelated lines. q.mu is held.
func (q *ratingQueue) retry(j *settlement) {
	if j.attempts == 0 {
		q.state.Retrying++
	}
	pause := time.Second << min(j.attempts, 5)
	j.attempts++
	q.retries[j] = time.AfterFunc(pause+rand.N(pause), func() {
		defer safe.Recover(nil, "tas rating completion retry") // the node's log
		q.mu.Lock()
		defer q.mu.Unlock()
		delete(q.retries, j)
		if !q.closed {
			q.jobs <- j
		}
	})
}
