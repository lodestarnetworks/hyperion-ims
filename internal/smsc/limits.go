package smsc

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// A message past one of the queue's caps is refused as congestion.
var (
	errCongested       = errors.New("sms: the queue is congested")
	errQueueFull       = fmt.Errorf("%w: it is full", errCongested)
	errSenderFull      = fmt.Errorf("%w: the sender has too many messages waiting", errCongested)
	errDestinationFull = fmt.Errorf("%w: too many messages wait for the handset", errCongested)
)

// limitOf is a configured limit: def for 0, none (0) for a negative one.
func limitOf(n, def int) int {
	switch {
	case n == 0:
		return def
	case n < 0:
		return 0
	}
	return n
}

// caps bound the messages waiting when one more is taken: in all, from
// its sender and for its destination (0: no bound).
type caps struct{ total, sender, destination int }

// capsOf is the caps for a handset's message (fromHandset) or another
// from the API or the network.
func capsOf(k *compiled, fromHandset bool) caps {
	q := k.cfg.Queue
	c := caps{total: limitOf(q.MaxMessages, 50000), destination: limitOf(q.MaxPerDestination, 1000)}
	if fromHandset {
		c.sender = limitOf(q.MaxPerSender, 500)
	}
	return c
}

// admit stores and queues a message, if the caps leave room for it. A
// full queue raises an alarm, at most once a minute.
func (q *queue) admit(m *qmsg, c caps) error {
	now := time.Now()
	q.mu.Lock()
	var err error
	switch {
	case c.total > 0 && len(q.msgs) >= c.total:
		err = errQueueFull
	case c.sender > 0 && m.From != "" && q.senders[m.From] >= c.sender:
		err = errSenderFull
	case c.destination > 0 && q.dests[m.To] != nil && len(q.dests[m.To].msgs) >= c.destination:
		err = errDestinationFull
	default:
		q.insert(m, now)
	}
	alarm := err == errQueueFull && now.Sub(q.alarmed) > time.Minute
	if alarm {
		q.alarmed = now
	}
	q.mu.Unlock()
	if alarm {
		q.s.Log.Error("SMS queue: full; new messages are refused until it drains", "messages", c.total)
		q.s.Emit("sms.queue_full", "sms", "", fmt.Sprintf("The SMS queue is full (%d messages): new messages are refused", c.total), nil)
	}
	if err != nil {
		return err
	}
	if err := q.save(m); err != nil {
		q.mu.Lock()
		if q.msgs[m.ID] == m {
			q.remove(m)
		}
		q.mu.Unlock()
		return err
	}
	q.kick()
	return nil
}

// The network's word that a number has no subscriber is kept this long,
// for this many numbers at most, unless the number registers.
const (
	unknownFor = time.Hour
	maxUnknown = 10000
)

// noteUnknown remembers that the network has no subscriber with a number.
func (q *queue) noteUnknown(number string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.unknown) < maxUnknown {
		q.unknown[number] = time.Now().Add(unknownFor)
	}
}

// isUnknown reports whether the network said lately that it has no
// subscriber with the number.
func (q *queue) isUnknown(number string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	until, ok := q.unknown[number]
	return ok && time.Now().Before(until)
}

// rates is each handset's allowance of messages for the queue: a bucket
// of per tokens, refilled at per a minute.
type rates struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

// allow takes one message from a sender's allowance of per a minute (per
// 0: no limit).
func (r *rates) allow(sender string, per int, now time.Time) bool {
	if per <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.buckets == nil {
		r.buckets = map[string]*bucket{}
	}
	b := r.buckets[sender]
	if b == nil {
		b = &bucket{tokens: float64(per), at: now}
		r.buckets[sender] = b
	}
	b.tokens = min(float64(per), b.tokens+now.Sub(b.at).Minutes()*float64(per))
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweep forgets the senders whose allowance is whole again.
func (r *rates) sweep(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, b := range r.buckets {
		if now.Sub(b.at) > time.Minute {
			delete(r.buckets, k)
		}
	}
}
