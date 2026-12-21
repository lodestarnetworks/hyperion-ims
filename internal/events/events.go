// Package events is the activity feed: registrations, calls, failures and
// peer changes, kept in a ring buffer and streamed to the console.
package events

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one activity item.
type Event struct {
	Seq      uint64         `json:"seq"`
	Time     time.Time      `json:"time"`
	Type     string         `json:"type"`     // reg.register, reg.expire, call.start, call.answer, call.end, auth.fail...
	Function string         `json:"function"` // pcscf, icscf, scscf, system
	Subject  string         `json:"subject"`  // IMPU / IMPI / peer
	Text     string         `json:"text"`
	Data     map[string]any `json:"data,omitempty"`
}

// Bus stores recent events and fans them out to subscribers.
type Bus struct {
	mu   sync.Mutex
	ring []Event
	next int
	full bool
	seq  atomic.Uint64
	subs map[chan Event]string
}

// NewBus keeps n events.
func NewBus(n int) *Bus {
	if n <= 0 {
		n = 2000
	}
	return &Bus{ring: make([]Event, n), subs: map[chan Event]string{}}
}

// Emit records an event.
func (b *Bus) Emit(e Event) {
	if b == nil {
		return
	}
	e.Seq = b.seq.Add(1)
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b.mu.Lock()
	b.ring[b.next] = e
	b.next = (b.next + 1) % len(b.ring)
	if b.next == 0 {
		b.full = true
	}
	for ch, filter := range b.subs {
		if filter != "" && !strings.HasPrefix(e.Type, filter) {
			continue
		}
		select {
		case ch <- e:
		default:
		}
	}
	b.mu.Unlock()
}

// Recent returns up to limit events, newest first, optionally filtered by
// type prefix and subject substring.
func (b *Bus) Recent(limit int, typePrefix, subject string) []Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.next
	if b.full {
		n = len(b.ring)
	}
	out := make([]Event, 0, min(limit, n))
	for i := 0; i < n && len(out) < limit; i++ {
		idx := (b.next - 1 - i + len(b.ring)) % len(b.ring)
		e := b.ring[idx]
		if typePrefix != "" && !strings.HasPrefix(e.Type, typePrefix) {
			continue
		}
		if subject != "" && !strings.Contains(strings.ToLower(e.Subject), strings.ToLower(subject)) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Subscribe returns a channel of new events and a cancel function.
func (b *Bus) Subscribe(typePrefix string) (<-chan Event, func()) {
	ch := make(chan Event, 256)
	b.mu.Lock()
	b.subs[ch] = typePrefix
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
	}
}
