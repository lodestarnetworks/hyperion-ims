package accounts

import (
	"container/heap"
	"slices"
	"time"
)

// One deadline per current binding. Slot numbers live outside Binding so
// that snapshots can read immutable bindings while registrations continue.
type bindingExpiry struct {
	items []*Binding
	slots map[*Binding]int
}

func (q bindingExpiry) Len() int           { return len(q.items) }
func (q bindingExpiry) Less(i, j int) bool { return q.items[i].Expires.Before(q.items[j].Expires) }
func (q bindingExpiry) Swap(i, j int) {
	q.items[i], q.items[j] = q.items[j], q.items[i]
	q.slots[q.items[i]] = i
	q.slots[q.items[j]] = j
}
func (q *bindingExpiry) Push(v any) {
	b := v.(*Binding)
	if q.slots == nil {
		q.slots = make(map[*Binding]int)
	}
	q.slots[b] = len(q.items)
	q.items = append(q.items, b)
}
func (q *bindingExpiry) Pop() any {
	n := len(q.items) - 1
	b := q.items[n]
	q.items[n] = nil
	q.items = q.items[:n]
	delete(q.slots, b)
	return b
}

func (a *Accounts) indexBindingLocked(b *Binding) {
	heap.Push(&a.expiry, b)
	if k := contactKey(b.Contact); k != "" {
		a.byContact[k] = append(a.byContact[k], b)
	}
	if b.flow != nil {
		a.trackFlowLocked(b.flow, b.User)
	}
}

func (a *Accounts) unindexBindingLocked(b *Binding) {
	if i, ok := a.expiry.slots[b]; ok {
		heap.Remove(&a.expiry, i)
	}
	k := contactKey(b.Contact)
	bs := a.byContact[k]
	if idx := slices.Index(bs, b); idx >= 0 {
		bs = slices.Delete(bs, idx, idx+1)
		if len(bs) == 0 {
			delete(a.byContact, k)
		} else {
			a.byContact[k] = bs
		}
	}
}

// Drop one expired contact. A single flow may still carry other contacts
// of the same user. Its watcher must follow those until the flow closes.
func (a *Accounts) expireLocked(now time.Time) {
	gone := false
	for len(a.expiry.items) > 0 && !a.expiry.items[0].Expires.After(now) {
		b := a.expiry.items[0]
		a.unindexBindingLocked(b)
		bs := a.binds[b.User]
		if i := slices.Index(bs, b); i >= 0 {
			bs = slices.Delete(bs, i, i+1)
		}
		if len(bs) == 0 {
			delete(a.binds, b.User)
		} else {
			a.binds[b.User] = bs
		}
		if b.flow != nil && !slices.ContainsFunc(bs, func(x *Binding) bool { return x.flow == b.flow }) {
			delete(a.flowUsers[b.flow], b.User)
		}
		gone = true
	}
	if gone {
		a.changed()
	}
}

func (a *Accounts) expire(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(now)
}

// Counts returns local accounts and bindings after expiring leases due now,
// without waiting for the periodic sweep. flowClosed removes disconnected
// stream bindings. Call delivery independently checks the live flow.
func (a *Accounts) Counts() (accounts, bindings int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(time.Now())
	return len(a.binds), a.expiry.Len()
}
