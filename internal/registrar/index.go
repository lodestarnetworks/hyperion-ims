package registrar

import (
	"container/heap"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Keep one entry per implicit set, independent of alias count, and at most
// one heap slot per set. Refreshes move that slot instead of leaving stale
// timers proportional to the number of REGISTERs since the last expiry.
type recordIndex struct {
	record                     *Record
	private                    string
	registered, contacts, subs int
	due                        time.Time
	slot                       int
	pinned                     bool
	before                     *Record
}

type deadlines []*recordIndex

func (h deadlines) Len() int           { return len(h) }
func (h deadlines) Less(i, j int) bool { return h[i].due.Before(h[j].due) }
func (h deadlines) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].slot = i
	h[j].slot = j
}
func (h *deadlines) Push(x any) {
	e := x.(*recordIndex)
	e.slot = len(*h)
	*h = append(*h, e)
}
func (h *deadlines) Pop() any {
	n := len(*h) - 1
	e := (*h)[n]
	(*h)[n] = nil
	*h = (*h)[:n]
	e.slot = -1
	return e
}

// Preserve the old strings.EqualFold semantics, including non-ASCII fold
// cycles. The usual lower-case network identity needs no allocation.
func privateKey(id string) string {
	return strings.Map(func(r rune) rune {
		if r < 128 {
			if r >= 'A' && r <= 'Z' {
				return r + 'a' - 'A'
			}
			return r
		}
		// SimpleFold returns the next larger rune, wrapping to the
		// smallest member of the cycle.
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, id)
}

func (s *Store) removePrivateLocked(e *recordIndex) {
	rs := s.byIMPI[e.private]
	rs = slices.DeleteFunc(rs, func(r *Record) bool { return r == e.record })
	if len(rs) == 0 {
		delete(s.byIMPI, e.private)
	} else {
		s.byIMPI[e.private] = rs
	}
}

// reindexLocked updates all derived state after a binding, subscription,
// private identity or registration state change, while still under s.mu.
func (s *Store) reindexLocked(r *Record) {
	e := s.records[r]
	p := privateKey(r.IMPI)
	if e == nil {
		e = &recordIndex{record: r, private: p, slot: -1}
		s.records[r] = e
		s.byIMPI[p] = append(s.byIMPI[p], r)
	} else if p != e.private {
		s.removePrivateLocked(e)
		e.private = p
		s.byIMPI[p] = append(s.byIMPI[p], r)
	}
	registered := 0
	if r.State == "registered" {
		registered = 1
	}
	s.registered += registered - e.registered
	s.contacts += len(r.Contacts) - e.contacts
	s.subs += len(r.Subscribers) - e.subs
	e.registered, e.contacts, e.subs = registered, len(r.Contacts), len(r.Subscribers)
	var due time.Time
	first := true
	for _, c := range r.Contacts {
		if first || c.Expires.Before(due) {
			due = c.Expires
			first = false
		}
	}
	for _, x := range r.Subscribers {
		if first || x.Expires.Before(due) {
			due = x.Expires
			first = false
		}
	}
	switch {
	case first:
		if e.slot >= 0 {
			heap.Remove(&s.expiry, e.slot)
		}
	case e.slot < 0:
		e.due = due
		heap.Push(&s.expiry, e)
	case !e.due.Equal(due):
		e.due = due
		heap.Fix(&s.expiry, e.slot)
	}
}

func (s *Store) unindexLocked(r *Record) {
	if e := s.records[r]; e != nil {
		s.registered -= e.registered
		s.contacts -= e.contacts
		s.subs -= e.subs
		if e.slot >= 0 {
			heap.Remove(&s.expiry, e.slot)
		}
		s.removePrivateLocked(e)
		delete(s.records, r)
	}
}

// A profile change can merge overlapping implicit sets. Retire the old set
// when its last public identity moves, as the original byIMPU walk did.
func (s *Store) bindLocked(id string, r *Record) {
	old := s.byIMPU[id]
	s.byIMPU[id] = r
	if old == nil || old == r {
		return
	}
	if s.byIMPU[key(old.IMPU)] == old {
		return
	}
	for _, k := range old.Implicit {
		if s.byIMPU[k] == old {
			return
		}
	}
	for _, k := range old.Aliases {
		if s.byIMPU[k] == old {
			return
		}
	}
	s.unindexTempLocked(old)
	s.unindexLocked(old)
}

func (s *Store) unindexTempLocked(r *Record) {
	for _, c := range r.Contacts {
		if c.TempGRUU != "" && s.byTemp[c.TempGRUU] == r {
			delete(s.byTemp, c.TempGRUU)
		}
	}
}

// Keep temporary identifiers only for bindings surviving the change.
func (s *Store) indexTempLocked(r *Record) {
	for _, c := range r.Contacts {
		if c.TempGRUU != "" {
			s.byTemp[c.TempGRUU] = r
		}
	}
}

// SaveFile pins the set of records at one instant, then clones in bounded
// batches. Before changing a pinned record in place, preserve its old value.
// Whole-record removals and replacements leave the old object untouched.
func (s *Store) preserveLocked(r *Record) {
	if e := s.records[r]; e != nil && e.pinned {
		e.before = r.Clone()
		e.pinned = false
	}
}
