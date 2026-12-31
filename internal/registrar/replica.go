package registrar

import (
	"slices"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
)

// Replication across a cluster of S-CSCFs: every local change marks its
// record; the cluster exports marked records and installs other nodes'
// records with ApplyRemote, which marks nothing (no echo). Expiry is not a
// change: every node expires bindings from the same replicated times.

// Changed is signalled when records change locally.
func (s *Store) Changed() <-chan struct{} { return s.notify }

// TakeChanges returns the keys of records changed locally since the last
// call.
func (s *Store) TakeChanges() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.changed) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.changed))
	for k := range s.changed {
		out = append(out, k)
	}
	clear(s.changed)
	return out
}

// Key is a record's replication key: its registered identity, normalised.
func Key(r *Record) string { return key(r.IMPU) }

// Export returns a copy of the record kept under a replication key.
func (s *Store) Export(k string) (*Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r := s.byIMPU[k]
	if r == nil || key(r.IMPU) != k {
		return nil, false
	}
	return r.Clone(), true
}

// All returns copies of every record.
func (s *Store) All() []*Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Record, 0, len(s.records))
	for r := range s.records {
		out = append(out, r.Clone())
	}
	return out
}

// Expiry is when the record's last binding expires (zero without bindings).
func (r *Record) Expiry() time.Time {
	var t time.Time
	for _, c := range r.Contacts {
		if c.Expires.After(t) {
			t = c.Expires
		}
	}
	return t
}

// ApplyRemote installs a record replicated from another node in place of
// the local copy.
func (s *Store) ApplyRemote(r *Record) {
	r = r.Clone()
	now := time.Now()
	r.Subscribers = slices.DeleteFunc(r.Subscribers, func(x *Subscriber) bool { return !x.Expires.After(now) })
	live := r.Contacts[:0]
	for _, c := range r.Contacts {
		if c.Expires.After(now) {
			live = append(live, c)
		}
	}
	r.Contacts = live
	if r.State == "registered" && len(live) == 0 {
		s.RemoveRemote(key(r.IMPU))
		return
	}
	if len(r.UserData) > 0 {
		if sub, err := ifc.Parse(r.UserData); err == nil {
			r.sub = sub
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(r.IMPU)
	// A lookup for an offline handset can publish its unregistered
	// service profile under the dialled number. Its cluster revision
	// orders writes to that key only. It cannot withdraw a registration
	// under a different public identity in the same implicit set.
	// Check the entire set before changing any index. A deliberate
	// same-key unregistration (P-CSCF restoration) still applies.
	if r.State == "unregistered" {
		for _, ids := range [][]string{{k}, r.Implicit, r.Aliases} {
			for _, id := range ids {
				if old := s.byIMPU[id]; old != nil && old.State == "registered" && key(old.IMPU) != k {
					return
				}
			}
		}
	}
	if old := s.byIMPU[k]; old != nil {
		s.dropLocked(old)
	}
	if r.sub != nil {
		s.indexImplicit(r, r.sub)
	} else {
		for _, x := range r.Implicit {
			s.bindLocked(x, r)
		}
		for _, x := range r.Aliases {
			s.bindLocked(x, r)
		}
	}
	s.bindLocked(k, r)
	s.indexTempLocked(r)
	s.reindexLocked(r)
	s.dirty = true
}

// RemoveRemote drops a record deleted on another node.
func (s *Store) RemoveRemote(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.byIMPU[k]; r != nil && key(r.IMPU) == k {
		s.dropLocked(r)
		s.dirty = true
	}
}
