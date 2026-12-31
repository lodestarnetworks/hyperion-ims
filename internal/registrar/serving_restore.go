package registrar

import (
	"hash/maphash"
	"slices"
	"time"
)

// Bounded local withdrawal fence. An RTR or manual removal, even for a
// missing record, wins over an older edge proof. Hash collisions fail closed.
type servingWithdrawals struct {
	seed maphash.Seed
	last [4096]time.Time
}

// EnableServingRestoration must be called at startup before serving requests.
func (s *Store) EnableServingRestoration() {
	s.withdrawals = &servingWithdrawals{seed: maphash.MakeSeed()}
}

func (w *servingWithdrawals) slot(id string) *time.Time {
	return &w.last[maphash.String(w.seed, id)%uint64(len(w.last))]
}

func (w *servingWithdrawals) mark(id string) {
	if w != nil && id != "" {
		*w.slot(id) = time.Now()
	}
}

// RestoreServing inserts a single binding only if the whole implicit set
// remains absent. A simultaneous REGISTER always wins, including via an alias.
func (s *Store) RestoreServing(reg Registration, proof time.Time) (*Record, bool) {
	if s.withdrawals == nil || reg.IMPI == "" || reg.IMPU == "" || reg.Sub == nil || len(reg.Contacts) != 1 ||
		reg.Contacts[0] == nil || reg.RemoveAll || reg.GRUU || proof.IsZero() || proof.After(time.Now()) {
		return nil, false
	}
	// Derive exactly the same aliases and barring rules as an ordinary REGISTER,
	// without mutating the real registrar until all checks have passed.
	r, _ := New().Save(reg)
	ids := slices.Concat(r.Implicit, r.Aliases)
	p := privateKey(reg.IMPI)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(r.Contacts) != 1 || !r.Contacts[0].Expires.After(time.Now()) ||
		len(s.byIMPI[p]) != 0 || !proof.After(*s.withdrawals.slot(p)) {
		return nil, false
	}
	for _, id := range ids {
		if s.byIMPU[id] != nil || !proof.After(*s.withdrawals.slot(id)) {
			return nil, false
		}
	}
	r.Contacts[0].ServingProof = proof
	for _, id := range ids {
		s.bindLocked(id, r)
	}
	s.reindexLocked(r)
	s.dirty = true
	s.touchLocked(r)
	return r.Clone(), true
}
