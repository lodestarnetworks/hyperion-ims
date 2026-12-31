package media

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
)

// SessionToken identifies one lifetime of a floating relay leg. It contains
// neither media keys nor peer addresses and is not a SIP credential. Only
// the authenticated dialog owner can authorise release on the current VIP.
type SessionToken struct {
	Key         string     `json:"key"`
	CallID      string     `json:"call_id"`
	Incarnation string     `json:"incarnation"`
	Addr        netip.Addr `json:"addr"`
}

// ValidIncarnation checks the format only, not ownership of the active session.
func (t SessionToken) ValidIncarnation() bool { return validIncarnation(t.Incarnation) }

func newIncarnation() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func validIncarnation(id string) bool {
	if len(id) != 32 {
		return false
	}
	nonzero := false
	for i := range len(id) {
		b := id[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
		nonzero = nonzero || b != '0'
	}
	return nonzero
}

// ActiveToken takes a constant-time snapshot of an active floating leg.
// A legacy standby can still carry audio after promotion, but an absent
// generation can never authorise teardown.
func (r *Relay) ActiveToken(key string) (SessionToken, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tokenLocked(key)
}

func (r *Relay) tokenLocked(key string) (SessionToken, bool) {
	s := r.sessions[key]
	if s == nil || s.standby.Load() || s.key == "" || s.callID == "" || s.incarnation == "" {
		return SessionToken{}, false
	}
	addr := s.floatingAddr()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Zone() != "" {
		return SessionToken{}, false
	}
	return SessionToken{Key: key, CallID: s.callID, Incarnation: s.incarnation, Addr: addr}, true
}

// DeleteActive releases only the named generation of an active floating
// session. Compare and detach under the same lock as promotion and reuse.
func (r *Relay) DeleteActive(want SessionToken) bool {
	r.mu.Lock()
	if got, ok := r.tokenLocked(want.Key); !ok || got != want {
		r.mu.Unlock()
		return false
	}
	s := r.sessions[want.Key]
	delete(r.sessions, want.Key)
	r.mu.Unlock()
	r.retire(s)
	return true
}

func (r *Relay) pairLocked(pair [2]SessionToken) bool {
	a, b := pair[0], pair[1]
	if a.Key == b.Key || a.Incarnation == b.Incarnation || a.CallID != b.CallID || a.Addr != b.Addr {
		return false
	}
	for _, want := range pair {
		if got, ok := r.tokenLocked(want.Key); !ok || got != want {
			return false
		}
	}
	return true
}

// PairActive is a preflight check. It does not reserve either leg.
func (r *Relay) PairActive(pair [2]SessionToken) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pairLocked(pair)
}

// DeletePair consumes both exact active legs or neither. Detach under the
// same lock as promotion, then retire only those pointers outside the lock.
// Returned final statistics follow the supplied token order.
func (r *Relay) DeletePair(pair [2]SessionToken) ([2]Stats, bool) {
	r.mu.Lock()
	if !r.pairLocked(pair) {
		r.mu.Unlock()
		return [2]Stats{}, false
	}
	a, b := r.sessions[pair[0].Key], r.sessions[pair[1].Key]
	delete(r.sessions, a.key)
	delete(r.sessions, b.key)
	r.mu.Unlock()
	return [2]Stats{r.retire(a), r.retire(b)}, true
}

// DetachAccount releases only the account side of a carrier call. Check
// both active generations under the same lock as the detach. The serving
// relay and its final counters belong to the serving leg's normal cleanup.
func (r *Relay) DetachAccount(serving, account SessionToken) (Stats, bool) {
	r.mu.Lock()
	if !r.pairLocked([2]SessionToken{serving, account}) {
		r.mu.Unlock()
		return Stats{}, false
	}
	s := r.sessions[account.Key]
	delete(r.sessions, account.Key)
	r.mu.Unlock()
	return r.retire(s), true
}
