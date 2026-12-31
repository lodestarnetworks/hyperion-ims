package scscf

import (
	"math/rand/v2"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
)

// Going on with a call's credit session at another node.
//
// With cluster.recover_charging, a charged leg's shared record carries its
// credit session. The node that takes the leg over reports the time used
// since the last report, asks for more, cuts the call off when its credit
// runs out, and closes the session when the call ends. The OCS sees one
// session, with the requests of another client host from some number on.
//
// Two nodes must never charge one call. A guest does not (calls.Call.Guest),
// and what a node does by itself, without a party hanging up, needs MayCharge.

// CreditState is a leg's credit session as another node needs it.
type CreditState struct {
	Session string `json:"session"`
	Served  string `json:"served"`
	Called  string `json:"called"`
	Next    uint32 `json:"next"` // the number of the next request
	// Reported is how many seconds of the call the OCS has answered for,
	// and Open a report it has not answered (yet).
	Reported uint32       `json:"reported,omitempty"`
	Open     *usageReport `json:"open,omitempty"`
	// Granted is the last grant in seconds (0: no limit), given at At (none:
	// before the answer). Final says that there is no more after it.
	Granted uint32    `json:"granted,omitempty"`
	At      time.Time `json:"at,omitzero"`
	Final   bool      `json:"final,omitempty"`
}

// state returns the session as it is now, or nil when it has ended.
func (rs *roSession) state() *CreditState {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.done.Load() {
		return nil
	}
	st := &CreditState{Session: rs.id, Served: rs.served, Called: rs.called, Next: rs.number,
		Reported: uint32(rs.reported / time.Second), Granted: rs.granted, At: rs.grantedAt.UTC(), Final: rs.final}
	if rs.grantedAt.IsZero() {
		st.At = time.Time{}
	}
	if rs.open != nil {
		cp := *rs.open
		st.Open = &cp
	}
	return st
}

// take makes the session what another node says of it. rs.mu is held.
func (rs *roSession) take(st *CreditState) {
	rs.revision++
	// The other node may have sent one more request just before it died, too
	// late for its record to say so. Numbers may be left out, but not used
	// twice (RFC 4006 §8.2).
	rs.number, rs.reported = st.Next+1, time.Duration(st.Reported)*time.Second
	rs.granted, rs.grantedAt, rs.final = st.Granted, st.At, st.Final
	if st.At.IsZero() {
		rs.grantedAt = rs.answered
	}
	if rs.open = nil; st.Open != nil {
		cp := *st.Open
		rs.open = &cp
	}
}

// creditSettle is how long the credit session of a leg just taken over does
// nothing by itself, and up to as long again: another node that took the leg
// over at the same moment has given way by then, and the requests for the
// calls of a node that has failed do not reach the OCS all at once.
const creditSettle = 2 * time.Second

// resumeCredit goes on with the credit session of an answered leg that this
// node has taken over.
func (s *SCSCF) resumeCredit(c calls.Call, owner *calls.Call, st *CreditState) {
	settle := s.CreditSettle
	if settle <= 0 {
		settle = creditSettle
	}
	rs := &roSession{id: st.Session, leg: c.Key, served: st.Served, called: st.Called, callID: c.CallID, icid: c.ICID, answered: c.Answered,
		notBefore: time.Now().Add(settle + rand.N(settle))}
	rs.mu.Lock()
	rs.take(st)
	// A yielded leg is still in the table. Its new owner may already
	// be reporting this session. Never close or overwrite it here.
	relinquished := false
	attached := s.Calls.AttachResourceIf(c.Key, owner, func(live *calls.Call) bool {
		relinquished = live.Guest != "" || live.Data["ro"] != nil
		return !relinquished
	}, func(live *calls.Call) { live.Data["ro"] = rs }, func(live *calls.Call) { s.chargeStop(rs, live) })
	if attached {
		s.scheduleInterim(rs)
	}
	rs.mu.Unlock()
	if !attached && !relinquished {
		s.chargeStop(rs, nil) // the adopted call ended meanwhile
	}
}

// LeaveCredit drops a leg's credit session without a word to the OCS: another
// node goes on with it, or has closed it.
func (s *SCSCF) LeaveCredit(key string) {
	var stop func()
	s.Calls.Update(key, func(c *calls.Call) { stop = DetachCredit(c) })
	if stop != nil {
		stop()
	}
}

// DetachCredit relinquishes the credit of this exact call, under the call
// table lock or after removal and before release. Stop the timer after
// unlocking. Its callback, a pending reply and cleanup already see done.
func DetachCredit(c *calls.Call) func() {
	rs, _ := c.Data["ro"].(*roSession)
	if rs == nil {
		return nil
	}
	rs.done.Store(true)
	delete(c.Data, "ro")
	return func() {
		rs.mu.Lock()
		rs.interim.Stop()
		rs.mu.Unlock()
	}
}

// ReclaimCredit takes over what another node did for a leg of this node's own
// while it could not see this node.
func (s *SCSCF) ReclaimCredit(key string, st *CreditState) {
	rs, _ := s.Calls.Value(key, "ro").(*roSession)
	if rs == nil || st == nil {
		return
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.done.Load() || st.Session != rs.id || st.Next <= rs.number {
		return
	}
	rs.take(st)
	rs.interim.Stop()
	s.scheduleInterim(rs)
}

// shareLead is how long a report waits after the other nodes have been told of
// it, so that they know of it when the OCS does. Changes to records leave this
// node in bursts, a few milliseconds apart.
const shareLead = 20 * time.Millisecond

// shareCredit tells the other nodes how a leg's credit session stands, if they
// are to know.
func (s *SCSCF) shareCredit(key string) bool {
	if s.LegChanged == nil || !s.Cfg().Cluster.RecoverCharging {
		return false
	}
	s.LegChanged(key)
	return true
}
