package txn

import (
	"fmt"
	"net/netip"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// ErrPeerGone is reported for a request whose next hop is known to have
// stopped. It is an ErrTimeout: nothing will answer it.
var ErrPeerGone = fmt.Errorf("%w: the next hop has failed", ErrTimeout)

// Fate is what has become of a SIP address.
type Fate int

const (
	Stands Fate = iota
	// Moved: another node answers at the address now (a floating address).
	// It gets what is still being retransmitted, and knows nothing of the
	// rest.
	Moved
	Gone
)

// PeerGone ends what waits for SIP peers that have stopped, such as a node
// of the cluster that failed. A next hop that has said 100 Trying is given
// minutes to go on, as a phone may be ringing beyond it. When it is known to
// be gone there is nothing to wait for: a request to it fails now, and its
// user tries the next node or tells the caller. A call that came from it can
// not be answered any more, as the answer would go back that way: it is
// cancelled, and the phone it rings stops.
//
// This node may learn of it when another one serves the address already. fate
// also says until when the failed one had it. A call that has come from there
// since, and a request that has been heard there since, are the other one's.
func (l *Layer) PeerGone(fate func(netip.AddrPort) (Fate, time.Time)) (requests, calls int) {
	for _, ct := range l.cli.all() {
		if ct.loop {
			continue
		}
		if f, until := fate(ct.dst.Addr); ct.peerGone(f, until) {
			requests++
		}
	}
	for _, st := range l.srv.all() {
		if st.fromGone(fate) {
			calls++
		}
	}
	return requests, calls
}

// SetGone names the addresses of peers that are known to have stopped, for the
// requests that come after PeerGone: one that is to go there fails at once. It
// is set before PeerGone is called, so that none slips through in between.
func (l *Layer) SetGone(at map[netip.AddrPort]bool) { l.gone.Store(&at) }

// IsGone reports whether an address is one of those that SetGone named last.
func (l *Layer) IsGone(ap netip.AddrPort) bool {
	at := l.gone.Load()
	return at != nil && (*at)[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
}

func (ct *ClientTx) peerGone(f Fate, until time.Time) bool {
	if f == Stands {
		return false
	}
	var tell func(*ClientTx, error)
	ended := false
	ct.lockedDo(func() {
		if ct.state >= ctCompleted || f == Moved && ct.state == ctCalling && !ct.reliable {
			return // answered, or the node there now gets the next copy
		}
		if f == Moved && (ct.created.After(until) || ct.heardAt.After(until)) {
			return // the node there now has it
		}
		ct.state, tell, ended = ctTerminated, ct.ev.Failure, true
		ct.stopTimers()
	})
	if !ended {
		return false
	}
	ct.remove()
	ct.l.Stats.PeerGone.Add(1)
	if tell != nil {
		tell(ct, ErrPeerGone)
	}
	return true
}

// Rang reports whether a response from beyond the next hop has come, so that
// the request has reached the called party.
func (ct *ClientTx) Rang() bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.rang
}

// Heard reports whether any response has come: the next hop has the request.
func (ct *ClientTx) Heard() bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.got1xx || ct.final != 0
}

func (st *ServerTx) fromGone(fate func(netip.AddrPort) (Fate, time.Time)) bool {
	st.mu.Lock()
	wait := st.invite && st.lastCode < 200 && st.state != stTerminated && !st.l.TM.IsLoopback(st.target) && st.cancelMsg == nil
	from := st.target.Addr
	st.mu.Unlock()
	if !wait {
		return false
	}
	if f, until := fate(from); f == Stands || f == Moved && st.created.After(until) {
		return false
	}
	st.cancelled(&sip.Message{Method: sip.MethodCancel, Headers: []sip.Header{
		{Name: sip.HdrReason, Value: `SIP;cause=503;text="The node the call came from has failed"`}}})
	return true
}

// all lists what the shards hold now.
func (s *shards[T]) all() []T {
	var out []T
	for i := range s.s {
		s.s[i].mu.Lock()
		for _, v := range s.s[i].m {
			out = append(out, v)
		}
		s.s[i].mu.Unlock()
	}
	return out
}
