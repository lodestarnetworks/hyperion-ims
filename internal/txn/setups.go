package txn

import (
	"maps"
	"net/netip"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Ending what is being set up.
//
// A node that is about to stop, or to give one of its addresses up, cannot
// finish the calls that are being set up there: the answer would find nobody who
// knows of the call. Nobody else can tell the parties either, so this node ends
// these calls while it can, as if their callers had given them up. What rings
// gets a CANCEL, and a caller gets a final answer.
//
// Emergency calls are left as they are, and so are calls that have been
// answered, with all that goes on inside them.

// Setups counts INVITEs that came or went over the network and have no final
// answer yet.
type Setups struct {
	Calls     int
	Emergency int
	InDialog  int // of answered calls: a hold, say
	// Answered are those that were answered a moment ago. What follows from the
	// answer is still under way: the relay learns where the audio goes, the other
	// nodes hear of the call, and the ACK comes.
	Answered int
}

// answerSettles is how long that takes at most, as a rule.
const answerSettles = 250 * time.Millisecond

// SettingUp counts them at a local address, or at every one (the zero address).
func (l *Layer) SettingUp(at netip.Addr) (n Setups) {
	count := func(req *sip.Message, answered time.Time, sock *transport.Listener) {
		switch {
		case !isAt(sock, at):
		case req == nil:
			if !answered.IsZero() && time.Since(answered) < answerSettles {
				n.Answered++
			}
		case req.ToTag() != "":
			n.InDialog++
		case l.IsEmergency(req):
			n.Emergency++
		default:
			n.Calls++
		}
	}
	for _, st := range l.srv.all() {
		if from, sock := st.ResponseTarget(); st.invite && !l.TM.IsLoopback(from) {
			req, answered := st.waiting()
			count(req, answered, sock)
		}
	}
	for _, ct := range l.cli.all() {
		if ct.invite && !ct.loop {
			req, answered := ct.waiting()
			count(req, answered, ct.sock)
		}
	}
	return n
}

// ending is how a call that this node ends by itself ends for its sender: with a
// failure of this code, or with nothing at all (0).
type ending struct {
	code   int
	reason string
}

// EndSetups has the calls end that are being set up by way of a local address, or
// of any (the zero address). reason is the Reason they end for (RFC 3326).
//
// A phone or a carrier gets a 503. It has not given the call up, and may place it
// another way. Another node of the cluster (Peer) is told nothing when all of this
// node goes: it learns that by itself, and sends what does not ring yet to a third
// one. When only an address goes, it gets the 487 of a call that was given up. After
// a 503 it would ring the same party again by the next trunk.
//
// An answer that comes in the same moment still counts, and goes to every sender.
func (l *Layer) EndSetups(at netip.Addr, reason string) {
	servers, clients := l.srv.all(), l.cli.all()
	// A call can pass this process several times, and changes on its way: it is
	// known by its Call-ID.
	ours, spared := map[string]bool{}, map[string]bool{}
	note := func(req *sip.Message, wire bool, sock *transport.Listener) {
		if req == nil || req.ToTag() != "" {
			return
		}
		if id := req.CallID(); l.IsEmergency(req) {
			spared[id] = true
		} else if !at.IsValid() || wire && isAt(sock, at) {
			ours[id] = true
		}
	}
	for _, st := range servers {
		if from, sock := st.ResponseTarget(); st.invite {
			req, _ := st.waiting()
			note(req, !l.TM.IsLoopback(from), sock)
		}
	}
	for _, ct := range clients {
		if ct.invite {
			req, _ := ct.waiting()
			note(req, !ct.loop, ct.sock)
		}
	}
	ends := func(req *sip.Message) bool {
		return req != nil && req.ToTag() == "" && ours[req.CallID()] && !spared[req.CallID()]
	}
	for _, st := range servers {
		if req, _ := st.waiting(); !st.invite || !ends(req) {
			continue
		}
		if from, _ := st.ResponseTarget(); !l.TM.IsLoopback(from) && !st.Cancelled() {
			if !l.isPeer(from.Addr) {
				st.ending.Store(&ending{code: 503, reason: reason})
			} else if !at.IsValid() {
				st.ending.Store(&ending{})
			}
		}
		st.cancelled(&sip.Message{Method: sip.MethodCancel, Headers: []sip.Header{{Name: sip.HdrReason, Value: reason}}})
	}
	for _, ct := range clients {
		if req, _ := ct.waiting(); ct.invite && !ct.loop && ends(req) {
			gopool.Default.Go(ct.Cancel)
		}
	}
}

// DropSetups waits no longer for those next hops of cancelled calls that have not
// confirmed the end: the calls end here as if nothing had answered. A next hop
// that says something later gets its CANCEL all the same.
func (l *Layer) DropSetups(at netip.Addr) {
	for _, ct := range l.cli.all() {
		if !ct.invite || ct.loop || !isAt(ct.sock, at) {
			continue
		}
		if req, _ := ct.waiting(); req == nil || req.ToTag() != "" || l.IsEmergency(req) {
			continue
		}
		var tell func(*ClientTx, error)
		ct.lockedDo(func() {
			if ct.cancel && ct.state < ctCompleted {
				tell, ct.ev = ct.ev.Failure, ClientEvents{}
			}
		})
		if tell != nil {
			tell(ct, ErrTimeout)
		}
	}
}

// TakeNoCalls leaves to others from now on the new calls that come by way of a
// local address, or of any (the zero address). An INVITE in a datagram gets no
// answer: its sender sends it again, and another node is there by then, or this one
// is back. On a stream it would not come again, so it gets a 503. Only another node
// of the cluster gets none when all of this node goes: it learns that by itself. No
// new call goes out from there any more either, as nobody would see to it. Emergency
// calls are taken as before.
func (l *Layer) TakeNoCalls(at netip.Addr) { l.setCalls(at, false) }

// TakeCalls has new calls taken again at a local address.
func (l *Layer) TakeCalls(at netip.Addr) { l.setCalls(at, true) }

// TakesCalls reports whether new calls are taken at a local address (TakeNoCalls).
func (l *Layer) TakesCalls(at netip.Addr) bool {
	no := l.noCalls.Load()
	return no == nil || !(*no)[netip.Addr{}] && !(*no)[at.Unmap()]
}

func (l *Layer) setCalls(at netip.Addr, taken bool) {
	l.noCallsMu.Lock()
	defer l.noCallsMu.Unlock()
	next := map[netip.Addr]bool{}
	if now := l.noCalls.Load(); now != nil {
		maps.Copy(next, *now)
	}
	if next[at.Unmap()] = true; taken {
		delete(next, at.Unmap())
	}
	l.noCalls.Store(&next)
}

// refused reports whether a request is a new call by way of a local listener that
// TakeNoCalls is about.
func (l *Layer) refused(m *sip.Message, sock *transport.Listener) bool {
	at := l.noCalls.Load()
	return at != nil && len(*at) > 0 && m.Method == sip.MethodInvite && m.ToTag() == "" &&
		((*at)[netip.Addr{}] || sock != nil && (*at)[sock.LocalAddr().Addr().Unmap()]) && !l.IsEmergency(m)
}

// leftToOthers sees to a request that has come if it is such a call, and reports
// whether it is.
func (l *Layer) leftToOthers(key string, m *sip.Message) bool {
	at := l.noCalls.Load()
	if at == nil || m.Recv == nil || m.Recv.Loopback {
		return false
	}
	from, sock := ResponseTarget(m)
	if _, taken := l.srv.get(key); taken || !l.refused(m, sock) {
		return false
	}
	if from.Conn != nil && !((*at)[netip.Addr{}] && l.isPeer(from.Addr)) {
		l.respondStateless(m, 503, "", 0)
	}
	return true
}

func (l *Layer) isPeer(at netip.AddrPort) bool { return l.Peer != nil && l.Peer(at) }

// IsEmergency reports whether an INVITE is for an emergency service.
func (l *Layer) IsEmergency(m *sip.Message) bool {
	return l.gate.limits.Load().reserve(m, false) == emergency
}

func isAt(l *transport.Listener, at netip.Addr) bool {
	return !at.IsValid() || l != nil && l.LocalAddr().Addr().Unmap() == at.Unmap()
}

// waiting returns the request while it has no final answer, and when an INVITE was
// answered.
func (st *ServerTx) waiting() (req *sip.Message, answered time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lastCode >= 200 || st.state != stProceeding {
		return nil, st.answered
	}
	return st.Req, time.Time{}
}

func (ct *ClientTx) waiting() (req *sip.Message, answered time.Time) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state >= ctCompleted {
		return nil, ct.answered
	}
	return ct.Req, time.Time{}
}
