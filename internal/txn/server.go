package txn

import (
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

const (
	stProceeding = iota
	stCompleted
	stConfirmed
	stAccepted
	stTerminated
)

// ServerTx is a server transaction (RFC 3261 §17.2).
type ServerTx struct {
	slot, work *bucket
	l          *Layer
	key        string
	Req        *sip.Message
	invite     bool
	created    time.Time

	mu        sync.Mutex
	target    transport.Target
	sock      *transport.Listener
	state     int
	last      []byte
	lastCode  int
	toTag     string
	trying    *timerwheel.Timer
	timerG    *timerwheel.Timer
	timerH    *timerwheel.Timer
	timerEnd  *timerwheel.Timer
	gInterval time.Duration
	onCancel  func(cancel *sip.Message)
	cancelMsg *sip.Message
	quiet     atomic.Bool
	ending    atomic.Pointer[ending] // EndSetups
	answered  time.Time              // when an INVITE got its 2xx
}

// Quiet makes the transaction answer once and say no more than it must:
// its final response is not sent again on a timer (it still is when the
// request itself arrives again, one for one), and carries no Server
// header. It is for answers to requests from addresses that have not
// proved who they are: a challenge to an address that may be forged must
// not become ten, and a scanner need not be told what it has found. Once
// the sender has proved itself, Quiet(false) gives it the full service.
func (st *ServerTx) Quiet(on bool) { st.quiet.Store(on) }

func (l *Layer) newServerTx(key string, m *sip.Message) *ServerTx {
	t, sock := ResponseTarget(m)
	return &ServerTx{l: l, key: key, Req: m, invite: m.Method == sip.MethodInvite, created: time.Now(), target: t, sock: sock,
		toTag: sip.NewTag()}
}

// Listener returns the listener the request arrived on.
func (st *ServerTx) Listener() *transport.Listener { return st.sock }

// ToTag returns the tag this transaction uses in locally generated responses.
func (st *ServerTx) ToTag() string { return st.toTag }

// SetResponseTarget overrides where responses are sent (IPsec protected
// ports, for example).
func (st *ServerTx) SetResponseTarget(t transport.Target, sock *transport.Listener) {
	st.mu.Lock()
	st.target = t
	if sock != nil {
		st.sock = sock
	}
	st.mu.Unlock()
}

// ResponseTarget returns where responses go.
func (st *ServerTx) ResponseTarget() (transport.Target, *transport.Listener) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.target, st.sock
}

// OnCancel registers the CANCEL callback. If a CANCEL already arrived the
// callback runs immediately.
func (st *ServerTx) OnCancel(f func(cancel *sip.Message)) {
	st.mu.Lock()
	st.onCancel = f
	c := st.cancelMsg
	st.mu.Unlock()
	if c != nil && f != nil {
		safe.Go(st.l.Log, "sip cancel", func() { f(c) })
	}
}

// Cancelled reports whether a CANCEL was received.
func (st *ServerTx) Cancelled() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.cancelMsg != nil
}

// request returns the request until the final response lets go of it.
func (st *ServerTx) request() *sip.Message {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.Req
}

// FinalSent reports whether a final response has been sent.
func (st *ServerTx) FinalSent() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.lastCode >= 200
}

func (st *ServerTx) cancelled2(m *sip.Message) func(*sip.Message) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.cancelMsg != nil || st.lastCode >= 200 {
		return nil
	}
	st.cancelMsg = m
	return st.onCancel
}

func (st *ServerTx) cancelled(m *sip.Message) {
	if f := st.cancelled2(m); f != nil {
		safe.Go(st.l.Log, "sip cancel", func() { f(m) })
	}
}

func (st *ServerTx) autoTrying() {
	if req := st.unanswered(); req != nil {
		_ = st.Respond(sip.NewResponse(req, 100, "Trying", ""))
	}
}

// unanswered returns the request while nothing has been sent for it.
func (st *ServerTx) unanswered() *sip.Message {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lastCode != 0 || st.state != stProceeding {
		return nil
	}
	return st.Req
}

// Respond sends a response and advances the state machine. Responses after a
// final response are ignored, except further 2xx to INVITE (forking proxies
// forward every 2xx, RFC 6026 §7.1).
func (st *ServerTx) Respond(resp *sip.Message) error {
	if e := st.ending.Load(); e != nil && resp.StatusCode >= 300 && !st.FinalSent() {
		if e.code == 0 {
			st.terminate()
			return nil
		}
		if resp.StatusCode == 487 { // but its sender has cancelled nothing
			resp.StatusCode, resp.Reason = e.code, sip.ReasonPhrase(e.code)
			resp.Set(sip.HdrReason, e.reason)
		}
	}
	if s := st.l.ServerHeader.Load(); s != nil && resp.Get(sip.HdrServer) == "" && *s != "" && !st.quiet.Load() {
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrServer, Value: *s})
	}
	b, pooled, target, sock, ok := st.advance(resp)
	if !ok {
		return nil
	}
	if sock == nil {
		return transport.ErrNoListener
	}
	err := st.l.TM.SendBytes(sock, b, target)
	if pooled != nil {
		*pooled = b
		if cap(b) <= 64<<10 {
			respBufs.Put(pooled)
		}
	}
	return err
}

// advance takes resp through the state machine and serialises it. It
// reports false for a response that is not to be sent.
func (st *ServerTx) advance(resp *sip.Message) (b []byte, pooled *[]byte, target transport.Target, sock *transport.Listener, ok bool) {
	code := resp.StatusCode
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.state == stTerminated || st.state == stConfirmed || (st.lastCode >= 200 && !(st.invite && code/100 == 2 && st.state == stAccepted)) {
		return nil, nil, transport.Target{}, nil, false
	}
	if st.trying != nil && code >= 100 {
		st.trying.Stop()
		st.trying = nil
	}
	target, sock = st.target, st.sock
	reliable := target.IsReliable()
	if reliable || code < 200 {
		// Not kept for retransmission: serialise into a pooled buffer.
		pooled = respBufs.Get().(*[]byte)
		b = resp.AppendTo((*pooled)[:0])
	} else {
		b = resp.Bytes()
	}
	if code >= 100 && st.lastCode < 200 {
		st.lastCode = code
		if !reliable && pooled == nil {
			st.last = b // kept only where retransmissions can happen
		} else if !reliable || st.invite {
			// A provisional is kept until the final replaces it. An INVITE
			// can come again on a stream too, when the connection it came on
			// closed before the response got through (ClientTx.connLost).
			st.last = append([]byte(nil), b...)
		}
	}
	tm := st.l.Timers()
	switch {
	case code < 200:
	case code < 300:
		// Only the response bytes are needed now: later 2xx to an INVITE
		// arrive whole, a CANCEL is too late, and a retransmitted request
		// is absorbed.
		st.Req, st.onCancel, st.cancelMsg = nil, nil, nil
		if st.invite {
			if st.state != stAccepted {
				st.state, st.answered = stAccepted, time.Now()
				st.endIn(tm.wait()) // Timer L starts with the first 2xx on every transport.
			}
		} else {
			st.state = stCompleted
			st.endIn(timerJ(tm, reliable))
		}
	default:
		st.state = stCompleted
		st.Req, st.onCancel, st.cancelMsg = nil, nil, nil
		if st.invite {
			if !reliable && !st.quiet.Load() {
				st.gInterval = tm.T1
				st.timerG = after(st.gInterval, st.fireG)
			}
			st.timerH = after(64*tm.T1, st.fireH)
			if reliable {
				st.timerH.Stop()
				st.endIn(tm.wait())
			}
		} else {
			st.endIn(timerJ(tm, reliable))
		}
	}
	return b, pooled, target, sock, true
}

var respBufs = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

func timerJ(tm Timers, reliable bool) time.Duration {
	if reliable {
		return 0
	}
	return tm.wait()
}

// endIn schedules removal (caller holds mu).
func (st *ServerTx) endIn(d time.Duration) {
	if st.timerEnd != nil {
		st.timerEnd.Stop()
	}
	if d <= 0 {
		d = time.Millisecond
	}
	st.timerEnd = after(d, st.terminate)
}

func (st *ServerTx) terminate() {
	st.stop()
	if st.l.srv.del(st.key, st) {
		if st.invite {
			st.l.invites.Add(-1)
		}
		st.slot.release()
	}
}

func (st *ServerTx) stop() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.state = stTerminated
	for _, t := range []*timerwheel.Timer{st.timerG, st.timerH, st.timerEnd, st.trying} {
		if t != nil {
			t.Stop()
		}
	}
}

func (st *ServerTx) fireG() {
	b, target, sock := st.nextG()
	if sock != nil && b != nil {
		_ = st.l.TM.SendBytes(sock, b, target)
	}
}

// nextG arms Timer G again and returns the final response to re-send.
func (st *ServerTx) nextG() ([]byte, transport.Target, *transport.Listener) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.state != stCompleted {
		return nil, transport.Target{}, nil
	}
	tm := st.l.Timers()
	st.gInterval *= 2
	if st.gInterval > tm.T2 {
		st.gInterval = tm.T2
	}
	st.timerG = after(st.gInterval, st.fireG)
	return st.last, st.target, st.sock
}

func (st *ServerTx) fireH() {
	st.l.Stats.Timeouts.Add(1)
	st.terminate()
}

// retransmission re-sends the last response for a retransmitted request.
// It runs on the reader that delivered the request: Post, which does not
// wait on the network.
func (st *ServerTx) retransmission(req *sip.Message) {
	b, target, sock := st.lastResponse(req)
	if b == nil || sock == nil {
		return
	}
	_ = st.l.TM.Post(sock, b, target)
}

// lastResponse returns the response to repeat for a retransmitted request.
// On a stream a request comes again only when its connection has closed: the
// responses go from now on where it came from. A 2xx is repeated as well then.
// Its user repeats it over datagrams until the ACK comes (RFC 6026 §7.1), but
// relies on a stream to deliver it.
func (st *ServerTx) lastResponse(req *sip.Message) ([]byte, transport.Target, *transport.Listener) {
	st.mu.Lock()
	defer st.mu.Unlock()
	moved := false
	if c := st.target.Conn; c != nil && c.Closed() && req.Recv != nil && req.Recv.Src.Addr() == c.Remote().Addr() {
		if t, sock := ResponseTarget(req); sock != nil && t.Conn != nil {
			st.target, st.sock, moved = t, sock, true
		}
	}
	if st.state == stAccepted && !moved || st.state == stConfirmed || st.state == stTerminated {
		return nil, transport.Target{}, nil
	}
	return st.last, st.target, st.sock
}

// ackAbsorbs handles an ACK matching this transaction: it consumes ACKs for
// non-2xx final responses and reports false for 2xx ACKs (end-to-end).
func (st *ServerTx) ackAbsorbs(ack *sip.Message) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.invite || st.lastCode < 300 {
		return false
	}
	if st.state == stCompleted {
		st.state = stConfirmed
		if st.timerG != nil {
			st.timerG.Stop()
		}
		if st.timerH != nil {
			st.timerH.Stop()
		}
		tm := st.l.Timers()
		d := tm.T4
		if st.target.IsReliable() {
			d = 0
		}
		st.endIn(d) // Timer I
	}
	return true
}

// Terminate removes the transaction immediately (used when a request is
// relayed statelessly).
func (st *ServerTx) Terminate() { st.terminate() }
