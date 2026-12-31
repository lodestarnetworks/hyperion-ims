package txn

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

const (
	ctCalling = iota
	ctProceeding
	ctCompleted
	ctAccepted
	ctTerminated
)

// ErrTimeout is reported when no final response arrives in time.
var ErrTimeout = errors.New("txn: no response")

// ErrConnLost is reported when the connection a request went on closed
// before anything came back, and it could not be sent again. It is an
// ErrTimeout, as nothing will answer the request: what follows from a next
// hop that does not answer (another address, a diversion, voicemail)
// follows at once instead of after the timeout.
var ErrConnLost = fmt.Errorf("%w: connection lost", ErrTimeout)

// ErrUnsent is reported for a request that was not sent: its caller hung up
// while a connection for it was being opened, or no new call leaves any more from
// the address it was to leave from (TakeNoCalls). It says nothing against the
// next hop.
var ErrUnsent = fmt.Errorf("%w: not sent", ErrTimeout)

// ClientEvents receives the outcome of a client transaction. Callbacks run
// on transport goroutines and must not block.
type ClientEvents struct {
	// Response receives provisional responses, the first final response and,
	// for INVITE, every 2xx (including retransmissions, RFC 6026).
	Response func(ct *ClientTx, resp *sip.Message)
	// Failure reports a timeout (ErrTimeout) or a lost connection
	// (ErrConnLost).
	Failure func(ct *ClientTx, err error)
	// Wanted, when set, reports whether the request is still to be sent. It is
	// asked once a connection it had to wait for is open.
	Wanted func() bool
	// NoResponse optionally overrides the layer's initial deadline.
	NoResponse time.Duration
	// Ringing bounds an INVITE after a provisional response. A 100 uses
	// the original send time, 101-199 restart the interval on progress.
	// Zero selects the default of three minutes.
	Ringing time.Duration
}

// ClientTx is a client transaction (RFC 3261 §17.1).
type ClientTx struct {
	slot     *bucket
	l        *Layer
	key      string
	Req      *sip.Message
	Branch   string
	invite   bool
	sock     *transport.Listener
	dst      transport.Target
	loop     bool    // the request went in memory to a co-located function
	via      sip.Via // the request's top Via, which its responses carry on top
	ev       ClientEvents
	created  time.Time
	mu       sync.Mutex
	state    int
	raw      []byte
	ackRaw   []byte
	reliable bool
	interval time.Duration
	timerA   *timerwheel.Timer
	timerB   *timerwheel.Timer
	timerGen uint64 // stale callbacks may already be queued when a deadline is reset
	timerEnd *timerwheel.Timer
	cancel   bool // CANCEL wanted once a provisional arrives
	got1xx   bool
	heardAt  time.Time // when the first provisional response came
	answered time.Time // when an INVITE got its 2xx
	rang     bool      // a provisional response other than 100 has come
	final    int
	expires  time.Time       // when timerB fires
	conn     *transport.Conn // the connection the request went on, until a response comes (transmit)
	resent   bool            // the request went out again on a new connection (connLost)
	adrift   bool            // it has no connection any more, and is not sent again (linger)
}

// Send starts a client transaction for req, whose top Via must carry branch.
func (l *Layer) Send(req *sip.Message, branch string, sock *transport.Listener, dst transport.Target, ev ClientEvents) (*ClientTx, error) {
	ct := &ClientTx{l: l, key: clientKey(branch, req.Method), Req: req, Branch: branch, invite: req.Method == sip.MethodInvite,
		sock: sock, dst: dst, ev: ev, created: time.Now(), loop: l.TM.IsLoopback(dst)}
	ct.via, _ = req.TopVia()
	raw, err := ct.start()
	if err != nil {
		return nil, err
	}
	// The transaction is in place with its timers running before the
	// request goes out, and its lock is not held while it does: a response
	// that comes at once finds everything installed, a send that waits for
	// a connection to open holds up nobody else, and Timer B bounds the
	// transaction whatever the send does.
	if !ct.loop && l.refused(req, sock) {
		ct.drop()
		return ct, nil
	}
	if !ct.loop && l.IsGone(dst.Addr) {
		gopool.Default.Go(func() { ct.peerGone(Gone, time.Time{}) })
		return ct, nil
	}
	if ct.loop {
		_, err = l.TM.Send(sock, req, dst)
	} else {
		err = ct.transmit(raw)
	}
	if errors.Is(err, transport.ErrUnwanted) {
		// Never sent. Its user has been told if it ran out of time, and is
		// told now if the caller hung up.
		ct.drop()
		return ct, nil
	}
	if err != nil {
		ct.abort()
		return nil, err
	}
	return ct, nil
}

// drop ends a transaction whose request was not sent and is not to be.
func (ct *ClientTx) drop() {
	var tell func(*ClientTx, error)
	ct.lockedDo(func() {
		if ct.state == ctCalling {
			ct.state, tell = ctTerminated, ct.ev.Failure
			ct.stopTimers()
		}
	})
	ct.remove()
	if tell != nil {
		tell(ct, ErrUnsent)
	}
}

// transmit sends the request. On a stream it follows the connection the
// request went on until a response comes. A request whose transaction has
// ended while the connection was being opened, or whose caller has hung up,
// is not sent: nobody would follow it.
func (ct *ClientTx) transmit(raw []byte) error {
	conn, err := ct.l.TM.SendOn(ct.sock, raw, ct.dst, ct.wanted)
	if err != nil || conn == nil {
		return err
	}
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state != ctCalling {
		return nil // answered already, or given up
	}
	ct.conn = conn
	lost := func() { ct.connLost(conn) }
	if !conn.OnClose(ct, lost) {
		gopool.Default.Go(lost)
	}
	return nil
}

func (ct *ClientTx) wanted() bool {
	ct.mu.Lock()
	wanted, ask := ct.state == ctCalling && !ct.cancel, ct.ev.Wanted
	ct.mu.Unlock()
	return wanted && (ask == nil || ask())
}

// unfollow stops following the connection. ct.mu is held.
func (ct *ClientTx) unfollow() {
	if ct.conn != nil {
		ct.conn.Forget(ct)
		ct.conn = nil
	}
}

// lostGrace is how long a request that has lost its connection waits for an
// answer that comes another way.
const lostGrace = time.Second

// repeatable reports whether a request may reach a peer twice. A peer that
// has answered a request over a stream forgets it at once (RFC 3261
// §17.2.2, Timer J is zero there), and would carry a repeated one out again:
// a MESSAGE would be delivered twice. An INVITE is remembered until its ACK.
// Doing the others twice does nothing more, and the setting up of a call
// waits for PRACK and UPDATE.
func repeatable(method string) bool {
	switch method {
	case sip.MethodInvite, sip.MethodCancel, sip.MethodBye, sip.MethodOptions, sip.MethodRegister, "PRACK", "UPDATE":
		return true
	}
	return false
}

// connLost runs when the connection the request went on has closed and
// nothing has come back. A peer may close a connection it has not used for
// a while just as a request arrives on it: TCP took the request, and
// nothing will ever answer it. It is sent again, once, on a new connection,
// if a repeated one does no harm. It is the same request on the same branch,
// so a peer that did read the first one takes this one for a retransmission
// (RFC 3261 §17.2.3).
//
// A peer that has sent a provisional response has the request. Its final
// response can come on another connection (RFC 3261 §18.2.2), so the
// transaction then waits as before.
func (ct *ClientTx) connLost(conn *transport.Conn) {
	raw, waiting := ct.lost(conn)
	if !waiting {
		return
	}
	if raw != nil && ct.transmit(raw) == nil {
		ct.l.Stats.ConnResent.Add(1)
		return
	}
	ct.linger()
}

// lost returns what to send again now that conn has closed, nil when the
// request is not to go out again. waiting is false when the transaction does
// not wait on conn any more.
func (ct *ClientTx) lost(conn *transport.Conn) (raw []byte, waiting bool) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.conn != conn || ct.state != ctCalling {
		return nil, false
	}
	ct.conn = nil
	if ct.resent || ct.cancel || ct.dst.ExactConn || !repeatable(ct.Req.Method) {
		return nil, true
	}
	ct.resent = true
	return ct.Req.Bytes(), true
}

// linger waits a moment longer for a request that has no connection any
// more. The peer may have read it all the same, and answer from another
// connection or, a handset, with a datagram (answers). After that the
// transaction fails, rather than when its timer runs out (expire).
func (ct *ClientTx) linger() {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state != ctCalling {
		return
	}
	ct.adrift = true
	if time.Until(ct.expires) > lostGrace {
		ct.armLocked(lostGrace)
	}
}

// start admits and publishes the transaction and arms its timers. It
// returns the request's bytes, unless the request goes in memory.
func (ct *ClientTx) start() ([]byte, error) {
	l := ct.l
	ct.mu.Lock()
	defer ct.mu.Unlock()
	a := l.gate.limits.Load()
	ct.slot = l.gate.client.acquire(a, a.Client, ct.Req, ct.loop)
	if ct.slot == nil {
		return nil, ErrCapacity
	}
	if _, created := l.cli.getOrPut(ct.key, func() *ClientTx {
		if ct.invite {
			l.invites.Add(1)
		}
		return ct
	}); !created {
		ct.slot.release()
		return nil, ErrDuplicate
	}
	l.Stats.ClientCreated.Add(1)
	var raw []byte
	if !ct.loop {
		// Serialise once: the same bytes go out now and on retransmission.
		raw = ct.Req.Bytes()
	}
	tm := l.Timers()
	ct.reliable = ct.loop || ct.dst.IsReliable()
	if !ct.reliable {
		ct.raw = raw // nothing to retransmit on a reliable path
		ct.interval = tm.T1
		ct.timerA = after(ct.interval, ct.retransmit)
	}
	if ct.ev.NoResponse > 0 {
		tm.NoResponse = ct.ev.NoResponse
	}
	ct.timerB = after(tm.NoResponse, ct.timeout)
	ct.expires = time.Now().Add(tm.NoResponse)
	return raw, nil
}

// abort ends a transaction whose request could not be sent.
func (ct *ClientTx) abort() {
	ct.lockedDo(func() {
		ct.state = ctTerminated
		ct.stopTimers()
	})
	ct.remove()
}

// lockedDo runs f under the transaction lock, released even if f panics.
func (ct *ClientTx) lockedDo(f func()) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	f()
}

// answers reports whether resp, which carries this transaction's branch,
// can be a response to its request (RFC 3261 §18.1.2): its top Via must
// be the one the request carried. A request sent over a connection is
// answered over one (RFC 3261 §18.2.2), but a handset may answer an INVITE
// that reached it over TCP (one too large for a datagram) with UDP
// datagrams, as earlier versions accepted. Such a datagram is believed
// only from the address the request went to, arriving at the address and
// port it was sent from: for a handset behind IPsec, the protected port of
// the same security association (TS 33.203 §7). dgram reports one. A
// datagram from anywhere else is not believed. The listener that the request
// went out from can ask for more (transport.ListenerConfig.Answers).
func (ct *ClientTx) answers(resp *sip.Message, via *sip.Via) (ok, dgram bool) {
	if !sameHost(via.Host, ct.via.Host) || via.PortOrDefault() != ct.via.PortOrDefault() ||
		!strings.EqualFold(via.Transport, ct.via.Transport) {
		return false, false
	}
	r := resp.Recv
	if r == nil || r.Loopback || ct.loop {
		return true, false
	}
	if ct.sock != nil && ct.sock.Cfg.Answers != nil && !ct.sock.Cfg.Answers(ct.dst.Addr, resp) {
		return false, false
	}
	if !ct.dst.IsReliable() || transport.Reliable(r.Proto) {
		return true, false
	}
	if r.Src.Addr().Unmap() != ct.dst.Addr.Addr().Unmap() || !arrivedAt(r.Local, ct.sock) {
		return false, false
	}
	return true, true
}

// arrivedAt reports whether a datagram received at local came to the
// address and port that listener l sends from.
func arrivedAt(local netip.AddrPort, l *transport.Listener) bool {
	if l == nil || local.Port() != l.Cfg.Addr.Port() {
		return false
	}
	a, b := local.Addr().Unmap(), l.Cfg.Addr.Addr().Unmap()
	return a == b || a.IsUnspecified() || b.IsUnspecified()
}

// sameHost compares Via hosts: addresses by value, names case-insensitively.
func sameHost(a, b string) bool {
	x, errA := netip.ParseAddr(strings.Trim(a, "[]"))
	y, errB := netip.ParseAddr(strings.Trim(b, "[]"))
	if errA == nil && errB == nil {
		return x.Unmap() == y.Unmap()
	}
	return sip.EqualHost(a, b)
}

// Target returns where the transaction sends.
func (ct *ClientTx) Target() transport.Target { return ct.dst }

// Listener returns the sending listener.
func (ct *ClientTx) Listener() *transport.Listener { return ct.sock }

// Got1xx reports whether a provisional response arrived.
func (ct *ClientTx) Got1xx() bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.got1xx
}

// Final returns the final status code received (0 when none).
func (ct *ClientTx) Final() int {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.final
}

func (ct *ClientTx) retransmit() {
	raw := ct.nextRetransmission()
	if raw == nil {
		return
	}
	ct.l.Stats.Retransmissions.Add(1)
	_ = ct.l.TM.SendBytes(ct.sock, raw, ct.dst)
}

// nextRetransmission arms Timer A again and returns what to re-send, or
// nil when retransmitting is over.
func (ct *ClientTx) nextRetransmission() []byte {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state != ctCalling && !(ct.state == ctProceeding && !ct.invite) {
		return nil
	}
	tm := ct.l.Timers()
	ct.interval *= 2
	if !ct.invite && (ct.interval > tm.T2 || ct.state == ctProceeding) {
		ct.interval = tm.T2
	}
	ct.timerA = after(ct.interval, ct.retransmit)
	return ct.raw
}

func (ct *ClientTx) timeout() { ct.deadlineExpired(0) }

func (ct *ClientTx) armLocked(d time.Duration) {
	ct.timerB.Stop()
	ct.timerGen++
	gen := ct.timerGen
	ct.timerB = after(d, func() { ct.deadlineExpired(gen) })
	ct.expires = time.Now().Add(d)
}

// Once there is a provisional response, CANCEL and allow 64*T1 for the
// INVITE final. Further provisional responses cannot extend that grace.
func (ct *ClientTx) deadlineExpired(gen uint64) {
	act := ct.expire(gen)
	if act.cancel {
		ct.sendCancel()
		return
	}
	if act.over {
		ct.remove()
	}
	if act.err == nil {
		return
	}
	if act.err == ErrConnLost {
		ct.l.Stats.ConnLost.Add(1)
	} else {
		ct.l.Stats.Timeouts.Add(1)
	}
	if act.tell != nil {
		act.tell(ct, act.err)
	}
}

// expiry is what a deadline asks for once the transaction is unlocked.
type expiry struct {
	cancel bool // send a CANCEL
	over   bool // the transaction has ended
	err    error
	tell   func(*ClientTx, error)
}

// expire applies a deadline.
func (ct *ClientTx) expire(gen uint64) expiry {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state >= ctCompleted || gen != ct.timerGen {
		return expiry{}
	}
	if ct.invite && ct.got1xx && !ct.cancel {
		ct.cancel = true
		ct.armLocked(64 * ct.l.Timers().T1)
		return expiry{cancel: true}
	}
	err, tell := ErrTimeout, ct.ev.Failure
	if ct.adrift && !ct.got1xx {
		err = ErrConnLost
		if ct.invite && tell != nil {
			// The call goes on elsewhere, much sooner than a peer has to
			// answer. One that took the INVITE and says so only now is told
			// to stop (onResponse sends the CANCEL), and its final response
			// gets its ACK.
			ct.cancel, ct.ev = true, ClientEvents{}
			ct.armLocked(64 * ct.l.Timers().T1)
			return expiry{err: err, tell: tell}
		}
	}
	if ct.adrift && tell == nil {
		err = nil // its user was told when it was given up
	}
	ct.state = ctTerminated
	ct.stopTimers()
	return expiry{over: true, err: err, tell: tell}
}

// ExtendTimeout replaces the current deadline while a request is pending.
func (ct *ClientTx) ExtendTimeout(d time.Duration) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state < ctCompleted && !ct.cancel {
		ct.armLocked(d)
	}
}

// stopTimers ends what the transaction was waiting for. ct.mu is held.
func (ct *ClientTx) stopTimers() {
	ct.unfollow()
	for _, t := range []*timerwheel.Timer{ct.timerA, ct.timerB, ct.timerEnd} {
		if t != nil {
			t.Stop()
		}
	}
}

// RelayLater hands the 2xx responses that may still come for an accepted
// INVITE (retransmissions, other forks' answers) to f, and lets go of the
// request and the transaction user's callbacks, which would otherwise stay
// alive for as long as the transaction lingers.
func (ct *ClientTx) RelayLater(f func(resp *sip.Message)) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state != ctAccepted {
		return
	}
	ct.ev = ClientEvents{Response: func(_ *ClientTx, resp *sip.Message) {
		if resp.StatusCode/100 == 2 {
			f(resp)
		}
	}}
	ct.Req, ct.raw = nil, nil
}

func (ct *ClientTx) endIn(d time.Duration) {
	if ct.timerEnd != nil {
		ct.timerEnd.Stop()
	}
	if d <= 0 {
		d = time.Millisecond
	}
	ct.timerEnd = after(d, ct.end)
}

func (ct *ClientTx) end() {
	ct.lockedDo(func() {
		ct.state = ctTerminated
		ct.stopTimers()
	})
	ct.remove()
}

// receive runs on the goroutine of the transport reader that delivered
// resp, which serves every peer of its listener: nothing here waits on the
// network. The hop-by-hop ACK goes out with Post (in memory to a
// co-located function), and a CANCEL that was waiting for a provisional
// response is sent from another goroutine.
func (ct *ClientTx) receive(resp *sip.Message) {
	act := ct.onResponse(resp)
	if act.ackMsg != nil {
		if ct.l.TM.IsLoopback(ct.dst) {
			_, _ = ct.l.TM.Send(ct.sock, act.ackMsg, ct.dst)
		} else {
			act.ack = act.ackMsg.Bytes()
		}
	}
	if act.ack != nil {
		ct.sendAck(act.ack)
	}
	if act.cancel {
		gopool.Default.Go(ct.sendCancel)
	}
	if act.deliver != nil {
		act.deliver(ct, resp)
	}
}

// sendAck sends the ACK for a non-2xx final to where the INVITE went (RFC
// 3261 §17.1.1.3). Over a connection that is still open it is queued at
// once; should a new connection be needed, it is opened elsewhere than on
// the reader's goroutine.
func (ct *ClientTx) sendAck(ack []byte) {
	if err := ct.l.TM.Post(ct.sock, ack, ct.dst); errors.Is(err, transport.ErrNoConn) {
		gopool.Default.Go(func() { _ = ct.l.TM.SendBytes(ct.sock, ack, ct.dst) })
	}
}

// rxAction is what a response asks for once the transaction is unlocked.
type rxAction struct {
	ack     []byte       // the ACK for a non-2xx final
	ackMsg  *sip.Message // the same, for a co-located function
	cancel  bool         // send the CANCEL that waited for a provisional
	deliver func(ct *ClientTx, resp *sip.Message)
}

// onResponse advances the state machine for resp.
func (ct *ClientTx) onResponse(resp *sip.Message) (act rxAction) {
	code := resp.StatusCode
	tm := ct.l.Timers()
	ct.mu.Lock()
	defer ct.mu.Unlock()
	switch {
	case code < 200:
		if ct.state != ctCalling && ct.state != ctProceeding {
			return act
		}
		ct.state = ctProceeding
		ct.unfollow()
		first := !ct.got1xx
		if first {
			ct.got1xx, ct.heardAt = true, time.Now()
		}
		ct.rang = ct.rang || code > 100
		if ct.invite && ct.timerA != nil {
			ct.timerA.Stop()
		}
		act.cancel = first && ct.cancel
		if act.cancel {
			ct.armLocked(64 * tm.T1)
		} else if ct.invite && !ct.cancel && (first || code > 100) {
			// A 100 confirms a responsive hop, which may still be waiting
			// for the next hop's full no-response interval. Use Timer C
			// measured from the send, never restarted by another 100.
			// Only 101-199 represent fresh progress (RFC 3261 §16.7).
			d := ct.ev.Ringing
			if d <= 0 {
				d = 180 * time.Second
			}
			if code == 100 {
				d = max(0, d-time.Since(ct.created))
			}
			ct.armLocked(d)
		} else if !ct.invite && first {
			// The next hop has the request and waits itself: it has what is
			// left of Timer F, and no other is asked meanwhile.
			ct.armLocked(max(0, max(64*tm.T1, ct.ev.NoResponse)-time.Since(ct.created)))
		}
	case code < 300:
		switch ct.state {
		case ctCalling, ctProceeding:
			ct.final = code
			ct.stopTimers()
			if ct.invite {
				ct.state, ct.answered = ctAccepted, time.Now()
				// A reliable downstream hop may still repeat its answer until
				// it receives the end-to-end ACK. Retain the translated reply.
				ct.endIn(tm.wait()) // Timer M on every transport
			} else {
				ct.state = ctCompleted
				ct.endIn(timerK(tm, ct.reliable))
			}
		case ctAccepted:
			// 2xx retransmission or another fork's 2xx: pass it on.
		default:
			return act
		}
	default:
		switch ct.state {
		case ctCalling, ctProceeding:
			ct.final = code
			ct.stopTimers()
			ct.state = ctCompleted
			if ct.invite {
				ack := ct.buildAck(resp)
				d := tm.wait()
				switch {
				case ct.loop:
					act.ackMsg, d = ack, 0 // in memory, like the INVITE
				case ct.reliable:
					act.ack, d = ack.Bytes(), 0
				default:
					act.ack = ack.Bytes()
					ct.ackRaw = act.ack // re-sent for retransmitted finals
				}
				ct.endIn(d) // Timer D
			} else {
				ct.endIn(timerK(tm, ct.reliable))
			}
		case ctCompleted:
			// A retransmitted final: ACK it again; the user has it.
			act.ack = ct.ackRaw
			return act
		default:
			return act
		}
	}
	act.deliver = ct.ev.Response
	if code >= 200 && !ct.invite || code >= 300 {
		// Final for good: drop what kept the request and its proxy context
		// alive while the transaction lingers for retransmissions.
		ct.ev = ClientEvents{}
		ct.Req, ct.raw = nil, nil
	}
	return act
}

func timerK(tm Timers, reliable bool) time.Duration {
	if reliable {
		return 0
	}
	return tm.T4
}

// buildAck creates the hop-by-hop ACK for a non-2xx final response
// (RFC 3261 §17.1.1.3).
func (ct *ClientTx) buildAck(resp *sip.Message) *sip.Message {
	r := ct.Req
	ack := &sip.Message{Method: sip.MethodAck, RequestURI: r.RequestURI, Headers: make([]sip.Header, 0, 8)}
	ack.Headers = append(ack.Headers, sip.Header{Name: sip.HdrVia, Value: r.First(sip.HdrVia)})
	for _, h := range r.Headers {
		switch h.Name {
		case sip.HdrRoute, sip.HdrFrom, sip.HdrCallID, sip.HdrMaxForwards:
			ack.Headers = append(ack.Headers, h)
		}
	}
	ack.Headers = append(ack.Headers, sip.Header{Name: sip.HdrTo, Value: resp.Get(sip.HdrTo)})
	num, _, _ := r.CSeq()
	ack.Headers = append(ack.Headers, sip.Header{Name: sip.HdrCSeq, Value: sip.Itoa(int(num)) + " ACK"})
	return ack
}

// Cancel cancels a pending INVITE (RFC 3261 §9.1): immediately when a
// provisional response has arrived, otherwise as soon as one does.
func (ct *ClientTx) Cancel() {
	if !ct.invite {
		return
	}
	if ct.wantCancel() {
		ct.sendCancel()
	}
}

// wantCancel marks the transaction cancelled; it reports whether the
// CANCEL goes now (a provisional response has come) rather than later.
func (ct *ClientTx) wantCancel() bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state >= ctCompleted || ct.cancel {
		return false
	}
	ct.cancel = true
	if ct.got1xx {
		ct.armLocked(64 * ct.l.Timers().T1)
		return true
	}
	return false
}

// pendingRequest returns the request while the transaction still waits
// for its final response.
func (ct *ClientTx) pendingRequest() *sip.Message {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state >= ctCompleted {
		return nil
	}
	return ct.Req
}

func (ct *ClientTx) sendCancel() {
	r := ct.pendingRequest()
	if r == nil {
		return // the transaction completed meanwhile
	}
	c := &sip.Message{Method: sip.MethodCancel, RequestURI: r.RequestURI, Headers: make([]sip.Header, 0, 8)}
	c.Headers = append(c.Headers, sip.Header{Name: sip.HdrVia, Value: r.First(sip.HdrVia)})
	for _, h := range r.Headers {
		switch h.Name {
		case sip.HdrRoute, sip.HdrFrom, sip.HdrTo, sip.HdrCallID, sip.HdrMaxForwards:
			c.Headers = append(c.Headers, h)
		}
	}
	num, _, _ := r.CSeq()
	c.Headers = append(c.Headers, sip.Header{Name: sip.HdrCSeq, Value: sip.Itoa(int(num)) + " CANCEL"})
	if reason := r.Get(sip.HdrReason); reason != "" {
		c.Headers = append(c.Headers, sip.Header{Name: sip.HdrReason, Value: reason})
	}
	if _, err := ct.l.Send(c, ct.Branch, ct.sock, ct.dst, ClientEvents{}); errors.Is(err, ErrCapacity) {
		// Even the dialog reserve is full. Send one stateless CANCEL
		// on the original branch without retaining more transactions.
		_, _ = ct.l.TM.Send(ct.sock, c, ct.dst)
	}
}

// Request sends a request as a client transaction and waits for the final
// response (provisional responses are skipped). For locally originated
// requests such as NOTIFY, third-party REGISTER and OPTIONS pings.
func (l *Layer) Request(req *sip.Message, branch string, sock *transport.Listener, dst transport.Target, timeout time.Duration) (*sip.Message, error) {
	done := make(chan *sip.Message, 1)
	fail := make(chan error, 1)
	_, err := l.Send(req, branch, sock, dst, ClientEvents{
		Response: func(_ *ClientTx, resp *sip.Message) {
			if resp.StatusCode >= 200 {
				select {
				case done <- resp:
				default:
				}
			}
		},
		Failure: func(_ *ClientTx, err error) {
			select {
			case fail <- err:
			default:
			}
		},
	})
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = l.Timers().NoResponse + time.Second
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r := <-done:
		return r, nil
	case err := <-fail:
		return nil, err
	case <-t.C:
		return nil, ErrTimeout
	}
}
