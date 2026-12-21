package txn

import (
	"errors"
	"sync"
	"time"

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

// ClientEvents receives the outcome of a client transaction. Callbacks run
// on transport goroutines and must not block.
type ClientEvents struct {
	// Response receives provisional responses, the first final response and,
	// for INVITE, every 2xx (including retransmissions, RFC 6026).
	Response func(ct *ClientTx, resp *sip.Message)
	// Failure reports a timeout (ErrTimeout) or a transport error.
	Failure func(ct *ClientTx, err error)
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
	final    int
}

// Send starts a client transaction for req, whose top Via must carry branch.
func (l *Layer) Send(req *sip.Message, branch string, sock *transport.Listener, dst transport.Target, ev ClientEvents) (*ClientTx, error) {
	ct := &ClientTx{l: l, key: clientKey(branch, req.Method), Req: req, Branch: branch, invite: req.Method == sip.MethodInvite,
		sock: sock, dst: dst, ev: ev, created: time.Now()}
	// A response can reach a receive worker as soon as the request is sent.
	// Publish under the transaction lock so a fast final cannot release
	// the request before we finish installing its transport and timers.
	ct.mu.Lock()
	a := l.gate.limits.Load()
	loop := l.TM.IsLoopback(dst)
	ct.slot = l.gate.client.acquire(a, a.Client, req, loop)
	if ct.slot == nil {
		ct.mu.Unlock()
		return nil, ErrCapacity
	}
	if _, created := l.cli.getOrPut(ct.key, func() *ClientTx { return ct }); !created {
		ct.slot.release()
		ct.mu.Unlock()
		return nil, ErrDuplicate
	}
	l.Stats.ClientCreated.Add(1)
	var reliable bool
	var err error
	if loop {
		reliable, err = l.TM.Send(sock, req, dst)
	} else {
		// Serialise once: the same bytes go out now and on retransmission.
		ct.raw = req.Bytes()
		reliable = dst.IsReliable()
		err = l.TM.SendBytes(sock, ct.raw, dst)
	}
	if err != nil {
		ct.state = ctTerminated
		ct.mu.Unlock()
		ct.remove()
		return nil, err
	}
	tm := l.Timers()
	ct.reliable = reliable
	if !reliable {
		ct.interval = tm.T1
		ct.timerA = after(ct.interval, ct.retransmit)
	} else {
		ct.raw = nil // nothing to retransmit on a reliable path
	}
	if ev.NoResponse > 0 {
		tm.NoResponse = ev.NoResponse
	}
	ct.timerB = after(tm.NoResponse, ct.timeout)
	ct.mu.Unlock()
	return ct, nil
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
	ct.mu.Lock()
	if ct.state != ctCalling && !(ct.state == ctProceeding && !ct.invite) {
		ct.mu.Unlock()
		return
	}
	tm := ct.l.Timers()
	ct.interval *= 2
	if !ct.invite && (ct.interval > tm.T2 || ct.state == ctProceeding) {
		ct.interval = tm.T2
	}
	ct.timerA = after(ct.interval, ct.retransmit)
	raw := ct.raw
	ct.mu.Unlock()
	ct.l.Stats.Retransmissions.Add(1)
	_ = ct.l.TM.SendBytes(ct.sock, raw, ct.dst)
}

func (ct *ClientTx) timeout() { ct.deadlineExpired(0) }

func (ct *ClientTx) armLocked(d time.Duration) {
	ct.timerB.Stop()
	ct.timerGen++
	gen := ct.timerGen
	ct.timerB = after(d, func() { ct.deadlineExpired(gen) })
}

// Once there is a provisional response, CANCEL and allow 64*T1 for the
// INVITE final. Further provisional responses cannot extend that grace.
func (ct *ClientTx) deadlineExpired(gen uint64) {
	ct.mu.Lock()
	if ct.state >= ctCompleted || gen != ct.timerGen {
		ct.mu.Unlock()
		return
	}
	if ct.invite && ct.got1xx && !ct.cancel {
		ct.cancel = true
		ct.armLocked(64 * ct.l.Timers().T1)
		ct.mu.Unlock()
		ct.sendCancel()
		return
	}
	ct.state = ctTerminated
	ct.stopTimers()
	f := ct.ev.Failure
	ct.mu.Unlock()
	ct.remove()
	ct.l.Stats.Timeouts.Add(1)
	if f != nil {
		f(ct, ErrTimeout)
	}
}

// ExtendTimeout replaces the current deadline while a request is pending.
func (ct *ClientTx) ExtendTimeout(d time.Duration) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.state < ctCompleted && !ct.cancel {
		ct.armLocked(d)
	}
}

func (ct *ClientTx) stopTimers() {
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
	ct.timerEnd = after(d, func() {
		ct.mu.Lock()
		ct.state = ctTerminated
		ct.stopTimers()
		ct.mu.Unlock()
		ct.remove()
	})
}

func (ct *ClientTx) receive(resp *sip.Message) {
	code := resp.StatusCode
	tm := ct.l.Timers()
	ct.mu.Lock()
	switch {
	case code < 200:
		if ct.state != ctCalling && ct.state != ctProceeding {
			ct.mu.Unlock()
			return
		}
		ct.state = ctProceeding
		first := !ct.got1xx
		ct.got1xx = true
		if ct.invite && ct.timerA != nil {
			ct.timerA.Stop()
		}
		sendCancel := first && ct.cancel
		if sendCancel {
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
		}
		ct.mu.Unlock()
		if sendCancel {
			ct.sendCancel()
		}
	case code < 300:
		switch ct.state {
		case ctCalling, ctProceeding:
			ct.final = code
			ct.stopTimers()
			if ct.invite {
				ct.state = ctAccepted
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
			ct.mu.Unlock()
			return
		}
		ct.mu.Unlock()
	default:
		switch ct.state {
		case ctCalling, ctProceeding:
			ct.final = code
			ct.stopTimers()
			ct.state = ctCompleted
			var ack []byte
			if ct.invite {
				ack = ct.buildAck(resp).Bytes()
				d := tm.wait()
				if ct.reliable {
					d = 0
				} else {
					ct.ackRaw = ack // re-sent for retransmitted finals
				}
				ct.endIn(d) // Timer D
			} else {
				ct.endIn(timerK(tm, ct.reliable))
			}
			ct.mu.Unlock()
			if ack != nil {
				_ = ct.l.TM.SendBytes(ct.sock, ack, ct.dst)
			}
		case ctCompleted:
			ack := ct.ackRaw
			ct.mu.Unlock()
			if ack != nil {
				_ = ct.l.TM.SendBytes(ct.sock, ack, ct.dst)
			}
			return
		default:
			ct.mu.Unlock()
			return
		}
	}
	ct.mu.Lock()
	f := ct.ev.Response
	if code >= 200 && !ct.invite || code >= 300 {
		// Final for good: drop what kept the request and its proxy context
		// alive while the transaction lingers for retransmissions.
		ct.ev = ClientEvents{}
		ct.Req, ct.raw = nil, nil
	}
	ct.mu.Unlock()
	if f != nil {
		f(ct, resp)
	}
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
	ct.mu.Lock()
	if ct.state >= ctCompleted || ct.cancel {
		ct.mu.Unlock()
		return
	}
	ct.cancel = true
	now := ct.got1xx
	if now {
		ct.armLocked(64 * ct.l.Timers().T1)
	}
	ct.mu.Unlock()
	if now {
		ct.sendCancel()
	}
}

func (ct *ClientTx) sendCancel() {
	ct.mu.Lock()
	r := ct.Req
	finished := ct.state >= ctCompleted
	ct.mu.Unlock()
	if finished || r == nil {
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
