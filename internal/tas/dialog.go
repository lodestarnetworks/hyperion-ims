package tas

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// dialog is a SIP dialog the TAS is a party to: a call it answers, a call
// it makes, or a message-summary subscription. Its id is the user part of
// our Contact, so requests in the dialog find it.
type dialog struct {
	t       *TAS
	id      string
	kind    string // call, leg, mwi
	callID  string
	local   string // From of requests we send (our address and tag)
	remote  string // To of requests we send (theirs)
	target  string // their Contact
	routes  []string
	contact string // our Contact header value
	ep      *mrf.Endpoint
	created time.Time
	answer  []byte // the SDP answer to a call we made
	term    bool   // a call we make to a subscriber as the network (no ;orig)

	mu       sync.Mutex
	cseq     uint32
	lastAck  atomic.Uint32 // highest CSeq acknowledged
	seGen    int           // session timer generation (sessiontimer.go)
	counted  atomic.Bool   // among the sessions (sessionStats)
	acked    chan struct{}
	ackOnce  sync.Once
	ended    chan struct{}
	endOnce  sync.Once
	endedBy  string
	onEnd    []func(by string)
	onSub    func(r *proxy.Request) // in-dialog SUBSCRIBE (refresh)
	ussi     *ussdSession
	reinvite func(r *proxy.Request) bool
	onMedia  func()             // after the media changed by a re-INVITE or UPDATE
	early    *earlyAnnouncement // provisional dialog, never answered
}

// newDialog makes a dialog; track makes it reachable by requests, once
// it is fully set up.
func (t *TAS) newDialog(kind string) *dialog {
	return &dialog{t: t, id: "as" + sip.NewTag(), kind: kind, created: time.Now(), acked: make(chan struct{}), ended: make(chan struct{}), cseq: 100}
}

func (t *TAS) track(d *dialog) {
	t.dialogs.Store(d.id, d)
	// Call dialogs are the application server's sessions; a
	// message-summary subscription is not one.
	if d.kind != "mwi" && d.counted.CompareAndSwap(false, true) {
		t.sessions.began(time.Now())
	}
}

// uasDialog makes the dialog an incoming request creates, as its UAS.
func (t *TAS) uasDialog(r *proxy.Request, kind string) *dialog {
	d := t.newDialog(kind)
	d.callID = r.In.CallID()
	to := r.In.Get(sip.HdrTo)
	if a, err := sip.ParseAddr(to); err == nil && a.Tag() == "" {
		a.SetParam("tag", r.ST.ToTag())
		to = a.String()
	}
	d.local, d.remote = to, r.In.Get(sip.HdrFrom)
	if a, err := sip.ParseAddr(r.In.First(sip.HdrContact)); err == nil {
		d.target = a.URI.String()
	}
	d.routes = r.In.Values(sip.HdrRecordRoute)
	if l := r.ST.Listener(); l != nil {
		d.contact = "<" + l.URI(d.id, false) + ">"
	}
	if n, _, ok := r.In.CSeq(); ok {
		d.lastAck.Store(n - 1)
	}
	return d
}

func (d *dialog) done() bool {
	select {
	case <-d.ended:
		return true
	default:
		return false
	}
}

// end closes the dialog locally (by: remote, tas, timeout).
func (d *dialog) end(by string) {
	d.endOnce.Do(func() {
		d.mu.Lock()
		d.endedBy = by
		hooks := d.onEnd
		d.mu.Unlock()
		close(d.ended)
		d.t.dialogs.Delete(d.id)
		if d.counted.Load() {
			d.t.sessions.ended(time.Now())
		}
		if d.ep != nil {
			d.ep.Close()
		}
		for _, f := range hooks {
			f(by)
		}
	})
}

func (d *dialog) whenEnded(f func(by string)) {
	d.mu.Lock()
	d.onEnd = append(d.onEnd, f)
	d.mu.Unlock()
}

// request builds a request inside the dialog.
func (d *dialog) request(method string) *sip.Message {
	d.mu.Lock()
	d.cseq++
	n := d.cseq
	d.mu.Unlock()
	m := proxy.NewRequest(method, d.target, d.local, d.remote, d.callID, int(n))
	for _, r := range d.routes {
		m.Add(sip.HdrRoute, r)
	}
	switch method {
	case sip.MethodInvite, sip.MethodUpdate, sip.MethodNotify, sip.MethodSubscribe, sip.MethodRefer:
		if d.contact != "" {
			m.Add(sip.HdrContact, d.contact)
		}
	}
	return m
}

func (d *dialog) send(m *sip.Message, timeout time.Duration) (*sip.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.t.Node.SendRequest(ctx, m, "", timeout)
}

// hangup sends BYE (once) and ends the dialog.
func (d *dialog) hangup(reason string) { d.hangupWith(reason, "", nil) }

// hangupWith sends BYE with a body (the final USSD text).
func (d *dialog) hangupWith(reason, contentType string, body []byte) {
	if d.done() {
		return
	}
	if d.kind == "mwi" || d.early != nil {
		d.end("tas")
		return
	}
	m := d.request(sip.MethodBye)
	if reason != "" {
		m.Add(sip.HdrReason, reason)
	}
	if len(body) > 0 {
		if contentType == ussdType {
			m.Add(sip.HdrContentDisposition, "render;handling=optional")
		}
		m.SetBody(contentType, body)
	}
	d.end("tas")
	_, _ = d.send(m, 8*time.Second)
}

func (d *dialog) onAck(ack *sip.Message) {
	if u := d.ussi; u != nil {
		n, method, ok := ack.CSeq()
		if !ok || method != sip.MethodAck || n != u.invite || !u.matches(ack) {
			return
		}
	}
	if n, _, ok := ack.CSeq(); ok && n > d.lastAck.Load() {
		d.lastAck.Store(n)
	}
	d.ackOnce.Do(func() { close(d.acked) })
	if d.ep != nil && len(ack.Body) > 0 && core.HasSDP(ack) && d.ep.Codec() == "" {
		// The answer to the offer we made in our 2xx (a late offer call).
		if err := d.ep.Accept(ack.SDP()); err != nil {
			d.t.Log.Debug("ACK SDP not usable", "call", d.callID, "err", err)
			go d.hangup(`SIP;cause=488;text="Not Acceptable Here"`)
		}
	}
}

// ---------------------------------------------------------------- answering

// answer sends a 2xx with our SDP, retransmitting it over unreliable
// transport until the ACK arrives (RFC 3261 §13.3.1.4) and ending the call
// when none does.
func (t *TAS) answer(r *proxy.Request, d *dialog, body []byte, extra ...sip.Header) {
	if r.In.Method == sip.MethodInvite && t.timerTooSmall(r) {
		if r.In.ToTag() == "" {
			go d.end("tas") // no call came of it
		}
		return
	}
	resp := r.Response(200, "OK")
	resp.Headers = append(resp.Headers, extra...)
	for _, rr := range r.In.Values(sip.HdrRecordRoute) {
		resp.Add(sip.HdrRecordRoute, rr)
	}
	if d.contact != "" {
		resp.Add(sip.HdrContact, d.contact)
	}
	resp.Add(sip.HdrAllow, allow)
	if len(body) > 0 {
		resp.SetBody("application/sdp", body)
	}
	if r.In.Method == sip.MethodInvite || r.In.Method == sip.MethodUpdate {
		d.timerAnswer(r.In, resp)
	}
	r.Send(resp)
	if r.In.Method != sip.MethodInvite {
		return
	}
	n, _, _ := r.In.CSeq()
	tgt, _ := r.ST.ResponseTarget()
	tm := t.Cfg().Timers
	go func() {
		interval, deadline := tm.T1.Duration, time.Now().Add(64*tm.T1.Duration)
		for {
			select {
			case <-d.ended:
				return
			case <-time.After(interval):
			}
			if d.ussi != nil {
				// CSeq zero is legal, so n-1 cannot be a sentinel for USSI.
				select {
				case <-d.acked:
					return
				default:
				}
			} else if d.lastAck.Load() >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Log.Debug("no ACK for our 2xx; ending the call", "call", d.callID)
				d.hangup("")
				return
			}
			if !tgt.IsReliable() {
				_ = r.ST.Respond(resp)
			}
			if interval *= 2; interval > tm.T2.Duration {
				interval = tm.T2.Duration
			}
		}
	}()
}

// uaRequest handles a request inside one of our dialogs.
func (t *TAS) uaRequest(r *proxy.Request, d *dialog) {
	if d.ussi != nil && !d.ussi.matches(r.In) {
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return
	}
	if d.early != nil {
		d.early.request(d, r)
		return
	}
	switch r.In.Method {
	case sip.MethodBye:
		r.Reply(200, "OK", nil)
		d.end("remote")
	case sip.MethodInvite, sip.MethodUpdate:
		if d.reinvite != nil && d.reinvite(r) {
			return
		}
		if d.ep == nil {
			r.Reply(488, "Not Acceptable Here", nil)
			return
		}
		var body []byte
		if core.HasSDP(r.In) {
			ans, err := d.ep.Answer(r.In.SDP())
			if err != nil {
				r.Reply(488, "Not Acceptable Here", nil)
				return
			}
			body = ans
		} else {
			body = d.ep.Offer()
		}
		t.answer(r, d, body)
		if d.onMedia != nil {
			d.onMedia()
		}
	case sip.MethodInfo:
		if d.ussi != nil {
			d.ussi.info(r)
			return
		}
		if d.ep != nil {
			if digit, ok := infoDigit(r.In); ok {
				d.ep.InjectDigit(digit)
			}
		}
		r.Reply(200, "OK", nil)
	case sip.MethodSubscribe:
		if d.onSub != nil {
			d.onSub(r)
			return
		}
		r.Reply(489, "Bad Event", nil)
	case sip.MethodOptions, sip.MethodNotify, sip.MethodPrack:
		r.Reply(200, "OK", nil)
	default:
		r.Reply(405, "Method Not Allowed", []sip.Header{{Name: sip.HdrAllow, Value: allow}})
	}
}

// infoDigit reads a DTMF digit sent with SIP INFO (application/dtmf-relay
// or application/dtmf).
func infoDigit(m *sip.Message) (rune, bool) {
	ct := strings.ToLower(m.ContentType())
	body := strings.TrimSpace(string(m.Body))
	switch {
	case strings.HasPrefix(ct, "application/dtmf-relay"):
		for _, line := range strings.Split(body, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "signal") {
				if v = strings.TrimSpace(v); v != "" {
					return rune(v[0]), true
				}
			}
		}
	case strings.HasPrefix(ct, "application/dtmf"):
		if body != "" {
			return rune(body[0]), true
		}
	}
	return 0, false
}

// ---------------------------------------------------------------- calling out

var errNoRoute = errors.New("tas: no route for the call")

// invite makes a call as a UAC through the S-CSCF (as an originating
// request on behalf of the served user, TS 24.229 §5.7.3) and waits for
// its outcome: the final status code (2xx with d established and
// d.answer set). progress is told about provisional responses.
func (t *TAS) invite(ctx context.Context, d *dialog, from, ruri, pai string, body []byte, progress func(code int), extra ...sip.Header) (int, error) {
	cfg := t.Cfg()
	if cfg.TAS.SCSCF == "" {
		return 503, errNoRoute
	}
	if d.callID == "" {
		d.callID = sip.NewCallID(t.Node.DefaultListener().Host())
	}
	d.local = from + ";tag=" + sip.NewTag()
	d.remote = "<" + ruri + ">"
	d.cseq = 1
	m := proxy.NewRequest(sip.MethodInvite, ruri, d.local, d.remote, d.callID, 1)
	route := "<" + strings.TrimSuffix(cfg.TAS.SCSCF, ">") + ";lr;orig>"
	if d.term {
		// Terminating at the subscriber: their own services apply, not
		// the caller's.
		route = "<" + strings.TrimSuffix(cfg.TAS.SCSCF, ">") + ";lr>"
	}
	m.Add(sip.HdrRoute, route)
	if pai != "" {
		m.Add(sip.HdrPAssertedIdentity, "<"+pai+">")
	}
	m.Add(sip.HdrAllow, allow)
	m.Headers = append(m.Headers, extra...)
	m.SetBody("application/sdp", body)
	dst, err := t.Node.NextHop(ctx, m)
	if err != nil {
		return 503, err
	}
	sock := t.Node.Listener(dst.Proto, dst.Addr.Addr())
	if sock == nil {
		return 503, errNoRoute
	}
	d.contact = "<" + sock.URI(d.id, false) + ">"
	m.Add(sip.HdrContact, d.contact)
	t.track(d)
	branch := sip.NewBranch()
	m.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, true))

	responses := make(chan *sip.Message, 16)
	failed := make(chan error, 1)
	var established atomic.Bool
	var ackMsg atomic.Pointer[sip.Message]
	sendAck := func(resp *sip.Message) {
		ack := ackMsg.Load()
		if ack == nil {
			return
		}
		adst, err := t.Node.NextHop(context.Background(), ack.Clone())
		if err != nil {
			return
		}
		asock := t.Node.Listener(adst.Proto, adst.Addr.Addr())
		if asock == nil {
			return
		}
		out := ack.Clone()
		out.Prepend(sip.HdrVia, sip.FormatVia(adst.Proto, asock.Host(), asock.Port(), sip.NewBranch(), true))
		_, _ = t.Node.E.TM.Send(asock, out, adst)
	}
	ct, err := t.Node.E.TL.Send(m, branch, sock, dst, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, resp *sip.Message) {
			if resp.StatusCode/100 == 2 && established.Load() {
				sendAck(resp) // a retransmitted 2xx: our ACK was lost
				return
			}
			select {
			case responses <- resp:
			default:
			}
		},
		Failure: func(_ *txn.ClientTx, err error) {
			select {
			case failed <- err:
			default:
			}
		},
	})
	if err != nil {
		return 503, err
	}
	cancelled := false
	for {
		select {
		case <-ctx.Done():
			if !cancelled {
				cancelled = true
				ct.Cancel()
			}
			// Wait for the 487 (or a 2xx that crossed the CANCEL).
			select {
			case resp := <-responses:
				if resp.StatusCode < 200 {
					continue
				}
				if resp.StatusCode/100 == 2 {
					t.established(d, resp, &ackMsg)
					established.Store(true)
					sendAck(resp)
					go d.hangup("")
				}
				return 487, ctx.Err()
			case <-failed:
				return 487, ctx.Err()
			case <-time.After(5 * time.Second):
				return 487, ctx.Err()
			}
		case err := <-failed:
			if errors.Is(err, txn.ErrTimeout) {
				return 408, err
			}
			return 503, err
		case resp := <-responses:
			code := resp.StatusCode
			if code < 200 {
				if code > 100 && progress != nil {
					progress(code)
				}
				continue
			}
			if code < 300 {
				t.established(d, resp, &ackMsg)
				established.Store(true)
				sendAck(resp)
				return code, nil
			}
			return code, nil
		}
	}
}

// established records the dialog a 2xx created (RFC 3261 §12.1.2).
func (t *TAS) established(d *dialog, resp *sip.Message, ack *atomic.Pointer[sip.Message]) {
	d.remote = resp.Get(sip.HdrTo)
	if a, err := sip.ParseAddr(resp.First(sip.HdrContact)); err == nil {
		d.target = a.URI.String()
	}
	rr := resp.Values(sip.HdrRecordRoute)
	d.routes = d.routes[:0]
	for i := len(rr) - 1; i >= 0; i-- {
		d.routes = append(d.routes, rr[i])
	}
	d.answer = resp.Body
	if core.HasSDP(resp) {
		d.answer = resp.SDP()
	}
	n, _, _ := resp.CSeq()
	m := proxy.NewRequest(sip.MethodAck, d.target, d.local, d.remote, d.callID, int(n))
	for _, r := range d.routes {
		m.Add(sip.HdrRoute, r)
	}
	ack.Store(m)
}
