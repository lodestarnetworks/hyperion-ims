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
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// dialog is a SIP dialog the TAS is a party to: a call it answers, a call
// it makes, or a message-summary subscription. Its id is the user part of
// our Contact, so requests in the dialog find it.
type dialog struct {
	t       *TAS
	id      string
	kind    string // call, leg, conf; subscriptions: mwi, cdivn, confsub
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

	mu             sync.Mutex
	order          sync.Mutex // orderedRequest: a CSeq and the state its body reports
	cseq           uint32
	lastAck        atomic.Uint32 // highest CSeq acknowledged
	seGen          int           // session timer generation (sessiontimer.go)
	shutdownHangup atomic.Bool   // this dialog has its own hang-up scheduled at shutdown
	counted        atomic.Bool   // among the sessions (sessionStats)
	acked          chan struct{}
	ackOnce        sync.Once
	ended          chan struct{}
	endOnce        sync.Once
	endedBy        string
	onEnd          []func(by string)
	onSub          func(r *proxy.Request) // in-dialog SUBSCRIBE (refresh)
	ussi           *ussdSession
	reinvite       func(r *proxy.Request) bool
	onMedia        func()             // after the media changed by a re-INVITE or UPDATE
	early          *earlyAnnouncement // provisional dialog, never answered
	// vetted: the dialog is one a legacy source began (legacySource),
	// whose address the configuration gives, so the TAS's requests may go
	// to it on loopback or at a port of this node's own address.
	vetted bool
	// coreOnly: the dialog is the callee's side of a call the TAS proxies
	// (sideDialog), or a call the TAS makes (invite), whose route set no
	// node checked, so the TAS's requests in it go only to a next hop in
	// the IMS core (ownHop).
	coreOnly bool
	// placed: the dialog is a call the TAS makes (invite), whose records
	// at the TAS's own entry in it (its busy count, rated call and record)
	// end when a BYE passes there, and as the dialog does (placedOver).
	placed bool
	// held: the dialog is the TAS's in a call it took over by a transfer
	// (takeover.go).
	held atomic.Pointer[takeover]
}

// newDialog makes a dialog; track makes it reachable by requests, once
// it is fully set up.
func (t *TAS) newDialog(kind string) *dialog {
	return &dialog{t: t, id: "as" + sip.NewTag(), kind: kind, created: time.Now(), acked: make(chan struct{}), ended: make(chan struct{}), cseq: 100}
}

func (t *TAS) track(d *dialog) {
	t.dialogs.Store(d.id, d)
	// Call dialogs are the application server's sessions; a subscription
	// is not one.
	if !d.subscription() && d.counted.CompareAndSwap(false, true) {
		t.sessions.began(time.Now())
	}
}

// Dialogs is how many dialogs the TAS is a party to, subscriptions
// included.
func (t *TAS) Dialogs() int {
	n := 0
	t.dialogs.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

// subscription reports whether the dialog is a subscription (message
// waiting, diversion notification or conference state) rather than a call.
func (d *dialog) subscription() bool {
	return d.kind == "mwi" || d.kind == "cdivn" || d.kind == "confsub"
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
	d.vetted = t.legacySource(r.In)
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
func (d *dialog) end(by string) { d.finish(by) }

// finish is end, and reports whether this call ended the dialog: of two
// at the same moment (two hang-ups, or a hang-up and the other party's
// BYE), one does.
//
// The TAS's own entry in a call the TAS makes (placed) keeps records of
// it until a BYE passes there (OnRequest): its parties' busy count
// (watchAnswer), the reservation of a rated call (authorize) and the
// call's record. Its BYE may never get there: the route set the answer
// gave can lead outside the IMS core (ownHop), to an address the egress
// guard refuses, to a tel: URI, to a host that does not resolve, or past
// the entry, and the send can fail. The TAS's side of the call is over
// all the same, and with it the call, whose Call-ID is the TAS's own:
// its records end here (placedOver), before any BYE goes, at every end,
// as a 2xx that crossed a CANCEL is hung up after the dialog ended
// (invite's crossed), and whatever the end hooks do. A BYE that passes
// the entry later finds nothing left to end, or to settle.
func (d *dialog) finish(by string) (first bool) {
	if d.placed {
		defer d.placedOver()
	}
	d.endOnce.Do(func() {
		first = true
		d.mu.Lock()
		d.endedBy = by
		hooks := d.onEnd
		d.onEnd = nil
		// A transfer registering its hook after this snapshot must see
		// done() immediately, even if this goroutine pauses here.
		close(d.ended)
		d.mu.Unlock()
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
	return first
}

// placedOver is TAS.placedOver for the call d is, in d's dialog: its tags
// as the TAS answered or cancelled it so far (established).
func (d *dialog) placedOver() {
	d.mu.Lock()
	local, remote := tagOf(d.local), tagOf(d.remote)
	d.mu.Unlock()
	d.t.placedOver(d.callID, local, remote)
}

// placedOver ends what the TAS's own entry in a call the TAS makes keeps
// for the call, once the TAS's side of it has ended (finish), as a BYE
// that passes there would (OnRequest): its parties' busy count; the
// reservation of the rated call in the dialog of tags local (the TAS's,
// its INVITE's From tag) and remote (its answer's To tag), once answered
// there, settled for the time the call lasted (finishRatedCall); and the
// call's record in that dialog. A reservation not yet answered is left to
// the INVITE's outcome at the entry (authorize), and one the rating
// helper has revoked to the revocation (ratedCallIn). A party the call
// reaches sees its Call-ID and can use it for a call of its own: what
// another dialog with the Call-ID holds at the entry is that call's, and
// is left alone (ratedDialog).
func (t *TAS) placedOver(callID, local, remote string) {
	t.busy.end(callID)
	if rc := t.ratedCallIn(callID, local, remote); rc != nil {
		t.finishRatedCall(rc)
	}
	t.proxied.dropDialog(callID, local, remote)
}

func (d *dialog) whenEnded(f func(by string)) {
	d.mu.Lock()
	if !d.done() {
		d.onEnd = append(d.onEnd, f)
	}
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

// orderedRequest builds an in-dialog request whose CSeq is taken together
// with its body. NOTIFYs of a subscription go out from goroutines, so two
// may be built at once; the other side keeps the one with the higher CSeq
// (RFC 3261 §12.2.2), which must then report the later state (a mailbox's
// counts, a conference's participants).
func (d *dialog) orderedRequest(method string, body func() (contentType string, b []byte)) *sip.Message {
	d.order.Lock()
	defer d.order.Unlock()
	m := d.request(method)
	ct, b := body()
	m.SetBody(ct, b)
	return m
}

func (d *dialog) send(m *sip.Message, timeout time.Duration) (*sip.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	dst, err := d.hop(ctx, m, proxy.Target{Vetted: d.vetted})
	if err != nil {
		return nil, err
	}
	return d.t.Node.SendRequestTo(m, dst, timeout)
}

// hop is where a request the TAS sends in the dialog goes first. The
// route set and the remote target are what the other party and the hops
// between wrote: the egress guard holds them to its rules, as it does a
// relayed request's (proxy.Node.NextHopTo, as t says); towards the callee
// of a call the TAS proxies or makes, the request goes only into the IMS
// core as well (ownHop).
func (d *dialog) hop(ctx context.Context, m *sip.Message, t proxy.Target) (transport.Target, error) {
	if d.coreOnly {
		return d.t.ownHop(ctx, m)
	}
	return d.t.Node.NextHopTo(ctx, m, t)
}

// checkHop finds out, without sending anything, whether the TAS's requests
// in the dialog have a next hop (hop), for a step that must not begin when
// they cannot follow it.
func (d *dialog) checkHop(ctx context.Context) error {
	d.mu.Lock()
	m := proxy.NewRequest(sip.MethodInvite, d.target, d.local, d.remote, d.callID, int(d.cseq))
	d.mu.Unlock()
	for _, r := range d.routes {
		m.Add(sip.HdrRoute, r)
	}
	_, err := d.hop(ctx, m, proxy.Target{})
	return err
}

// hangup sends BYE (once) and ends the dialog.
func (d *dialog) hangup(reason string) { d.hangupWith(reason, "", nil) }

// hangupWith sends BYE with a body (the final USSD text). Of two hang-ups
// of the dialog at the same moment (an application's and its 2xx's
// missing ACK, say), or a hang-up and the other party's BYE, only the
// one that ends the dialog (finish) sends a BYE: the other's would end
// nothing, and be answered 481.
func (d *dialog) hangupWith(reason, contentType string, body []byte) {
	if d.done() {
		return
	}
	if d.subscription() || d.early != nil {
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
	if !d.finish("tas") {
		return
	}
	d.bye(m)
}

// bye sends the BYE of a call the TAS has ended on its side (hangupWith,
// invite's crossed answer and fork). Whatever becomes of it, the call's
// count at the TAS's own entry ended with the dialog (finish).
func (d *dialog) bye(m *sip.Message) { _, _ = d.send(m, 8*time.Second) }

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
			safe.Go(d.t.Log, "tas late offer hang-up", func() { d.hangup(`SIP;cause=488;text="Not Acceptable Here"`) })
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
			safe.Go(t.Log, "tas dialog end", func() { d.end("tas") }) // no call came of it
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
	// A panic here (in the hang-up's end hooks, say) ends this loop only,
	// logged and counted.
	safe.Go(t.Log, "tas 2xx resend", func() {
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
	})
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
		switch {
		case core.HasSDP(r.In):
			ans, err := d.ep.Answer(r.In.SDP())
			if err != nil {
				r.Reply(488, "Not Acceptable Here", nil)
				return
			}
			body = ans
		case r.In.Method == sip.MethodUpdate:
			// No offer, as in a session refresh (RFC 4028 §10): the 2xx to
			// an UPDATE carries only the answer to an offer the UPDATE made
			// (RFC 3311 §5.2), so none here.
		default:
			// A re-INVITE without one: the 2xx makes the offer (RFC 3261
			// §14.2).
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

var (
	errNoRoute   = errors.New("tas: no route for the call")
	errBadTarget = errors.New("tas: the call's target is not a plain URI")
	// errEndedEarly is why invite gives up a call whose dialog ended
	// before it was answered.
	errEndedEarly = errors.New("tas: the call's dialog ended before its answer")
)

// inviteCancelWait is how long invite waits for the final response to an
// INVITE it has cancelled before it reports the call cancelled.
var inviteCancelWait = 5 * time.Second

// maxForks bounds the other dialogs a call the TAS makes hangs up (fork):
// a far end that answers with ever new tags gets no more.
const maxForks = 16

// invite makes a call as a UAC through the S-CSCF (as an originating
// request on behalf of the served user, TS 24.229 §5.7.3) and waits for
// its outcome: the final status code (2xx with d established and
// d.answer set). progress is told about provisional responses. The call
// is cancelled (487) when ctx is done, or when d ends before the call is
// answered; an answer that comes once it was, whenever it comes, is
// acknowledged and hung up (crossed).
func (t *TAS) invite(ctx context.Context, d *dialog, from, ruri, pai string, body []byte, progress func(code int), extra ...sip.Header) (int, error) {
	cfg := t.Cfg()
	if cfg.TAS.SCSCF == "" {
		return 503, errNoRoute
	}
	if !sip.PlainRequestURI(ruri) {
		// No parser takes it from the wire, and forwarding would read the
		// URI between a '<' and the next '>' in it (plainTarget).
		return 404, errBadTarget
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
	// The first hop is the S-CSCF tas.scscf names, a server the TAS is
	// configured to use wherever it listens.
	dst, err := t.Node.NextHopTo(ctx, m, proxy.Target{Vetted: true})
	if err != nil {
		return 503, err
	}
	sock := t.Node.Listener(dst.Proto, dst.Addr.Addr())
	if sock == nil {
		return 503, errNoRoute
	}
	d.contact = "<" + sock.URI(d.id, false) + ">"
	m.Add(sip.HdrContact, d.contact)
	// The S-CSCF record-routes the call, as every request it forwards, so
	// the route set the callee's 2xx gives begins with its entry (RFC 3261
	// §12.1.2). No node checks that entry in a response, and the far end, a
	// carrier say, can rewrite it: the ACK, BYE and re-INVITE of the call
	// go only into the IMS core (ownHop), as those towards the callee of a
	// call the TAS proxies do.
	d.coreOnly = true
	d.placed = true
	t.track(d)
	branch := sip.NewBranch()
	m.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, true))

	responses := make(chan *sip.Message, 16)
	failed := make(chan error, 1)
	var established atomic.Bool
	ack := new(placedAck) // the call's
	// The first 2xx's To tag is the dialog the call is (answer), the one
	// its caller is told of, or crossed hangs up. A 2xx with another tag
	// is another device's answer to the INVITE, which forked: it is hung
	// up in a dialog of its own (fork), whose ACK forks keeps by its tag
	// for the 2xx's repeats.
	var (
		answerMu sync.Mutex
		answered bool
		answer   string
		forks    = map[string]*placedAck{}
	)
	ct, err := t.Node.E.TL.Send(m, branch, sock, dst, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, resp *sip.Message) {
			if resp.StatusCode/100 != 2 {
				select {
				case responses <- resp:
				default:
				}
				return
			}
			tag := resp.ToTag()
			answerMu.Lock()
			if !answered {
				answered, answer = true, tag
			}
			if tag == answer {
				answerMu.Unlock()
				if established.Load() {
					d.repeatAck(ack) // a retransmitted 2xx: our ACK was lost
					return
				}
				select {
				case responses <- resp:
				default:
				}
				return
			}
			fa, again := forks[tag]
			if !again {
				if len(forks) >= maxForks {
					answerMu.Unlock()
					// No dialog is hung up for it, but it counted the call
					// busy (and made its record) at the TAS's entry again
					// as it passed: once the call has ended, nothing else
					// ends them (fork).
					if d.done() {
						local := tagOf(d.local)
						safe.Go(t.Log, "tas forked answer", func() { t.placedOver(d.callID, local, tag) })
					}
					return
				}
				fa = new(placedAck)
				forks[tag] = fa
			}
			answerMu.Unlock()
			if again {
				// A repeat of the other dialog's 2xx: its own ACK again,
				// once fork has made it.
				d.repeatAck(fa)
				return
			}
			safe.Go(t.Log, "tas forked answer", func() { t.fork(d, resp, fa) })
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
	// take takes a 2xx as the answer of the call: the dialog it made, and
	// its ACK.
	take := func(resp *sip.Message) {
		t.established(d, resp, ack)
		established.Store(true)
		d.sendAck(ack)
	}
	// hangUp ends the dialog of an answer taken that is no longer wanted,
	// and sends its BYE. The dialog ends here and now, so that the caller,
	// told the call was not answered, ends nothing more by ending it, and
	// its parties' counts and end hooks go as for any hang-up. One that
	// ended before the answer came ends again at the TAS's entry in the
	// call all the same (finish): its records there (placedOver) are now
	// those of the answer's dialog. The BYE then goes through the route
	// set the 2xx gave (hop), as a hang-up's does.
	hangUp := func() {
		bye := d.request(sip.MethodBye)
		d.end("tas")
		safe.Go(t.Log, "tas crossed answer", func() { d.bye(bye) })
	}
	// crossed hangs up a call answered as it was cancelled, its 2xx having
	// crossed the CANCEL (RFC 3261 §9.1). The 2xx is acknowledged as any
	// answer is.
	crossed := func(resp *sip.Message) {
		take(resp)
		hangUp()
	}
	// givenUp is why the call was given up: its caller's hang-up (ctx), or
	// the end of its dialog before its answer.
	givenUp := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errEndedEarly
	}
	cancelled := false
	for {
		select {
		case <-ctx.Done():
		case <-d.ended:
			// The dialog ended before the call was answered: by a BYE to
			// the TAS's Contact, which dialogFor takes by its user part
			// alone, or as the TAS shuts down. The call is cancelled as a
			// hang-up cancels it, and an answer that still comes is hung up
			// (crossed): nothing else would end it, nor the records the
			// TAS's entry in the call makes of it as it passes there.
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
			if code >= 300 {
				return code, nil
			}
			take(resp)
			if ctx.Err() != nil || d.done() {
				// The call was given up (its caller hung up, or its dialog
				// ended) as the answer came, or before: a provisional
				// response in the wait for the CANCEL's outcome brings the
				// loop back here, where a 2xx queued behind it may be taken
				// before ctx.Done() or d.ended. It is hung up as an answer
				// that crossed the CANCEL is.
				hangUp()
				return 487, givenUp()
			}
			return code, nil
		}
		// The caller hung up, or the dialog ended: the INVITE is cancelled.
		if !cancelled {
			cancelled = true
			ct.Cancel()
		}
		// Wait for the 487, or a 2xx that crossed the CANCEL.
		select {
		case resp := <-responses:
			if resp.StatusCode < 200 {
				continue
			}
			if resp.StatusCode/100 == 2 {
				crossed(resp)
			}
			return 487, givenUp()
		case <-failed:
			return 487, givenUp()
		case <-time.After(inviteCancelWait):
			// The call is reported cancelled without its final response,
			// which the transaction still passes on until it ends: a 2xx
			// then is hung up as one that came in time is. The transaction
			// ends with a final response or its failure, 64*T1 after the
			// CANCEL at the latest, which goes once a provisional response
			// has come, itself at most 64*T1 after the INVITE; the timer is
			// a bound only.
			wait := 128 * t.Node.E.TL.Timers().T1
			safe.Go(t.Log, "tas cancelled call", func() {
				late := time.NewTimer(wait)
				defer late.Stop()
				for {
					select {
					case resp := <-responses:
						if resp.StatusCode < 200 {
							continue
						}
						if resp.StatusCode/100 == 2 {
							crossed(resp)
						}
						return
					case <-failed:
						return
					case <-late.C:
						return
					}
				}
			})
			return 487, givenUp()
		}
	}
}

// placedAck is the ACK of the 2xx to the INVITE of a call the TAS makes
// (invite) in one of the dialogs the INVITE made: the call's, or another
// device's that answered it too (fork). The ACK is sent again for each
// repeat of its 2xx, as the answerer repeats it until an ACK reaches it:
// one send at a time, and the ACK's next hop is found once, for the first
// ACK sent, which every later one goes to.
type placedAck struct {
	msg atomic.Pointer[sip.Message] // the ACK, once its 2xx is taken (established)
	// mu is held while the ACK is sent. The goroutine that took the 2xx
	// waits for it (sendAck); a repeat of the 2xx that comes while it is
	// held gets no other send (repeatAck), as the answerer repeats it
	// anyway.
	mu  sync.Mutex
	hop *ackHop // where the ACK went first (mu)
}

// ackHop is where an ACK went first: the ACK it was found for, that ACK as
// sent (without its Via), and its destination and listener.
type ackHop struct {
	of, out *sip.Message
	dst     transport.Target
	sock    *transport.Listener
}

// sendAck sends the ACK of a 2xx to the INVITE of a call the TAS makes
// (invite), from the goroutine that took the 2xx, once any send of it
// under way (repeatAck) is over.
func (d *dialog) sendAck(a *placedAck) {
	if a.msg.Load() == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	d.sendAckLocked(a)
}

// repeatAck sends the ACK of a 2xx again for a repeat of the 2xx (the
// answerer has not had it). The repeat came on the transport reader that
// serves every peer of its listener, and the far end can send repeats as
// fast as it likes until the INVITE's transaction ends (Timer M): the ACK
// goes from a goroutine of its own, at most one per dialog at a time, and
// a repeat that comes while one is sending gets no other.
func (d *dialog) repeatAck(a *placedAck) {
	if a.msg.Load() == nil || !a.mu.TryLock() {
		return
	}
	safe.Go(d.t.Log, "tas 2xx repeat", func() {
		defer a.mu.Unlock()
		d.sendAckLocked(a)
	})
}

// sendAckLocked sends the ACK, a.mu held. Its hop is found for the first
// ACK sent, as a strict router's rewrite of the Request-URI and Route is,
// and it goes only into the IMS core (hop), as the call's other requests
// do; each ACK sent later goes where the first went, with no lookup.
func (d *dialog) sendAckLocked(a *placedAck) {
	ack := a.msg.Load()
	h := a.hop
	if h == nil || h.of != ack {
		out := ack.Clone()
		actx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		adst, err := d.hop(actx, out, proxy.Target{})
		cancel()
		if err != nil {
			return
		}
		asock := d.t.Node.Listener(adst.Proto, adst.Addr.Addr())
		if asock == nil {
			return
		}
		h = &ackHop{of: ack, out: out, dst: adst, sock: asock}
		a.hop = h
	}
	out := h.out.Clone()
	out.Prepend(sip.HdrVia, sip.FormatVia(h.dst.Proto, h.sock.Host(), h.sock.Port(), sip.NewBranch(), true))
	_, _ = d.t.Node.E.TM.Send(h.sock, out, h.dst)
}

// fork hangs up the dialog that a 2xx to the INVITE of a call the TAS
// makes (d's) creates when an earlier 2xx with another To tag answered
// the call, as a second device's answer to a forked INVITE does, as the
// call is answered or after it was cancelled (RFC 3261 §13.2.2.4): the
// 2xx is acknowledged in its own dialog (its To tag, Contact and route
// set), never with the call's ACK, and a BYE ends that dialog at once.
// ack keeps the ACK for the 2xx's repeats (repeatAck). The dialog is none
// of the call's: it is neither tracked nor counted, nor placed, so the call,
// the TAS's sessions and the call's busy record are left as they were (a
// BYE in another dialog of the call ends nothing at the TAS's entry
// either, OnRequest).
//
// A 2xx that comes once the call has ended, hung up or cancelled, counted
// the call busy again as it passed the TAS's entry (watchAnswer), and
// made the call's record there in its dialog when none was left, where
// the call's own BYE may have passed already: the TAS's side of the call
// is over, and so are they (placedOver), with the reservation of a rated
// call the entry answered in this dialog (its 2xx having passed there
// first).
func (t *TAS) fork(d *dialog, resp *sip.Message, ack *placedAck) {
	f := t.newDialog(d.kind)
	f.callID, f.local, f.contact, f.coreOnly = d.callID, d.local, d.contact, true
	if n, _, ok := resp.CSeq(); ok {
		f.cseq = n
	}
	t.established(f, resp, ack)
	f.sendAck(ack)
	if d.done() {
		t.placedOver(d.callID, tagOf(f.local), resp.ToTag())
	}
	f.bye(f.request(sip.MethodBye))
}

// established records the dialog a 2xx created (RFC 3261 §12.1.2), and
// the ACK of the 2xx in ack.
func (t *TAS) established(d *dialog, resp *sip.Message, ack *placedAck) {
	to := resp.Get(sip.HdrTo)
	d.mu.Lock() // as the end of a call the TAS makes reads it (placedOver)
	d.remote = to
	d.mu.Unlock()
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
	ack.msg.Store(m)
}
