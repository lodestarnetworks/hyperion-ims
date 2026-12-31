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
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// Explicit communication transfer (ECT, TS 24.629) done in the network:
// when a served user REFERs the other party of a call the TAS proxies, the
// TAS takes the call over, as the transferor's AS may. It moves the other
// party (the transferee) onto its media server with a re-INVITE in the
// transferor's name, calls the transfer target (or, for an attended
// transfer, takes over the consultation call the Replaces names), bridges
// the two and releases the transferor with BYE. This works whatever the
// transferee is: a handset, a desk phone, or a carrier trunk that does not
// support REFER.

// proxiedCall is an answered call the TAS proxies, captured so it can act
// in it later.
type proxiedCall struct {
	pd     *proxy.Dialog
	s      served
	caller bool       // the served user is the caller
	grant  *ratedCall // grant captured at answer, never selected by a later REFER
	// account is the number of the Home Voice account the served user is
	// (servedAccount), "" for an IMS subscriber.
	account string
	// peer is the other party as the network asserted it, and hidden
	// whether it withheld its number: malicious call identification
	// records them.
	peer   string
	hidden bool
	since  time.Time
	taken  atomic.Bool
	// held is the TAS's takeover of the call by a transfer (takeover.go),
	// set before taken.
	held atomic.Pointer[takeover]
}

// takenOver reports whether the TAS took the call over by a transfer that
// has not failed: the record is the takeover's until it ends (release).
func (c *proxiedCall) takenOver() bool {
	tk := c.held.Load()
	return c.taken.Load() && tk != nil && tk.state.Load() != takeoverDropped
}

// ofDialog reports whether a request in the call is in the dialog its
// record was made for, at the first 2xx through the TAS's entry
// (watchAnswer): the caller's tag and the callee's, either way round. A
// forked INVITE answered by two devices makes another dialog with the
// same Call-ID, which its caller hangs up at once (RFC 3261 §13.2.2.4).
// Without a record (nil), or one without the dialog, any request is.
func (c *proxiedCall) ofDialog(m *sip.Message) bool { return c.ofTags(m.FromTag(), m.ToTag()) }

// ofTags is ofDialog for a request with From tag from and To tag to.
func (c *proxiedCall) ofTags(from, to string) bool {
	if c == nil || c.pd == nil {
		return true
	}
	caller, callee := tagOf(c.pd.Caller.To), tagOf(c.pd.Callee.To)
	return from == caller && to == callee || from == callee && to == caller
}

// servedDialog matches the transferor's local and remote dialog tags.
// A consultation may have been set up in either direction.
func (c *proxiedCall) servedDialog(from, to string) bool {
	if c.pd == nil || from == "" || to == "" {
		return false
	}
	if !c.caller {
		from, to = to, from
	}
	return from == tagOf(c.pd.Caller.To) && to == tagOf(c.pd.Callee.To)
}

// consultation matches one answered call of the served user. A stale
// Replaces must not select another dialog that reused its Call-ID.
func (p *proxiedTable) consultation(key, replaces string) *proxiedCall {
	parts := sip.SplitParameters(replaces)
	var from, to string
	for _, param := range parts[1:] {
		name, value, _ := strings.Cut(param, "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "from-tag":
			if from != "" || strings.TrimSpace(value) == "" {
				return nil
			}
			from = strings.TrimSpace(value)
		case "to-tag":
			if to != "" || strings.TrimSpace(value) == "" {
				return nil
			}
			to = strings.TrimSpace(value)
		case "early-only":
			return nil
		}
	}
	var match *proxiedCall
	for _, c := range p.byCallID(parts[0]) {
		if c.s.key == key && c.servedDialog(from, to) {
			if match != nil {
				return nil
			}
			match = c
		}
	}
	return match
}

// servedAccount is the number of the SIP account of the accounts function
// (a Home Voice line) whose call an ISC request is, or "" for an IMS
// subscriber's, as the S-CSCF decided. On the originating side it serves
// an account only on the accounts function's word, the signed
// core.HdrAccount still on the request it hands the TAS, which must name
// the served user; a handset calls without it, as an IMS subscriber. On
// the terminating side it serves an account's number as that account,
// before any registration (accountTerminating).
func (t *TAS) servedAccount(m *sip.Message, s served) string {
	number := strings.TrimPrefix(s.key, "+")
	if !s.orig {
		return t.AccountNumber(number)
	}
	if acc := t.VerifyAccount(m); acc != "" && acc == number {
		return acc
	}
	return ""
}

// accountDialled is the Request-URI the accounts function would make of a
// transfer target a Home Voice phone names (accounts.coreURI). A phone
// writes the number it transfers to as it dials one, in its registrar's
// domain (sip:<dialled>@<accounts domain>), which the S-CSCF would route
// by that domain. As for the phone's own calls, a dial string in any
// domain, or any user at the accounts domain, becomes that number in the
// home domain with user=phone, read by the numbering plan, a UK number
// written without its '+' getting it first; any other target stays.
func (t *TAS) accountDialled(target string) string {
	u, err := sip.ParseURI(target)
	if err != nil || !u.IsSIP() {
		return target
	}
	cfg := t.Cfg()
	inDomain := strings.EqualFold(u.Host, cfg.Accounts.Domain)
	user, _, _ := strings.Cut(u.User, ";")
	switch {
	case u.UserIsPhone():
		if !u.HasParam("phone-context") && !strings.Contains(strings.ToLower(u.User), ";phone-context=") {
			user = sip.UKNumber(user)
		}
	case !u.HasParam("user") && !u.HasParam("phone-context") && (inDomain || cfg.IsHomeDomain(u.Host)):
		if n := sip.UKNumber(u.User); n != u.User {
			user = n
		}
	}
	if user == "" {
		return target
	}
	dial := true
	for _, c := range strings.ReplaceAll(user, "%23", "#") {
		if !(c >= '0' && c <= '9' || c == '*' || c == '#' || c == '+') {
			dial = false
			break
		}
	}
	if !dial && !inDomain {
		return target
	}
	return "sip:" + user + "@" + cfg.IMS.Domain + ";user=phone"
}

type proxiedTable struct {
	mu sync.Mutex
	m  map[string]*proxiedCall // Call-ID|hop
}

func (p *proxiedTable) put(key string, c *proxiedCall) {
	p.mu.Lock()
	if p.m == nil {
		p.m = map[string]*proxiedCall{}
	}
	p.m[key] = c
	p.mu.Unlock()
}

func (p *proxiedTable) get(key string) *proxiedCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[key]
}

// hopName has exactly two values. Only inspect this call's originating
// and terminating records, including when a Call-ID itself contains '|'.
func (p *proxiedTable) byCallID(callID string) []*proxiedCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []*proxiedCall
	for _, suffix := range []string{"|o", "|t"} {
		if c := p.m[callID+suffix]; c != nil {
			out = append(out, c)
		}
	}
	return out
}

// drop forgets a call's records on a BYE through the TAS, but for one the
// TAS took over (takenOver): the BYE that passes the TAS's other entry in
// the call is the party's own on its way to the TAS's dialog, or the
// TAS's own towards the party, and the record goes when the TAS's dialog
// ends (release).
func (p *proxiedTable) drop(callID string) {
	p.mu.Lock()
	for _, key := range []string{callID + "|o", callID + "|t"} {
		if c := p.m[key]; c != nil && !c.takenOver() {
			delete(p.m, key)
		}
	}
	p.mu.Unlock()
}

// dropDialog is drop for the records of the call in the dialog of tags a
// and b (ofTags) alone, as the end of a call the TAS makes has them go
// (placedOver).
func (p *proxiedTable) dropDialog(callID, a, b string) {
	p.mu.Lock()
	for _, key := range []string{callID + "|o", callID + "|t"} {
		if c := p.m[key]; c != nil && !c.takenOver() && c.ofTags(a, b) {
			delete(p.m, key)
		}
	}
	p.mu.Unlock()
}

// forget removes the record kept under key if it is still c.
func (p *proxiedTable) forget(key string, c *proxiedCall) {
	p.mu.Lock()
	if p.m[key] == c {
		delete(p.m, key)
	}
	p.mu.Unlock()
}

// sweep forgets the calls older than max. Its lock is released also
// after a panic, which housekeeping recovers from.
func (p *proxiedTable) sweep(now time.Time, max time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.m {
		if now.Sub(v.since) > max {
			delete(p.m, k)
		}
	}
}

// hopOf is the TAS hop (o: originating, t: terminating) a subsequent
// request came through, from our Record-Route parameter.
func hopOf(popped []sip.Addr) string {
	for _, p := range popped {
		if v, ok := p.URI.Param("tas"); ok {
			return v
		}
	}
	return ""
}

func tagOf(v string) string {
	if a, err := sip.ParseAddr(v); err == nil {
		return a.Tag()
	}
	return ""
}

// sideDialog makes a dialog the TAS can use to send requests to one party
// of a proxied call in the other party's name.
func (t *TAS) sideDialog(pd *proxy.Dialog, side *proxy.DialogSide, l string) *dialog {
	d := t.newDialog("leg")
	d.callID = pd.CallID
	d.local, d.remote, d.target = side.From, side.To, side.Target
	d.routes = append([]string(nil), side.Routes...)
	d.cseq = side.CSeq
	d.contact = "<" + l + ">"
	// Towards the callee the route set is the one the callee's 2xx gave
	// (RFC 3261 §12.1.2), which no node checked: the TAS's requests there
	// go only into the IMS core (ownHop). Towards the caller it is the one
	// the S-CSCF's request gave, its own entry first.
	d.coreOnly = side == &pd.Callee
	return d
}

// reinvite sends a re-INVITE with an SDP offer in a dialog and ACKs the
// answer; it returns the answer.
func (t *TAS) reinvite(ctx context.Context, d *dialog, offer []byte) ([]byte, error) {
	m := d.request(sip.MethodInvite)
	if tk := d.held.Load(); tk != nil && tk.rated != nil {
		// The re-INVITE originates here, so it never passes ratedDialog.
		// A later credit BYE must use a higher sequence number.
		tk.rated.Seen(m, m)
		if tk.left() {
			return nil, context.Canceled
		}
	}
	m.SetBody("application/sdp", offer)
	dst, err := d.hop(ctx, m, proxy.Target{})
	if err != nil {
		return nil, err
	}
	sock := t.Node.Listener(dst.Proto, dst.Addr.Addr())
	if sock == nil {
		return nil, errNoRoute
	}
	branch := sip.NewBranch()
	m.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, true))
	final := make(chan *sip.Message, 4)
	failed := make(chan error, 1)
	if _, err := t.Node.E.TL.Send(m, branch, sock, dst, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, resp *sip.Message) {
			if resp.StatusCode >= 200 {
				select {
				case final <- resp:
				default:
				}
			}
		},
		Failure: func(_ *txn.ClientTx, err error) {
			select {
			case failed <- err:
			default:
			}
		},
	}); err != nil {
		return nil, err
	}
	select {
	case resp := <-final:
		if resp.StatusCode/100 != 2 {
			return nil, errors.New("re-INVITE refused: " + resp.Reason)
		}
		if a, err := sip.ParseAddr(resp.First(sip.HdrContact)); err == nil {
			d.target = a.URI.String()
		}
		n, _, _ := resp.CSeq()
		ack := proxy.NewRequest(sip.MethodAck, d.target, d.local, d.remote, d.callID, int(n))
		for _, r := range d.routes {
			ack.Add(sip.HdrRoute, r)
		}
		if adst, err := d.hop(ctx, ack, proxy.Target{}); err == nil {
			if asock := t.Node.Listener(adst.Proto, adst.Addr.Addr()); asock != nil {
				ack.Prepend(sip.HdrVia, sip.FormatVia(adst.Proto, asock.Host(), asock.Port(), sip.NewBranch(), true))
				_, _ = t.Node.E.TM.Send(asock, ack, adst)
			}
		}
		return resp.Body, nil
	case err := <-failed:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (d *dialog) notifyRefer(status string, final bool) {
	n := d.request(sip.MethodNotify)
	n.Add(sip.HdrEvent, "refer")
	if final {
		n.Add(sip.HdrSubscriptionState, "terminated;reason=noresource")
	} else {
		n.Add(sip.HdrSubscriptionState, "active;expires=60")
	}
	n.SetBody("message/sipfrag;version=2.0", []byte(status+"\r\n"))
	_, _ = d.send(n, 8*time.Second)
}

// transfer carries out a REFER from the served user of a proxied call. It
// returns false when the TAS should not handle it (the REFER is relayed).
func (t *TAS) transfer(r *proxy.Request, pc *proxiedCall) bool {
	if t.Cfg().TAS.Transfer != "network" {
		return false
	}
	callerTag, calleeTag := tagOf(pc.pd.Caller.To), tagOf(pc.pd.Callee.To)
	fromCaller := r.In.FromTag() == callerTag
	if fromCaller != pc.caller {
		// From the other party by its tags (its very tag), but sent, on
		// the word of the function that took it from the device, by the
		// served user's own phone or handset: a transfer of the other
		// party's call in its name. It is refused here, where the proof
		// still is: the other party's entry, which the REFER would reach
		// next, would see it without one (taken off in OnRequest), as a
		// REFER from a party whose P-CSCF gives none. A call the TAS has
		// taken over is the takeover's to answer, as before.
		other := calleeTag
		if !pc.caller {
			other = callerTag
		}
		if r.In.FromTag() == other && !pc.takenOver() && t.servedProof(r.In, pc) {
			t.refuseTransfer(r, pc, transferProofOther)
			return true
		}
		return false // from the other party: its own AS deals with it
	}
	if !pc.pd.Claim() {
		return false
	}
	// The tags say only what the sender wrote: the served user's transfer
	// is carried out only on the word of the function that saw the served
	// user's own phone or handset send the REFER (transferProof).
	if why := t.transferProof(r.In, r.Out.Values(sip.HdrRoute), pc); why != "" {
		pc.pd.Unclaim()
		t.refuseTransfer(r, pc, why)
		return true
	}
	if !pc.servedDialog(r.In.FromTag(), r.In.ToTag()) {
		pc.pd.Unclaim()
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return true
	}
	target, hdrs, _, err := parseReferTo(r.In.Get(sip.HdrReferTo))
	if err != nil {
		pc.pd.Unclaim()
		r.Reply(400, "Bad Refer-To", nil)
		return true
	}
	if pc.account != "" {
		target = t.accountDialled(target)
	}
	replaces := hdrs["replaces"]
	if why := t.outgoingBarred(t.servicesOf(pc.s).Barring, target, Dialled(target)); why != "" {
		pc.pd.Unclaim()
		r.Reply(603, "Decline (transfer target barred: "+why+")", nil)
		return true
	}
	l := r.ST.Listener()
	// The transferor's side of the call, and the transferee's.
	aSide, bSide := &pc.pd.Caller, &pc.pd.Callee
	if !pc.caller {
		aSide, bSide = &pc.pd.Callee, &pc.pd.Caller
	}
	da := t.sideDialog(pc.pd, aSide, l.URI("", false))
	db := t.sideDialog(pc.pd, bSide, "")
	db.contact = "<" + l.URI(db.id, false) + ">"
	// The transferee is moved, and the transferor told and released, by
	// requests of the TAS's own, which towards the callee go only into the
	// IMS core (ownHop). A transfer they cannot carry out is refused before
	// it is accepted (RFC 3515 §2.4.2) and the target called, as a request
	// the TAS would relay outside the core is (inDialogHop).
	callee := db
	if !pc.caller {
		callee = da
	}
	if err := callee.checkHop(r.Ctx); errors.Is(err, errNotCore) {
		pc.pd.Unclaim()
		r.Reply(403, "Forbidden", nil)
		return true
	}
	tk := newTakeover(db, hopName(pc.s), da.routes)
	if !pc.bindGrant(tk) {
		pc.pd.Unclaim()
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return true
	}
	resp := r.Response(202, "Accepted")
	r.Send(resp)
	// The transferee's requests in the call, by its tag and from its side
	// (towards the transferor's, da's route set), are the TAS's dialog's
	// from now on (takeover.go).
	pc.held.Store(tk)
	pc.taken.Store(true)
	t.Emit("tas.transfer", "tas", pc.s.key, "Transfer to "+target, nil)
	safe.Go(t.Log, "tas transfer run", func() { t.runTransfer(pc, tk, da, db, target, replaces) })
	return true
}

// Why the TAS refuses a REFER as the served user's transfer
// (transferProof), the result label of its count.
const (
	transferRated              = "account_rated"       // the account's forwarding is blocked
	transferUnproven           = "account_unproven"    // no proof the account's phone sent it
	transferSubscriberUnproven = "subscriber_unproven" // no proof the subscriber's handset sent it
	// transferProofOther: a proof that another phone or handset than the
	// party the REFER's tags give sent it (servedProof, subscriberTransfer).
	transferProofOther = "proof_other_identity"
)

// accountTransfer says why a REFER the tags give as the served user's is
// not carried out as the transfer of the Home Voice account the call
// serves, or returns "". It needs the accounts function's proof that the
// account's own phone sent the REFER in this dialog
// (core.Env.VerifyTransfer): the far end, or anyone who can write SIP
// into the call, can send a REFER with the account's tag as its From tag,
// as the tags are the sender's to write and no node checks which side of
// the dialog a tag is (RFC 3261 §12.2), but it cannot make the proof. A
// phone registered at a node of the cluster that runs an older version,
// which gives no proof, is refused too (403), as its transfers were
// before the TAS signed the call to the target for the account (the
// S-CSCF refused that call, 403). The proof is checked first, so that a
// REFER the account did not send is refused alike for every account and
// tells its sender nothing of the account. A transfer is a new call in
// the account's name, so the account's own is refused when its rated
// calls may not be forwarded (accounts.block_rated_forwarding, as
// core.RatedForwardingBlocked says of the account now), whatever the
// call's own record says.
func (t *TAS) accountTransfer(m *sip.Message, account string) string {
	switch {
	case t.VerifyTransfer(m) != account:
		return transferUnproven
	case t.RatedForwardingBlocked(account):
		return transferRated
	}
	return ""
}

// refuseTransfer answers a REFER the TAS does not carry out as the served
// user's transfer (transferProof) with 403 before anything is called,
// counts it and logs it at a limited rate.
func (t *TAS) refuseTransfer(r *proxy.Request, pc *proxiedCall, why string) {
	if t.M != nil {
		t.M.Sessions.With("tas", "transfer", why).Inc()
	}
	if refused, ok := t.transferLog.skip(time.Now()); ok {
		src := ""
		if r.In.Recv != nil {
			src = r.In.Recv.Src.String()
		}
		switch why {
		case transferRated:
			t.Log.Warn("TAS refused a transfer for a Home Voice account whose rated calls may not be forwarded",
				"account", pc.account, "call_id", r.In.CallID(), "src", src, "refused", refused)
		case transferUnproven:
			t.Log.Warn("TAS refused a transfer for a Home Voice account: the accounts function did not vouch that the account's own phone sent the REFER",
				"account", pc.account, "call_id", r.In.CallID(), "src", src, "refused", refused)
		case transferProofOther:
			// The call alone: no identity, of the party or of the one the
			// proof names (the count's label says why).
			t.Log.Warn("TAS refused a transfer whose proof names another phone or handset than the party its tags give: a device sent it in another party's name",
				"call_id", r.In.CallID(), "refused", refused)
		default:
			t.Log.Warn("TAS refused a subscriber's transfer: no P-CSCF vouched that the subscriber's own handset sent the REFER",
				"served", pc.s.key, "call_id", r.In.CallID(), "src", src, "refused", refused)
		}
	}
	phrase := "Forbidden"
	if why == transferRated {
		phrase = core.ForwardingUnavailable
	}
	r.Reply(403, phrase, nil)
}

func (t *TAS) servicesOf(s served) Services {
	svc, _ := t.Services(s.key)
	return svc
}

// runTransfer carries out a transfer the TAS accepted (transfer): it calls
// the target, or takes the consultation call over, moves the transferee
// onto its media, bridges the two, then tells the transferor and releases
// it. tk is the TAS's takeover of the call (takeover.go): the transferee's
// requests in the call are the TAS's to answer from the start, and its
// BYE before the bridge ends the transfer.
func (t *TAS) runTransfer(pc *proxiedCall, tk *takeover, da, db *dialog, target, replaces string) {
	// What the transfer has set up, for the clean-up after a panic.
	var (
		epB, epC *mrf.Endpoint // the transferee's and the target's ends of the bridge
		dc       *dialog       // the target's call, ours from now on
		cons     *consulting   // an attended transfer's consultation call, until its transferor's side is being hung up
	)
	// The transfer runs on a goroutine of its own and acts on what the
	// parties send. A panic ends only this transfer and the associated call
	// and leaves no partially transferred call behind.
	defer safe.Handle(t.Log, "tas transfer", func(any) { t.transferPanicked(pc, tk, da, db, dc, cons, epB, epC) })
	tk.at("accepted")
	da.notifyRefer("SIP/2.0 100 Trying", false)
	srv := t.Media()
	// abandon ends the transfer once the transferee has hung up
	// (takenRequest): the call is over, and the transferor is told and
	// released, as the transferee's BYE would have released it.
	abandon := func() {
		da.notifyRefer("SIP/2.0 487 Request Terminated", true)
		da.hangup("")
		t.release(pc, tk)
	}
	fail := func(status string) {
		if !tk.state.CompareAndSwap(takeoverPending, takeoverDropped) {
			abandon()
			return
		}
		da.notifyRefer(status, true)
		pc.taken.Store(false)
		pc.pd.Unclaim()
	}
	if srv == nil {
		fail("SIP/2.0 503 Service Unavailable")
		return
	}
	var err1, err2 error
	epB, err1 = srv.NewEndpoint()
	epC, err2 = srv.NewEndpoint()
	if err1 != nil || err2 != nil {
		// The endpoint made, if one was, is not kept.
		for _, ep := range []*mrf.Endpoint{epB, epC} {
			if ep != nil {
				ep.Close()
			}
		}
		fail("SIP/2.0 503 Service Unavailable")
		return
	}
	tk.at("endpoints")
	if tk.left() {
		epB.Close()
		epC.Close()
		abandon()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if replaces != "" {
		// Attended transfer: the consultation call is one we proxy too.
		consult := t.proxied.consultation(pc.s.key, replaces)
		if consult == nil || !consult.pd.Claim() {
			epB.Close()
			epC.Close()
			fail("SIP/2.0 481 Call Does Not Exist")
			return
		}
		cSide, aSide2 := &consult.pd.Callee, &consult.pd.Caller
		if !consult.caller {
			cSide, aSide2 = &consult.pd.Caller, &consult.pd.Callee
		}
		cons = &consulting{pc: consult, side: aSide2}
		dc = t.sideDialog(consult.pd, cSide, "")
		dc.contact = "<" + t.Node.DefaultListener().URI(dc.id, false) + ">"
		dc.ep = epC
		tkC := newTakeover(dc, hopName(consult.s), aSide2.Routes)
		if !consult.bindGrant(tkC) {
			dc.end("tas")
			epB.Close()
			cons = nil
			consult.pd.Unclaim()
			fail("SIP/2.0 481 Call Does Not Exist")
			return
		}
		cons.tk = tkC
		t.track(dc)
		tk.at("consultation")
		cons.sent = true
		cctx, ccancel := tkC.untilGone(ctx)
		ans, err := t.reinvite(cctx, dc, epC.Offer())
		ccancel()
		if err == nil {
			err = epC.Accept(ans)
		}
		if err != nil {
			if !tkC.state.CompareAndSwap(takeoverPending, takeoverDropped) {
				t.release(consult, tkC)
			}
			dc.end("tas")
			epB.Close()
			cons = nil
			consult.pd.Unclaim()
			if errors.Is(err, errNotCore) {
				// Nothing was sent: the consultation call's route towards
				// the target leads outside the IMS core (ownHop).
				fail("SIP/2.0 403 Forbidden")
				return
			}
			fail("SIP/2.0 488 Not Acceptable Here")
			return
		}
		// The target is on the TAS's media: its requests in the
		// consultation call, from its side (towards the transferor's),
		// are the TAS's dialog's from now on, as the transferee's are in
		// the call transferred.
		tk.at("consultation answered")
		dc.whenEnded(func(string) { t.release(consult, tkC) })
		consult.held.Store(tkC)
		consult.taken.Store(true)
		if !tkC.state.CompareAndSwap(takeoverPending, takeoverReady) {
			dc.end("tas")
			epB.Close()
			cons = nil
			fail("SIP/2.0 481 Call Does Not Exist")
			return
		}
		tk.at("consultation taken")
		da2 := t.sideDialog(consult.pd, aSide2, t.Node.DefaultListener().URI("", false))
		safe.Go(t.Log, "tas transfer: consultation call release", func() { da2.hangup("") })
		// The transferor's side is being hung up, and the end of dc, the
		// TAS's dialog with the target, releases the call's record.
		cons = nil
	} else {
		dc = t.newDialog("leg")
		dc.ep = epC
		from := tagless(pc.pd.Caller.From)
		if !pc.caller {
			from = tagless(pc.pd.Callee.From)
		}
		extra := []sip.Header{{Name: sip.HdrReferredBy, Value: "<" + pc.s.uri + ">"}}
		if pc.account != "" {
			// The transferor is a Home Voice account: the S-CSCF takes an
			// originating request for one only with the network's word for
			// it, core.HdrAccount signed over the account and the request's
			// Call-ID, as the accounts function gives its phones' calls
			// (without it the account is no registered user, 403). It is
			// given for the served user of the call the REFER came in,
			// never for a number the REFER names, so the account's own
			// originating services, barring and charging apply to the call
			// to the target, as to a call its phone makes.
			dc.callID = sip.NewCallID(t.Node.DefaultListener().Host())
			extra = append(extra, sip.Header{Name: core.HdrAccount, Value: t.SignAccount(pc.account, dc.callID)})
		}
		// The transferee hanging up cancels the call to the target.
		ictx, icancel := tk.untilGone(ctx)
		code, _ := t.invite(ictx, dc, from, t.targetURI(target), pc.s.uri, epC.Offer(), nil, extra...)
		icancel()
		if code/100 != 2 {
			// A target that answered as the call was cancelled has been
			// hung up by invite, which ended the dialog: this ends nothing
			// more.
			dc.end("tas")
			epB.Close()
			fail("SIP/2.0 " + itoa(code) + " " + sip.ReasonPhrase(code))
			return
		}
		if err := epC.Accept(dc.answer); err != nil {
			dc.hangup("")
			epB.Close()
			fail("SIP/2.0 488 Not Acceptable Here")
			return
		}
	}
	if tk.left() {
		dc.hangup("")
		epB.Close()
		abandon()
		return
	}
	// Move the transferee onto our media.
	db.ep = epB
	t.track(db)
	rctx, rcancel := tk.untilGone(ctx)
	ans, err := t.reinvite(rctx, db, epB.Offer())
	rcancel()
	if err == nil {
		err = epB.Accept(ans)
	}
	if err != nil {
		db.end("tas")
		dc.hangup("")
		fail("SIP/2.0 500 Transfer Failed")
		return
	}
	unbridge := mrf.Bridge(epB, epC)
	// The call's records go as soon as the TAS's dialog with the
	// transferee ends, before the call to the target is ended.
	db.whenEnded(func(string) { t.release(pc, tk) })
	endPeer := func(peer *dialog) {
		unbridge()
		// Close starts a separate hang-up on every scheduled dialog.
		if !peer.shutdownHangup.Load() {
			peer.hangup("")
		}
	}
	db.whenEnded(func(string) { endPeer(dc) })
	dc.whenEnded(func(string) { endPeer(db) })
	if !tk.state.CompareAndSwap(takeoverPending, takeoverReady) {
		// The transferee hung up as it was moved, its BYE answered
		// (takenRequest): the TAS's dialog ends without one, and with it
		// the call to the target.
		db.end("remote")
		abandon()
		return
	}
	if dc.done() {
		// The target hung up as the transferee was moved.
		db.hangup("")
	}
	da.notifyRefer("SIP/2.0 200 OK", true)
	da.hangup("")
	t.Emit("tas.transfer", "tas", pc.s.key, "Transfer to "+target+" completed", nil)
}

func tagless(v string) string {
	if a, err := sip.ParseAddr(v); err == nil {
		a.Params = sip.DelParam(a.Params, "tag")
		return a.String()
	}
	return v
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
