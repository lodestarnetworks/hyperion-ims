package tas

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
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
	caller bool // the served user is the caller
	// peer is the other party as the network asserted it, and hidden
	// whether it withheld its number: malicious call identification
	// records them.
	peer   string
	hidden bool
	since  time.Time
	taken  atomic.Bool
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

func (p *proxiedTable) drop(callID string) {
	p.mu.Lock()
	delete(p.m, callID+"|o")
	delete(p.m, callID+"|t")
	p.mu.Unlock()
}

func (p *proxiedTable) sweep(now time.Time, max time.Duration) {
	p.mu.Lock()
	for k, v := range p.m {
		if now.Sub(v.since) > max {
			delete(p.m, k)
		}
	}
	p.mu.Unlock()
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
	return d
}

// reinvite sends a re-INVITE with an SDP offer in a dialog and ACKs the
// answer; it returns the answer.
func (t *TAS) reinvite(ctx context.Context, d *dialog, offer []byte) ([]byte, error) {
	m := d.request(sip.MethodInvite)
	m.SetBody("application/sdp", offer)
	dst, err := t.Node.NextHop(ctx, m)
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
		if adst, err := t.Node.NextHop(ctx, ack); err == nil {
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
	if t.Cfg().TAS.Transfer != "network" || !pc.pd.Claim() {
		return false
	}
	callerTag := tagOf(pc.pd.Caller.To)
	fromCaller := r.In.FromTag() == callerTag
	if fromCaller != pc.caller {
		pc.pd.Unclaim()
		return false // from the other party: its own AS deals with it
	}
	target, hdrs, _, err := parseReferTo(r.In.Get(sip.HdrReferTo))
	if err != nil {
		pc.pd.Unclaim()
		r.Reply(400, "Bad Refer-To", nil)
		return true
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
	resp := r.Response(202, "Accepted")
	r.Send(resp)
	pc.taken.Store(true)
	t.Emit("tas.transfer", "tas", pc.s.key, "Transfer to "+target, nil)
	go t.runTransfer(pc, da, db, target, replaces)
	return true
}

func (t *TAS) servicesOf(s served) Services {
	svc, _ := t.Services(s.key)
	return svc
}

func (t *TAS) runTransfer(pc *proxiedCall, da, db *dialog, target, replaces string) {
	da.notifyRefer("SIP/2.0 100 Trying", false)
	srv := t.Media()
	fail := func(status string) {
		da.notifyRefer(status, true)
		pc.taken.Store(false)
		pc.pd.Unclaim()
	}
	if srv == nil {
		fail("SIP/2.0 503 Service Unavailable")
		return
	}
	epB, err1 := srv.NewEndpoint()
	epC, err2 := srv.NewEndpoint()
	if err1 != nil || err2 != nil {
		fail("SIP/2.0 503 Service Unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var dc *dialog // the target's call, ours from now on
	if replaces != "" {
		// Attended transfer: the consultation call is one we proxy too.
		callID, _, _ := strings.Cut(replaces, ";")
		var consult *proxiedCall
		for _, x := range t.proxied.byCallID(callID) {
			if x.s.key == pc.s.key {
				consult = x
			}
		}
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
		dc = t.sideDialog(consult.pd, cSide, "")
		dc.contact = "<" + t.Node.DefaultListener().URI(dc.id, false) + ">"
		dc.ep = epC
		t.track(dc)
		ans, err := t.reinvite(ctx, dc, epC.Offer())
		if err == nil {
			err = epC.Accept(ans)
		}
		if err != nil {
			dc.end("tas")
			epB.Close()
			fail("SIP/2.0 488 Not Acceptable Here")
			return
		}
		consult.taken.Store(true)
		da2 := t.sideDialog(consult.pd, aSide2, t.Node.DefaultListener().URI("", false))
		go da2.hangup("")
	} else {
		dc = t.newDialog("leg")
		dc.ep = epC
		from := tagless(pc.pd.Caller.From)
		if !pc.caller {
			from = tagless(pc.pd.Callee.From)
		}
		code, _ := t.invite(ctx, dc, from, t.targetURI(target), pc.s.uri, epC.Offer(), nil,
			sip.Header{Name: sip.HdrReferredBy, Value: "<" + pc.s.uri + ">"})
		if code/100 != 2 {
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
	// Move the transferee onto our media.
	db.ep = epB
	t.track(db)
	ans, err := t.reinvite(ctx, db, epB.Offer())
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
	db.whenEnded(func(string) { unbridge(); dc.hangup("") })
	dc.whenEnded(func(string) { unbridge(); db.hangup("") })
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
