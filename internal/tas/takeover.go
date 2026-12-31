package tas

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A network transfer (transfer, runTransfer) takes over a call the TAS
// proxies: the TAS becomes the peer of the party left in the call, with a
// dialog of its own (a side dialog of the call with the TAS's Contact),
// and moves the party onto its media. The party goes on sending its
// requests in the call along its route set, which no request in the
// dialog changes (RFC 3261 §12.2): through every node between it and the
// TAS's entry for the transferor's side of the call, where the call's
// record names the TAS's dialog. Their Request-URI is that dialog's
// Contact when the party took the TAS's re-INVITE as a target refresh
// (§12.2.2), as a compliant phone does, or the transferor's when it did
// not. At that entry the TAS answers them itself (takenRequest): the
// party's BYE ends the TAS's dialog and with it the call to the target,
// and a session refresh (RFC 4028) is answered from the TAS's media. The
// transferor's late requests still end there (OnRequest). At the TAS's
// other entries in the call, the party's own services, the party's
// requests pass on as any request in the call does, so that every node on
// the way sees them, the S-CSCF's legs and their charging among them.
//
// A request is the party's only when it comes from the party's side of the
// call (fromParty), not by its tags alone: the sender writes them, and the
// transferor, released from the call, still knows them and still reaches
// the TAS's entry along its own route set. Past that entry the party's
// requests go on towards the transferor, by the route set the TAS took
// over, and the transferor's go on towards the party, by the route set of
// the TAS's dialog: a route set no request in the dialog changes (RFC 3261
// §12.2), which the P-CSCF holds a handset to (it signs the handset's) and
// the accounts function writes from its own record for a desk phone. The
// transferor's requests with the party's tags so end at the TAS's entry as
// its other late requests do (OnRequest). A handset behind a P-CSCF that
// does not check the route set it writes, as an older node's does not, can
// write the party's route as well: there the tags alone tell, as they did
// before.
//
// No node holds a carrier to its route set. Through a trunk that does not
// hide the topology (topology_hiding off, the default) the carrier is
// shown the call's whole route set, and writes all of it back in its
// requests, the entries past the TAS's included, as its stack writes them
// (only through one that does is the carrier shown the S-CSCF's entry
// alone, the S-CSCF restoring the rest as it was). routeKey evens out the
// case, the order of parameters and the default port, and nothing else: a
// carrier that writes an entry another way (lr=on for lr, say) has its
// transferee's requests taken for the transferor's, which end at the
// TAS's entry (a BYE answered there, the call to the target left up, a
// refresh refused 481). A request or ACK with the party's tags that is so
// not taken is counted
// (ims_sessions_total{function="tas",leg="transfer",result="party_tags_other_side"})
// and logged at a limited rate (otherSide).

// The states of a takeover.
const (
	takeoverPending int32 = iota // the transfer is being carried out
	takeoverReady                // the party is moved and bridged
	takeoverGone                 // the party hung up before that
	takeoverDropped              // the transfer failed: the call is proxied again
)

// takeover is a call the TAS took over to carry out a transfer: its own
// dialog with the party left in the call (the transferee; in the
// consultation call of an attended transfer, the target), the tags the
// party's requests carry and the route they go on by.
type takeover struct {
	d     *dialog
	rated *proxy.Dialog // original rating path for re-INVITE sequence tracking
	hop   string        // the TAS's entry in the call whose record it is (o, t)
	party string        // the party's tag
	own   string        // the tag of the side the TAS took over (the transferor's)
	// onward is the route the party's requests have left past the TAS's
	// entry, the route set towards the side the TAS took over; back is
	// the one towards the party (d's), the other side's requests'. Both
	// are written as routeKey writes them.
	onward, back string
	state        atomic.Int32
	gone         chan struct{} // closed when the party hangs up while pending
	// hook, set by a test only, runs at the steps of runTransfer it is
	// given (at); nil in production.
	hook func(step string)
}

// newTakeover is the takeover of a call by the TAS's side dialog d in it,
// at the TAS's entry hop; onward is the route set from that entry towards
// the side the TAS took over (proxy.DialogSide.Routes).
func newTakeover(d *dialog, hop string, onward []string) *takeover {
	tk := &takeover{d: d, hop: hop, party: tagOf(d.remote), own: tagOf(d.local), onward: routeKey(onward), back: routeKey(d.routes),
		gone: make(chan struct{})}
	d.held.Store(tk)
	return tk
}

// at runs the test hook at a step of runTransfer.
func (tk *takeover) at(step string) {
	if tk.hook != nil {
		tk.hook(step)
	}
}

// left reports whether the party hung up before it was bridged.
func (tk *takeover) left() bool {
	select {
	case <-tk.gone:
		return true
	default:
		return false
	}
}

// untilGone is ctx, done as well when the party hangs up before it is
// bridged.
func (tk *takeover) untilGone(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	var log *slog.Logger
	if tk.d != nil && tk.d.t != nil && tk.d.t.Env != nil {
		log = tk.d.t.Log
	}
	safe.Go(log, "tas transfer: party watch", func() {
		select {
		case <-tk.gone:
			cancel()
		case <-ctx.Done():
		}
	})
	return ctx, cancel
}

// of reports whether a request or ACK is the party's in the call: the
// call's Call-ID, the party's tag in From and the TAS's in To (RFC 3261
// §12.2.2).
func (tk *takeover) of(m *sip.Message) bool {
	return tk.party != "" && tk.own != "" && m.CallID() == tk.d.callID && m.FromTag() == tk.party && m.ToTag() == tk.own
}

// fromParty reports whether a request or ACK at the TAS's entry, its own
// Route entries taken off, comes from the party's side of the call: the
// route it has left leads on to the side the TAS took over, as the
// party's route set does past the entry. One that leads back to the party,
// as the transferor's does whatever tags it writes, or anywhere else, is
// not the party's. Nor is any when the two sides' route sets cannot be
// told apart.
func (tk *takeover) fromParty(m *sip.Message) bool {
	return tk.onward != "" && tk.onward != tk.back && routeKey(m.Values(sip.HdrRoute)) == tk.onward
}

// routeKey writes a route set (Route values, next hop first) for
// comparison, each entry as the P-CSCF writes it to check the route set a
// handset sends against the one it signed (canonRoute there): the URI
// with its host and parameters in lower case, its parameters sorted and
// its port written out. A phone that rewrites the case or the order of an
// entry's parameters, or writes out the default port, still has the same
// route, as it has at the P-CSCF.
func routeKey(routes []string) string {
	var b strings.Builder
	for _, v := range routes {
		a, err := sip.ParseAddr(v)
		if err != nil {
			b.WriteString("!" + strings.TrimSpace(v))
			b.WriteByte(0)
			continue
		}
		u := a.URI
		var params []string
		for _, p := range strings.Split(u.Params, ";") {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				params = append(params, p)
			}
		}
		slices.Sort(params)
		b.WriteString(u.Scheme + ":" + u.User + "@" + strings.ToLower(u.HostAddr()) + ":" + strconv.Itoa(u.PortOrDefault()) +
			";" + strings.Join(params, ";") + "?" + u.Headers)
		b.WriteByte(0)
	}
	return b.String()
}

// ready reports whether the party is moved and bridged, its requests the
// TAS's dialog's to answer.
func (tk *takeover) ready() bool { return tk.state.Load() == takeoverReady }

// takeoverOf finds the takeover a request or ACK in a dialog belongs to:
// the party's own, by its tags and from the party's side (fromParty), in
// a call the TAS took over at the entry it came through (popped),
// whatever its Request-URI. pc is the call's record at that entry. A
// record no longer kept (the sweep) leaves the Request-URI, the TAS
// dialog's Contact when the party took the TAS's re-INVITE as a target
// refresh, taken only at the takeover's own entry. nil for any other
// request, the transferor's included, whatever tags it carries.
func (t *TAS) takeoverOf(m *sip.Message, popped []sip.Addr, pc *proxiedCall) *takeover {
	tk := t.heldAt(m, popped, pc)
	if tk == nil || !tk.of(m) || !tk.fromParty(m) {
		return nil
	}
	return tk
}

// heldAt is the takeover of the call a request or ACK in a dialog is in,
// at the TAS's entry it came through (popped): by the call's record there
// (pc), or, when that is no longer kept, by the TAS's dialog its
// Request-URI names. nil when the TAS took over no such call.
func (t *TAS) heldAt(m *sip.Message, popped []sip.Addr, pc *proxiedCall) *takeover {
	if pc != nil {
		return pc.held.Load()
	}
	if d := t.dialogNamed(m); d != nil {
		if tk := d.held.Load(); tk != nil && tk.hop == hopOf(popped) {
			return tk
		}
	}
	return nil
}

// otherSide counts, and logs at a limited rate, a request or ACK that
// takeoverOf did not take although it has the party's tags: it came by
// another route than the party's (fromParty). It is the transferor's,
// written with the party's tags, or the party's own from a stack that
// writes the call's route set back in another form than it was given (a
// carrier's): either way it is handled as the transferor's late request,
// and a carrier whose transferees fall back so shows up. The log line
// says which call and entry only, nothing of the route.
func (t *TAS) otherSide(m *sip.Message, popped []sip.Addr, pc *proxiedCall) {
	if t.Env == nil {
		return
	}
	tk := t.heldAt(m, popped, pc)
	if tk == nil || !tk.of(m) || tk.fromParty(m) {
		return
	}
	if t.M != nil {
		t.M.Sessions.With("tas", "transfer", "party_tags_other_side").Inc()
	}
	if _, ok := t.partyRouteLog.skip(time.Now()); ok && t.Log != nil {
		t.Log.Warn("TAS took a request with the tags of the party left in a transferred call for the transferor's: it came by another route than the party's",
			"call_id", m.CallID(), "hop", tk.hop)
	}
}

// takenRequest answers the party's request in a call the TAS took over
// (takeoverOf), and reports whether it did. Once the party is bridged,
// the TAS's own dialog with it answers: a BYE ends it, and with it the
// call to the target; a re-INVITE or UPDATE is answered from its media.
// While the transfer is being carried out, the party's BYE is answered
// and ends the transfer (runTransfer: the call to the target is cancelled
// or ended, the transferor released). Any other request is answered 491,
// as the TAS is about to change the session itself (RFC 3261 §14.2, RFC
// 3311 §5.2): the party tries again a little later (RFC 3261 §14.1), and
// the failure is the request's alone, the session goes on (RFC 5057
// §4.1), where a 481 would end it. The party's requests are never relayed
// past the TAS, nor answered 200 with nothing ended. When the transfer
// failed meanwhile, the call is proxied again: false.
func (t *TAS) takenRequest(r *proxy.Request, tk *takeover) bool {
	for {
		switch tk.state.Load() {
		case takeoverReady:
			t.uaRequest(r, tk.d)
			return true
		case takeoverPending:
			if r.In.Method != sip.MethodBye {
				r.Reply(491, "Request Pending", nil)
				return true
			}
			if tk.state.CompareAndSwap(takeoverPending, takeoverGone) {
				close(tk.gone)
				r.Reply(200, "OK", nil)
				return true
			}
		case takeoverGone:
			r.Reply(481, "Call/Transaction Does Not Exist", nil)
			return true
		default:
			return false
		}
	}
}

// release forgets a call the TAS took over once its own dialog in it has
// ended, as a BYE through the TAS forgets a call it proxies (OnRequest):
// the call's record at the TAS's entry, its parties counted busy, its
// rated call settled (one the rating helper revoked by its revocation)
// and its advice of charge ended.
func (t *TAS) release(pc *proxiedCall, tk *takeover) {
	callID := tk.d.callID
	t.proxied.forget(callID+"|"+tk.hop, pc)
	t.busy.end(callID)
	if v, ok := t.rating.m.Load(callID); ok {
		rc := v.(*ratedCall)
		rc.mu.Lock()
		// The rated call is this one, not a later one with its Call-ID
		// (ratedDialog), and not one the rating helper has revoked, which
		// its revocation settles (isRevoked).
		ours := (pc.grant == nil || pc.grant == rc) && rc.dialog != nil && !rc.revoked && rc.matchesTakeover(tk)
		rc.mu.Unlock()
		if ours {
			t.finishRatedCall(rc)
		}
	}
	if a := t.aoc.take(callID); a != nil {
		a.end()
	}
}

// consulting is what an attended transfer has set up of its consultation
// call (runTransfer), for the clean-up after a panic (transferPanicked):
// the call's record, claimed; its side towards the transferor; whether
// the re-INVITE that moves the target onto the TAS's media may have gone
// (sent); and, once the target is moved, the TAS's takeover of the call.
// It is kept until the hangup of the transferor's side has started.
type consulting struct {
	pc   *proxiedCall
	side *proxy.DialogSide
	sent bool
	tk   *takeover
}

// transferPanicked ends a transfer whose goroutine panicked (runTransfer)
// with what it had set up: dc, the call to the target or the consultation
// call's side towards it; cons, the consultation call of an attended
// transfer; eps, the media endpoints. Nothing of the call can be trusted
// to go on, and none of it is left half taken over: the takeover is
// dropped, so that the TAS's dialog answers none of the party's requests,
// and the call released as when that dialog ends (release), its rated
// call settled; the call to the target, the transferee and the transferor
// are hung up, the transferor told that the transfer failed (RFC 3515
// §2.4.5), and the media closed. Each step is contained on its own, so
// that one that fails leaves the others done.
//
// A consultation call whose target may have been sent the re-INVITE that
// moves it onto the TAS's media ends as the transfer would have ended it:
// the target and the transferor are hung up, and the call's record
// released. One whose re-INVITE was never sent goes on as it was,
// proxied, as when that re-INVITE fails (runTransfer): dc ends without a
// BYE, and the record is given back (Unclaim).
func (t *TAS) transferPanicked(pc *proxiedCall, tk *takeover, da, db, dc *dialog, cons *consulting, eps ...*mrf.Endpoint) {
	was := tk.state.Swap(takeoverDropped)
	moved := cons != nil && cons.sent
	steps := []func(){
		func() { t.release(pc, tk) },
		func() {
			switch {
			case dc == nil:
			case cons != nil && !moved:
				dc.end("tas")
			default:
				dc.hangup("")
			}
		},
		func() {
			if was == takeoverGone {
				// The transferee hung up, its BYE answered (takenRequest).
				db.end("remote")
				return
			}
			db.hangup("")
		},
		func() {
			if !da.done() {
				da.notifyRefer("SIP/2.0 500 Server Internal Error", true)
				da.hangup("")
			}
		},
		func() {
			for _, ep := range eps {
				if ep != nil {
					ep.Close()
				}
			}
		},
		func() {
			switch {
			case cons == nil:
			case !moved:
				if cons.tk != nil {
					cons.tk.state.CompareAndSwap(takeoverPending, takeoverDropped)
				}
				cons.pc.pd.Unclaim()
			default:
				t.sideDialog(cons.pc.pd, cons.side, t.Node.DefaultListener().URI("", false)).hangup("")
			}
		},
		func() {
			if !moved || dc == nil {
				return
			}
			tkC := cons.tk
			if tkC == nil {
				// Not yet taken over: its record is the TAS's dialog's
				// with the target as it would have been.
				tkC = &takeover{d: dc, hop: hopName(cons.pc.s), party: tagOf(dc.remote), own: tagOf(dc.local)}
			}
			t.release(cons.pc, tkC)
		},
	}
	for _, step := range steps {
		safe.Run(t.Log, "tas transfer clean-up", step)
	}
}
