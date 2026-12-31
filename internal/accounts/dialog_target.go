package accounts

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Subsequent requests reach this function by a Record-Route entry it wrote
// (RFC 3261 §16.6 step 4, §16.12), marked with the leg: ;acc=o on what a
// phone of an account sends to the S-CSCF, ;acc=t on what is delivered to
// the phones. Its listeners face the internet, and anyone can write such a
// Route, so a subsequent request (or the ACK of a 2xx) is relayed only
//
//   - in a dialog this node set up and still holds: the Call-ID and leg of
//     a call, or of a subscription (RFC 6665, RFC 3515), it forwarded, with
//     the caller's tag on one side and on the other a tag a callee answered
//     with (early dialogs and the answers of forks included, RFC 3261
//     §12.1, §13.2.2.4). Anything else is answered 481 (an ACK is dropped);
//   - from a party of that dialog: a phone from where it called or was
//     reached, or from where its account is registered now (a NAT may give
//     it a new port); the network side from the core, or from the carrier
//     that delivered the call straight here (accounts.trusted). Anyone else
//     gets 403;
//   - where the dialog says the other party is: a phone on its own flow,
//     never another account's, and the network along the route set
//     recorded for the dialog, written again from the record whatever the
//     request carries, or with no route set to the remote target the party
//     gave. That next hop is resolved, checked (hopRefused) and pinned; one
//     the core gave must be in the core, so a far end cannot steer the
//     dialog past it.
//
// The record of a call lives with the call (calls do not survive a
// restart: their media is anchored in this process), that of a
// subscription in a bounded table for as long as it lasts.

// dataDialogs is the call table's item holding a call's dialogSet.
const dataDialogs = "acc_dialogs"

// maxDialogTags bounds the callee tags kept for one dialog-creating
// request: a forking callee answers with one tag per branch.
const maxDialogTags = 16

// Why a subsequent request or ACK was not relayed (the refusal counter's
// reason label).
const (
	refusedNoDialog    = "no_dialog"   // no dialog of this node: 481, or the ACK dropped
	refusedSender      = "sender"      // not from a party of the dialog: 403
	refusedNextHop     = "next_hop"    // the dialog's next hop is refused or does not resolve
	refusedUnreachable = "unreachable" // the phone's flow is gone: 480
	refusedCapped      = "capped"      // too many dialogs or tags kept
)

// party is one side of a dialog, as the request that set the dialog up, or
// a response or NOTIFY of the callee, showed it to this node.
type party struct {
	// A phone of an account (user) is reached on its account's
	// registration of bindContact, as it is now, or else on the flow (from
	// sock) the dialog was set up on. It sends from addr, or from where its
	// account is registered.
	phone       bool
	user        string
	bindContact string
	flow        transport.Target
	sock        *transport.Listener
	addr        netip.Addr
	// routes is the route set from this node towards the party, next hop
	// first; target is its remote target (RFC 3261 §12.1.1, §12.1.2).
	routes []string
	target string
	// The network side was learnt from the core (core), or from a message
	// sent from src outside it: a carrier that delivered a call straight
	// to this function, which may send from any of accounts.trusted when
	// src is one of them (trusted).
	core    bool
	src     netip.Addr
	trusted bool
	// confirmed: a callee tag that answered 2xx.
	confirmed bool
}

// dialogSet is what this node keeps of the dialogs a request it forwarded
// set up: an INVITE (call, held by the call table) or a SUBSCRIBE or REFER
// (held by the subscriptions table).
type dialogSet struct {
	leg, callID, callerTag string
	user                   string // the account
	call                   bool

	mu      sync.Mutex
	caller  party
	callees map[string]party
	shown   string    // the caller's From as the phone called is shown it, if that is another
	expires time.Time // a subscription's, after which it is forgotten
}

func newDialogSet(leg, callID, callerTag, user string, call bool, caller party) *dialogSet {
	return &dialogSet{leg: leg, callID: callID, callerTag: callerTag, user: user, call: call, caller: caller, callees: map[string]party{}}
}

// show notes the From that the phone called is shown for the caller, and
// shownFrom returns it. It is kept here and not with the call: an ACK can come
// when that is over, and must not name a caller who withholds their number.
func (ds *dialogSet) show(from string) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.shown = from
}

func (ds *dialogSet) shownFrom() string {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.shown
}

// answered records the side a callee tag showed. A 2xx replaces what an
// early response recorded (the route set is taken again from the 2xx, RFC
// 3261 §13.2.2.4); a later provisional response changes nothing after it.
// When maxDialogTags are kept, a confirmed tag takes an early one's place
// and an early one is not kept: it reports false.
func (ds *dialogSet) answered(tag string, p party) bool {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if prev, ok := ds.callees[tag]; ok {
		if !prev.confirmed || p.confirmed {
			ds.callees[tag] = p
		}
		return true
	}
	if len(ds.callees) >= maxDialogTags {
		if !p.confirmed {
			return false
		}
		early := ""
		for k, x := range ds.callees {
			if !x.confirmed {
				early = k
				break
			}
		}
		if early == "" {
			return false
		}
		delete(ds.callees, early)
	}
	ds.callees[tag] = p
	return true
}

// ends finds the sides of a subsequent request: from the caller to the
// callee whose tag it names (toCallee), or from that callee to the caller.
// known is false when the callee's tag is not one this node recorded.
func (ds *dialogSet) ends(fromTag, toTag string) (from, to party, toCallee, known bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if fromTag == ds.callerTag {
		to, known = ds.callees[toTag]
		return ds.caller, to, true, known
	}
	from, known = ds.callees[fromTag]
	return from, ds.caller, false, known
}

// retarget notes a remote target a network side gave in a target refresh
// request or its 2xx (RFC 3261 §12.2, RFC 3311 §5.1, RFC 6665 §4.1.2.2):
// with no route set, that is where its requests go. A phone side is not
// retargeted (rebind).
func (ds *dialogSet) retarget(callerSide bool, tag, target string) {
	if target == "" {
		return
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if callerSide {
		if !ds.caller.phone {
			ds.caller.target = target
		}
		return
	}
	if p, ok := ds.callees[tag]; ok && !p.phone {
		p.target = target
		ds.callees[tag] = p
	}
}

// rebind notes the registration of its own account a phone side gave as
// its remote target in a target refresh: it is reached there from then on.
func (ds *dialogSet) rebind(callerSide bool, tag, contact string) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if callerSide {
		if ds.caller.phone {
			ds.caller.bindContact = contact
		}
		return
	}
	if p, ok := ds.callees[tag]; ok && p.phone {
		p.bindContact = contact
		ds.callees[tag] = p
	}
}

func (ds *dialogSet) callerSide() party {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.caller
}

// targetRefresh reports whether a method refreshes the remote target of
// its sender (RFC 3261 §12.2, RFC 3311 §5.1, RFC 6665 §4.1.2.2 and
// §4.2.1.2).
func targetRefresh(method string) bool {
	switch method {
	case sip.MethodInvite, sip.MethodUpdate, sip.MethodSubscribe, sip.MethodNotify:
		return true
	}
	return false
}

// legOf is the leg the popped Route entries of a subsequent request name.
// Only this function's own entries count, and they name one leg: none, or
// more than one, is no dialog of this node.
func legOf(popped []sip.Addr) (string, bool) {
	leg := ""
	for _, p := range popped {
		v, ok := p.URI.Param("acc")
		if !ok {
			continue
		}
		if (v != "o" && v != "t") || leg != "" && leg != v {
			return "", false
		}
		leg = v
	}
	return leg, leg != ""
}

// dialogOf finds the record of the dialog a subsequent request belongs to
// on a leg: the call's, else a subscription's. An ACK can come when its call
// is over (endedCalls).
func (a *Accounts) dialogOf(leg string, m *sip.Message) *dialogSet {
	callID, from, to := m.CallID(), m.FromTag(), m.ToTag()
	if a.Calls != nil {
		key := calls.Key("accounts", callID, leg)
		ds, _ := a.Calls.Value(key, dataDialogs).(*dialogSet)
		if ds == nil && m.Method == sip.MethodAck {
			ds = a.ended.get(key)
		}
		if ds != nil && (ds.callerTag == from || ds.callerTag == to) {
			return ds
		}
	}
	now := time.Now()
	for _, tag := range []string{from, to} {
		if ds := a.subs.get(subKey(leg, callID, tag), now); ds != nil {
			return ds
		}
	}
	return nil
}

// keepDialogs keeps a call's dialog record with the call, or returns the
// one kept already for the same caller (a call delivered here twice). It is
// there for ACKs a while longer than an answered call (endedCalls).
func (a *Accounts) keepDialogs(key string, ds *dialogSet) *dialogSet {
	kept := ds
	a.Calls.Update(key, func(c *calls.Call) {
		if old, _ := c.Data[dataDialogs].(*dialogSet); old != nil && old.callerTag == ds.callerTag {
			kept = old
			return
		}
		c.Data[dataDialogs] = ds
	})
	if kept == ds {
		a.Calls.OnCleanup(key, func(c *calls.Call) {
			if !c.Answered.IsZero() {
				a.ended.add(key, ds)
			}
		})
	}
	return kept
}

// endedCalls keeps the dialogs of answered calls that are over for as long as
// an answer can be repeated (RFC 3261 §13.3.1.4). A phone acknowledges each
// repeat, also when it has hung up: until it gets an ACK, the answerer goes on
// repeating. Nothing else is taken in the dialog of such a call.
type endedCalls struct {
	mu sync.Mutex
	m  map[string]*dialogSet // by the key that the call's leg had
}

// answerRepeats is 64*T1, and maxEnded how many calls are kept at most.
const (
	answerRepeats = 32 * time.Second
	maxEnded      = 50000
)

func (e *endedCalls) add(key string, ds *dialogSet) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.m) >= maxEnded {
		return
	}
	if e.m == nil {
		e.m = map[string]*dialogSet{}
	}
	e.m[key] = ds
	timerwheel.Default.AfterFunc(answerRepeats, func() { e.forget(key, ds) })
}

func (e *endedCalls) get(key string) *dialogSet {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.m[key]
}

// forget is for ds alone: the key can be that of a later call by now.
func (e *endedCalls) forget(key string, ds *dialogSet) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.m[key] == ds {
		delete(e.m, key)
	}
}

// fromCore reports whether a message comes from the network's own nodes.
func (a *Accounts) fromCore(m *sip.Message) bool {
	if a.Env != nil && a.Engine != nil {
		return a.Engine.FromCore(m)
	}
	return m.Recv == nil || m.Recv.Loopback
}

// sentBy reports whether a request (or ACK) comes from a party of its
// dialog: a phone from where it called or was reached, or from where its
// account is registered now; the network side from the core, or from
// where the carrier that set the dialog up sends (its address, or any of
// accounts.trusted when it was one of them).
func (a *Accounts) sentBy(p party, m *sip.Message) bool {
	if p.phone {
		if m.Recv == nil || m.Recv.Loopback {
			return false
		}
		src := m.Recv.Src.Addr().Unmap()
		return src == p.addr || a.registeredAt(p.user, src)
	}
	if a.fromCore(m) {
		return true
	}
	if m.Recv == nil || !p.src.IsValid() {
		return false
	}
	return m.Recv.Src.Addr().Unmap() == p.src || p.trusted && a.trustedSource(m.Recv.Src)
}

// registeredAt reports whether an account has a live binding registered
// from an address.
func (a *Accounts) registeredAt(user string, ip netip.Addr) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	for _, b := range a.binds[user] {
		if !b.live(now) {
			continue
		}
		if ap, err := netip.ParseAddrPort(b.Received); err == nil && ap.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

// bindingOf is an account's live binding of a Contact. Phones behind
// NATs may register the same private Contact for different accounts, never
// for one: a REGISTER of a Contact replaces the account's binding of it,
// from wherever the phone now sends (a new port its NAT gave it).
func (a *Accounts) bindingOf(user, contact string) *Binding {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	for _, b := range a.binds[user] {
		if b.live(now) && b.Contact == contact {
			x := *b
			return &x
		}
	}
	return nil
}

// bindingFrom is the account's live binding a request came on: its flow,
// else its address, else its Contact.
func (a *Accounts) bindingFrom(user string, rv *sip.RecvInfo, contact string) *Binding {
	if rv == nil {
		return nil
	}
	conn, _ := rv.Conn.(*transport.Conn)
	src, key := rv.Src.String(), contactKey(contact)
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	var byAddr, byContact *Binding
	for _, b := range a.binds[user] {
		switch {
		case !b.live(now):
		case conn != nil && b.flow == conn:
			x := *b
			return &x
		case byAddr == nil && b.Received == src && strings.EqualFold(b.Proto, rv.Proto):
			byAddr = b
		case byContact == nil && key != "" && contactKey(b.Contact) == key:
			byContact = b
		}
	}
	for _, b := range []*Binding{byAddr, byContact} {
		if b != nil {
			x := *b
			return &x
		}
	}
	return nil
}

// contactOf is the URI of a message's Contact, or "".
func contactOf(m *sip.Message) string {
	c, err := sip.ParseAddr(m.First(sip.HdrContact))
	if err != nil || c.Wildcard {
		return ""
	}
	return c.URI.String()
}

// phoneFrom is the phone of an account that sent a request, as a party of
// the dialog the request sets up or belongs to: reached on the flow it
// came on, or on the registration it belongs to.
func (a *Accounts) phoneFrom(r *proxy.Request, user string) party {
	p := party{phone: true, user: user, routes: r.In.Values(sip.HdrRecordRoute), target: contactOf(r.In)}
	if r.ST != nil {
		p.sock = r.ST.Listener()
	}
	if rv := r.In.Recv; rv != nil {
		conn, _ := rv.Conn.(*transport.Conn)
		p.flow = transport.Target{Proto: strings.ToUpper(rv.Proto), Addr: rv.Src, Conn: conn, ExactConn: conn != nil}
		p.addr = rv.Src.Addr().Unmap()
		if b := a.bindingFrom(user, rv, p.target); b != nil {
			p.bindContact = b.Contact
		}
	}
	return p
}

// branchPhone is the phone a branch reached (its binding, bd), as the
// callee side of the dialog its answer sets up.
func branchPhone(bd *Binding, b *proxy.Branch, resp *sip.Message, routes []string) party {
	return party{phone: true, user: bd.User, bindContact: bd.Contact, flow: b.Target, sock: b.Listener,
		addr: b.Target.Addr.Addr().Unmap(), routes: routes, target: contactOf(resp)}
}

// networkSide is the network side of a dialog as a message of it shows it.
func (a *Accounts) networkSide(m *sip.Message, routes []string) party {
	p := party{routes: routes, target: contactOf(m), core: a.fromCore(m)}
	if !p.core && m.Recv != nil {
		p.src = m.Recv.Src.Addr().Unmap()
		p.trusted = a.trustedSource(m.Recv.Src)
	}
	return p
}

// noteAnswer records the callee side a response with a To tag shows: the
// phone a branch reached, or the network. Its route set from here is the
// Record-Route entries above those the request carried on the branch,
// nearest first (as proxy.CaptureDialog takes it).
func (a *Accounts) noteAnswer(ds *dialogSet, b *proxy.Branch, resp *sip.Message) {
	tag := resp.ToTag()
	if ds == nil || b == nil || tag == "" {
		return
	}
	rr := resp.Values(sip.HdrRecordRoute)
	mine := 0
	if b.Req != nil {
		mine = len(b.Req.Values(sip.HdrRecordRoute))
	}
	var routes []string
	for i := len(rr) - mine - 1; i >= 0; i-- {
		routes = append(routes, rr[i])
	}
	var p party
	if bd, ok := b.Data.(*Binding); ok {
		p = branchPhone(bd, b, resp, routes)
	} else {
		p = a.networkSide(resp, routes)
	}
	p.confirmed = resp.StatusCode/100 == 2
	if !ds.answered(tag, p) {
		a.refuse("response", refusedCapped, resp)
	}
}

// refreshed follows the remote target a side (p) gave in an accepted
// target refresh request or its 2xx (RFC 3261 §12.2, RFC 3311 §5.1, RFC
// 6665 §4.1.2.2 and §4.2.1.2). The network side's requests go to it when
// it has no route set. A phone stays reached on its account's
// registrations, never at an address it writes: it moves to the
// registration of that Contact, when its account has one (a phone that
// moved to another network registers its new Contact there and sends it
// in a re-INVITE), and stays where it was otherwise.
func (a *Accounts) refreshed(ds *dialogSet, callerSide bool, tag string, p party, contact string) {
	switch {
	case contact == "":
	case !p.phone:
		ds.retarget(callerSide, tag, contact)
	default:
		if b := a.bindingOf(p.user, contact); b != nil {
			ds.rebind(callerSide, tag, b.Contact)
		}
	}
}

// phoneTarget is where a phone is reached: on its registration as it is
// now, when the party names one (a phone behind NAT that its router gave
// a new port registers from it), else on the flow the dialog was set up
// on, while that is open.
func (a *Accounts) phoneTarget(p party) (transport.Target, *transport.Listener, bool) {
	if p.bindContact != "" && a.Node != nil {
		if b := a.bindingOf(p.user, p.bindContact); b != nil {
			if dst, sock, ok := a.target(b); ok {
				return dst, sock, true
			}
		}
	}
	if !p.flow.Addr.IsValid() || p.flow.Conn != nil && p.flow.Conn.Closed() {
		return transport.Target{}, nil, false
	}
	return p.flow, p.sock, true
}

// hopTo aims a subsequent request (out, as it goes on) at the party it is
// for: its Route is written from the dialog's record, and where it goes is
// returned, pinned, or a status, reason phrase and refusal reason to
// refuse it with.
func (a *Accounts) hopTo(ctx context.Context, p party, out *sip.Message) (t proxy.Target, code int, phrase, why string) {
	out.Del(sip.HdrRoute)
	if p.phone {
		for _, r := range p.routes {
			out.Add(sip.HdrRoute, r)
		}
		dst, sock, ok := a.phoneTarget(p)
		if !ok {
			return proxy.Target{}, 480, "Temporarily Unavailable (the phone is not reachable)", refusedUnreachable
		}
		return proxy.Target{Dst: &dst, Listener: sock}, 0, "", ""
	}
	hop, routes := p.target, p.routes
	if len(routes) > 0 {
		first, err := sip.ParseAddr(routes[0])
		if err != nil {
			return proxy.Target{}, 403, "Forbidden (no next hop in the dialog)", refusedNextHop
		}
		hop = first.URI.String()
		if !first.URI.HasParam("lr") {
			// A strict router takes the request with its URI as the
			// Request-URI, and the Request-URI last in Route (RFC 3261
			// §16.6 step 6): done here, as the destination is pinned.
			routes = append(slices.Clone(routes[1:]), "<"+out.RequestURI+">")
			out.RequestURI = hop
		}
	}
	for _, r := range routes {
		out.Add(sip.HdrRoute, r)
	}
	dsts, code, phrase := a.pin(ctx, hop, out.CallID(), p.core)
	if code != 0 {
		return proxy.Target{}, code, phrase, refusedNextHop
	}
	return proxy.Target{Dst: &dsts[0], DstAlts: dsts[1:]}, 0, "", ""
}

// pin resolves a dialog's next hop and keeps, in order, the addresses a
// relayed request may go to (hopRefused). A next hop the core gave (core)
// must also be in it: a core address, or a SIP listener of this node.
func (a *Accounts) pin(ctx context.Context, hop, key string, core bool) ([]transport.Target, int, string) {
	u, err := sip.ParseURI(sip.StripAngle(hop))
	if hop == "" || err != nil || !u.IsSIP() {
		return nil, 403, "Forbidden (no next hop in the dialog)"
	}
	if a.Node == nil || a.Node.E == nil || a.Node.E.Res == nil {
		return nil, 503, "Service Unavailable (the next hop does not resolve)"
	}
	dsts, err := a.Node.E.Res.ResolveKey(ctx, &u, "UDP", key)
	if err != nil || len(dsts) == 0 {
		return nil, 503, "Service Unavailable (the next hop does not resolve)"
	}
	var kept []transport.Target
	why := ""
	for _, d := range dsts {
		w := a.hopRefused(d)
		if w == "" && core && !a.inCore(d) {
			w = "outside the network"
		}
		if w == "" {
			kept = append(kept, d)
		} else if why == "" {
			why = w
		}
	}
	if len(kept) == 0 {
		return nil, 403, "Forbidden (the dialog's next hop is " + why + ")"
	}
	return kept, 0, ""
}

// inCore reports whether a resolved next hop is one of the network's own
// nodes (proxy.Engine.CoreAddr), or a SIP listener of this one (which may
// advertise an address the core list leaves out).
func (a *Accounts) inCore(d transport.Target) bool {
	ip := d.Addr.Addr().Unmap()
	if a.Env != nil && a.Engine != nil && a.Engine.CoreAddr(ip) {
		return true
	}
	return a.listenersAt(netip.AddrPortFrom(ip, d.Addr.Port()), d.Proto).sip
}

// refuse counts a subsequent request, ACK or response this function did
// not take, by kind and reason (both from fixed sets).
func (a *Accounts) refuse(kind, reason string, m *sip.Message) {
	if a.refused != nil {
		a.refused.With(kind, reason).Inc()
	}
	if a.Env != nil && a.Log != nil {
		src := ""
		if m != nil && m.Recv != nil {
			src = m.Recv.Src.String()
		}
		method := ""
		if m != nil {
			method = m.Method
			if method == "" {
				_, method, _ = m.CSeq()
			}
		}
		a.Log.Debug("subsequent request not relayed", "kind", kind, "reason", reason, "method", method, "src", src)
	}
}

// keepPhoneDialog keeps the dialog an answered call set up, for the
// network to end it later (core.KeepDialog), with each phone side reached
// as subsequent requests reach it: on its own flow, never at the Contact
// or route set it wrote. A phone can answer with a Contact different from
// its REGISTER (a private address without the account's user part), and
// forks may have answered on different phones behind the same NAT.
func (a *Accounts) keepPhoneDialog(key string, r *proxy.Request, b *proxy.Branch, answer *sip.Message) {
	var callee, caller *party
	if bd, ok := b.Data.(*Binding); ok && answer.ToTag() != "" {
		p := branchPhone(bd, b, answer, nil)
		callee = &p
	}
	if ds, _ := a.Calls.Value(key, dataDialogs).(*dialogSet); ds != nil {
		if p := ds.callerSide(); p.phone {
			caller = &p
		}
	}
	adjust := func(d *proxy.Dialog) {
		if callee != nil {
			d.Callee.Resolve = func() (transport.Target, *transport.Listener, bool) { return a.phoneTarget(*callee) }
		}
		if caller != nil {
			d.Caller.Resolve = func() (transport.Target, *transport.Listener, bool) { return a.phoneTarget(*caller) }
		}
	}
	a.KeepDialog(key, r, b, answer, adjust)
}
