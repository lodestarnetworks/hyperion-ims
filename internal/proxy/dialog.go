package proxy

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Dialog is what a record-routing proxy keeps to end an established call
// itself (RFC 3261 §12 seen from the middle of the route set): each side's
// view of the dialog identifiers, its remote target and the route set
// towards it. It is captured from the INVITE and its 2xx, kept current
// with the CSeq of subsequent requests, and used to send BYE to both
// parties when a call has to be cut off (credit exhausted, bearer lost,
// operator request), as Kamailio's dialog module does with dlg_end_dlg.
type Dialog struct {
	CallID string
	// Caller is what a request towards the caller needs, Callee what a
	// request towards the callee needs.
	Caller, Callee DialogSide

	// Shared says that requests of the dialog may also pass through other
	// nodes, so the numbers noted here may lag behind (byeGap).
	Shared bool

	mu        sync.Mutex
	callerTag string
	claimed   atomic.Bool
}

// byeGap is how far beyond the highest number known the BYE of a shared
// dialog is numbered: a party answers one that is not above the last request
// it had with 500 and goes on with the call (RFC 3261 §12.2.2), and takes any
// that is. Nothing the other party sends comes after a BYE. Any other request
// of the network's own keeps to the next number, or that party's own next one
// would look out of date.
const byeGap = 1000

// DialogState is a dialog as another node can carry it on: what a Dialog
// holds, without what belongs to one process.
type DialogState struct {
	CallerTag string    `json:"caller_tag"`
	Caller    SideState `json:"caller"`
	Callee    SideState `json:"callee"`
}

// SideState is one side of a DialogState, as DialogSide has it. Local is the
// URI of the listener that requests to this side leave from, with what Entry
// says if there is one.
type SideState struct {
	From   string   `json:"from"`
	To     string   `json:"to"`
	Target string   `json:"target"`
	Routes []string `json:"routes,omitempty"`
	CSeq   uint32   `json:"cseq,omitempty"`
	Local  string   `json:"local,omitempty"`
}

func (s *DialogSide) state() SideState {
	st := SideState{From: s.From, To: s.To, Target: s.Target, Routes: slices.Clone(s.Routes), CSeq: s.CSeq}
	if s.Listener != nil {
		st.Local = s.Listener.URI("", false)
	}
	if s.Entry != "" {
		st.Local = sip.StripAngle(s.Entry)
	}
	return st
}

// State returns the dialog for another node, or nil when only this process
// can reach one of its sides.
func (d *Dialog) State() *DialogState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Caller.Resolve != nil || d.Callee.Resolve != nil {
		return nil
	}
	return d.stateLocked()
}

// Export is State for a function that decides itself how a side is reached
// (DialogSide.Resolve), and does so again where the dialog is restored.
func (d *Dialog) Export() *DialogState {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stateLocked()
}

func (d *Dialog) stateLocked() *DialogState {
	return &DialogState{CallerTag: d.callerTag, Caller: d.Caller.state(), Callee: d.Callee.state()}
}

// RestoreDialog makes a dialog of what another node shared of it. A side
// whose requests left from a listener this node has as well, on an address
// that has moved here, keeps to it.
func (n *Node) RestoreDialog(callID string, st *DialogState) *Dialog {
	side := func(s SideState) DialogSide {
		out := DialogSide{From: s.From, To: s.To, Target: s.Target, Routes: s.Routes, CSeq: s.CSeq}
		if u, err := sip.ParseURI(s.Local); err == nil {
			out.Listener = n.listenerAt(&u)
			if u.HasParam("lr") {
				out.Entry = "<" + s.Local + ">"
			}
		}
		return out
	}
	return &Dialog{CallID: callID, Shared: true, callerTag: st.CallerTag, Caller: side(st.Caller), Callee: side(st.Callee)}
}

// Retarget notes a party's new remote target (RFC 3261 §12.2.1.2), and
// reports whether it is another one.
func (d *Dialog) Retarget(callee bool, uri string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	side := &d.Caller
	if callee {
		side = &d.Callee
	}
	if uri == "" || side.Target == uri {
		return false
	}
	side.Target = uri
	return true
}

// SkipRoutes takes entries off the start of both sides' route sets while
// gone says that nobody answers there any more and another entry follows.
func (d *Dialog) SkipRoutes(gone func(entry string) bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, side := range []*DialogSide{&d.Caller, &d.Callee} {
		for len(side.Routes) > 1 && gone(side.Routes[0]) {
			side.Routes = side.Routes[1:]
		}
	}
}

// ThroughHolder has the requests of this node's own to a side go through the node
// that holds the address they would leave from, if another does (away). The party
// knows no other address, and that node knows the dialog by this one's entry.
func (d *Dialog) ThroughHolder(away func(*transport.Listener) bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, side := range []*DialogSide{&d.Caller, &d.Callee} {
		if side.Entry != "" && (side.Listener == nil || away(side.Listener)) {
			side.Routes = append([]string{side.Entry}, side.Routes...)
			side.Listener, side.Entry = nil, ""
		}
	}
}

// Claim marks the dialog as being ended by us; only the first caller gets
// true, so a call is torn down once however many reasons arrive together.
func (d *Dialog) Claim() bool { return d.claimed.CompareAndSwap(false, true) }

// Unclaim gives the dialog back after a claim that came to nothing.
func (d *Dialog) Unclaim() { d.claimed.Store(false) }

// Raise records that a request with CSeq n was sent towards the callee
// (toCallee) or the caller, for requests seen before the dialog was
// captured.
func (d *Dialog) Raise(toCallee bool, n uint32) {
	d.mu.Lock()
	side := &d.Caller
	if toCallee {
		side = &d.Callee
	}
	if n > side.CSeq {
		side.CSeq = n
	}
	d.mu.Unlock()
}

// DialogSide is one direction of a dialog.
type DialogSide struct {
	From, To string   // header values of a request sent to this side, tags included
	Target   string   // the side's remote target (its Contact URI)
	Routes   []string // route set towards the side, next hop first
	CSeq     uint32   // highest CSeq number sent towards this side
	// Listener is the socket requests to this side leave from (nil: chosen
	// by protocol and address family).
	Listener *transport.Listener
	// Entry is this node's own route entry at that listener, when its address is
	// one that another node can take over (ThroughHolder).
	Entry string
	// Resolve, when set, decides the destination instead of Routes and
	// Target (the P-CSCF sends to a UE's registered address or protected
	// port). It is called when the request is sent, so it sees the latest
	// registration.
	Resolve func() (transport.Target, *transport.Listener, bool)
}

// CaptureDialog records the dialog a 2xx to an INVITE establishes. r.In is
// the INVITE as the caller's side sent it to us, b the branch that carried
// it on and resp the 2xx as it arrived on that branch: call it from
// OnReply before the response is rewritten for the caller.
func (r *Request) CaptureDialog(b *Branch, resp *sip.Message) *Dialog {
	in := r.In
	d := &Dialog{CallID: in.CallID(), callerTag: in.FromTag()}
	// Towards the caller: the identities as the caller knows them, the
	// route set from the Record-Route entries below ours.
	to := in.Get(sip.HdrTo)
	if a, err := sip.ParseAddr(to); err == nil {
		a.SetParam("tag", resp.ToTag())
		to = a.String()
	}
	d.Caller = DialogSide{From: to, To: in.Get(sip.HdrFrom), Target: contactURI(in), Routes: in.Values(sip.HdrRecordRoute)}
	if r.ST != nil {
		d.Caller.Listener = r.ST.Listener()
	}
	// Towards the callee: the identities as the callee answered them (after
	// any rewriting on the way out), the route set from the Record-Route
	// entries above ours, nearest first.
	d.Callee = DialogSide{From: resp.Get(sip.HdrFrom), To: resp.Get(sip.HdrTo), Target: contactURI(resp)}
	if n, _, ok := resp.CSeq(); ok {
		d.Callee.CSeq = n
	}
	if b != nil {
		d.Callee.Listener = b.Listener
		rr := resp.Values(sip.HdrRecordRoute)
		mine := 0 // ours plus the caller side's, as sent on the branch
		if b.Req != nil {
			mine = len(b.Req.Values(sip.HdrRecordRoute))
		}
		for i := len(rr) - mine - 1; i >= 0; i-- {
			d.Callee.Routes = append(d.Callee.Routes, rr[i])
		}
		if b.Req != nil {
			d.Caller.Entry, d.Callee.Entry = entryAtListener(b.Req, d.Caller.Listener), entryAtListener(b.Req, d.Callee.Listener)
		}
	}
	return d
}

// entryAtListener is the entry with which this node record-routed a request at one
// of its listeners, if the listener is at a floating address.
func entryAtListener(sent *sip.Message, l *transport.Listener) string {
	if l == nil || !failover.IsFloating(l.Cfg.Addr.Addr()) {
		return ""
	}
	for _, v := range sent.Values(sip.HdrRecordRoute) {
		if a, err := sip.ParseAddr(v); err == nil && sip.EqualHost(a.URI.Host, l.Host()) && a.URI.PortOrDefault() == l.Port() {
			return v
		}
	}
	return ""
}

// usable reports whether a socket can reach dst (same transport and
// address family).
func usable(l *transport.Listener, dst transport.Target) bool {
	if l == nil || !strings.EqualFold(l.Cfg.Proto, dst.Proto) {
		return false
	}
	la := l.Cfg.Addr.Addr()
	return la.IsUnspecified() || la.Unmap().Is4() == dst.Addr.Addr().Unmap().Is4()
}

func contactURI(m *sip.Message) string {
	if a, err := sip.ParseAddr(m.First(sip.HdrContact)); err == nil {
		return a.URI.String()
	}
	return ""
}

// Seen notes a subsequent request of the dialog that this proxy forwards,
// with in as received and out as sent on, so a request we originate later
// is never out of order for the side that receives it.
func (d *Dialog) Seen(in, out *sip.Message) {
	n, _, ok := out.CSeq()
	if !ok {
		return
	}
	d.mu.Lock()
	side := &d.Caller
	if in.FromTag() == d.callerTag {
		side = &d.Callee
	}
	if n > side.CSeq {
		side.CSeq = n
	}
	d.mu.Unlock()
}

// Terminate ends the dialog: a BYE to each side along its route set, with
// an optional Reason header value (RFC 3326). It waits up to wait for the
// answers and returns each side's final status (0 when none came in time;
// the transactions carry on regardless).
func (n *Node) Terminate(ctx context.Context, d *Dialog, reason string, wait time.Duration) (caller, callee int) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); caller = n.byeTo(ctx, d, &d.Caller, reason, wait) }()
	go func() { defer wg.Done(); callee = n.byeTo(ctx, d, &d.Callee, reason, wait) }()
	wg.Wait()
	return caller, callee
}

func (n *Node) byeTo(ctx context.Context, d *Dialog, s *DialogSide, reason string, wait time.Duration) int {
	var extra []sip.Header
	if reason != "" {
		extra = []sip.Header{{Name: sip.HdrReason, Value: reason}}
	}
	return n.requestTo(ctx, d, s, sip.MethodBye, "", nil, extra, wait)
}

// RequestTo sends a request of the network's own inside the dialog, to
// the caller or to the callee: an INFO with advice of charge, say. It
// returns the status of the answer (0 when none came within wait).
func (n *Node) RequestTo(ctx context.Context, d *Dialog, toCaller bool, method, contentType string, body []byte, wait time.Duration, extra ...sip.Header) int {
	s := &d.Callee
	if toCaller {
		s = &d.Caller
	}
	return n.requestTo(ctx, d, s, method, contentType, body, extra, wait)
}

func (n *Node) requestTo(ctx context.Context, d *Dialog, s *DialogSide, method, contentType string, body []byte, extra []sip.Header, wait time.Duration) int {
	d.mu.Lock()
	s.CSeq++
	if method == sip.MethodBye && d.Shared && s.CSeq < 1<<31-byeGap { // RFC 3261 §8.1.1.5
		s.CSeq += byeGap
	}
	m := NewRequest(method, s.Target, s.From, s.To, d.CallID, int(s.CSeq))
	routes, sock, resolve := s.Routes, s.Listener, s.Resolve
	d.mu.Unlock()
	if m.RequestURI == "" {
		return 0
	}
	for _, rt := range routes {
		m.Add(sip.HdrRoute, rt)
	}
	m.Headers = append(m.Headers, extra...)
	if len(body) > 0 {
		m.SetBody(contentType, body)
	}
	var dst transport.Target
	if resolve != nil {
		var l *transport.Listener
		var ok bool
		dst, l, ok = resolve()
		if !ok {
			return 0 // The registered dialog endpoint is no longer available.
		}
		if l != nil {
			sock = l
		}
		if !n.permit(m, dst, false, false) {
			return 0
		}
	} else {
		// The route set and the remote target are what the dialog's
		// parties wrote: the egress guard holds them to every rule, as
		// it does a relayed request's.
		dsts, err := n.nextHops(ctx, m, Target{})
		if err == nil {
			dsts, err = n.permitted(m, dsts, Target{})
		}
		if err != nil {
			n.Log.Debug("no route for a request inside a dialog", "method", method, "call", d.CallID, "err", err)
			return 0
		}
		dst = dsts[0]
	}
	if !usable(sock, dst) {
		sock = n.Listener(dst.Proto, dst.Addr.Addr())
	}
	if sock == nil {
		return 0
	}
	branch := sip.NewBranch()
	m.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, true))
	resp, err := n.E.TL.Request(m, branch, sock, dst, wait)
	if err != nil {
		n.Log.Debug("no answer to a request inside a dialog", "method", method, "call", d.CallID, "to", s.Target, "err", err)
		return 0
	}
	return resp.StatusCode
}

// Sequences returns the highest request numbers sent towards the callee
// and caller, including provisional requests seen before the 2xx.
func (d *Dialog) Sequences() (toCallee, toCaller uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.Callee.CSeq, d.Caller.CSeq
}
