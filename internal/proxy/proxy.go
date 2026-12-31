// Package proxy is the stateful SIP proxy engine shared by every Hyperion
// IMS function (RFC 3261 §16): route preprocessing and loose routing,
// Record-Route (doubled when a request changes interface), parallel and
// serial forking with failover, CANCEL propagation, Timer C, best-response
// selection and RFC 6026 2xx handling.
//
// Each new server transaction runs on its own goroutine. The function's
// OnRequest runs there and may block (Diameter, DNS); responses, timeouts and
// CANCEL are then delivered to the same goroutine in order, so function code
// is sequential and needs no locks. This replaces Kamailio's route script plus
// t_suspend/t_continue with straight-line Go.
package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/guard"
	"lodestarnetworks.co.uk/hyperion-ims/internal/hostaddr"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// Function is one SIP network function.
type Function interface {
	Name() string
	// OnRequest handles a new request. It must reply or forward.
	OnRequest(r *Request)
	// OnAck handles the end-to-end ACK of a 2xx.
	OnAck(a *Ack)
}

// Engine holds what every node shares.
type Engine struct {
	TL  *txn.Layer
	TM  *transport.Manager
	Res *Resolver
	Log *slog.Logger

	// Observe receives a callback for every final response a node sends
	// upstream (metrics, call records).
	Observe func(n *Node, r *Request, final *sip.Message)
	// Received receives a callback for every response a node gets from
	// the next hop, provisional ones included; not for the ones it makes
	// up itself (a 408 for silence), nor for a repeated 2xx.
	Received func(n *Node, r *Request, resp *sip.Message)
	// Guard, when set, drops requests from flooding or scanning sources
	// before they reach a transaction.
	Guard atomic.Pointer[guard.Guard]
	// FailoverTimeout, when set, is how long a branch waits for its first
	// response before trying the next address of a name that resolved to
	// several (cluster pools, DNS SRV).
	FailoverTimeout atomic.Int64
	// Hider seals what topology hiding removes (nil: hiding is off).
	Hider atomic.Pointer[Hider]
	// Overload is overload control between servers (nil: off).
	Overload atomic.Pointer[Overload]
	// Refused, when set, is told of every destination the egress guard
	// refuses (egress.go), with why: RefusedNoServer, RefusedLoopback or
	// RefusedOwnAddress (metrics).
	Refused func(n *Node, reason string)
	// RoutesNormalised, when set, is told of every request or ACK whose
	// Route header had an empty element, which the node removed
	// (normaliseRoutes; metrics).
	RoutesNormalised func(n *Node)
	// Keeps, when set, reports whether the function of this process that
	// listens at l has the call that a request belongs to. It is asked about
	// a hang-up when another node holds the listener's address by now.
	Keeps func(l *transport.Listener, m *sip.Message) bool
	// Holder, when set, gives the address at which the node that holds the
	// floating address of listener l now takes requests for l's function
	// itself. The floating one may be on a network, a carrier's, that a node
	// which stands by for it cannot reach (toHolder).
	Holder func(l *transport.Listener) (transport.Target, bool)

	// core lists the addresses of the network's own signalling nodes
	// (SetCore, FromCore).
	core atomic.Pointer[[]netip.Prefix]
	// host is this host's addresses, for the egress guard.
	host hostaddr.Host
	// acks are the ACKs that have gone to other nodes lately (AcksAgain).
	acks ackMemory
	// OfEmergency reports whether a request belongs to an emergency call. The
	// ACKs of such calls go to the first address of the next hop, whether that
	// node has stopped or not.
	OfEmergency func(m *sip.Message) bool
	// refusedLog paces the warnings about refused destinations.
	refusedLog atomic.Int64

	mu    sync.RWMutex
	nodes []*Node
}

// NewEngine creates an engine. A response that matches none of its
// transactions is discarded by the transaction layer (RFC 6026 §8.10): this
// proxy is stateful, and a 2xx for a request it has answered reaches the
// client transaction that sent the request (see RelayLater).
func NewEngine(tl *txn.Layer, tm *transport.Manager, res *Resolver, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	return &Engine{TL: tl, TM: tm, Res: res, Log: log}
}

// Nodes lists the engine's nodes, one per function.
func (e *Engine) Nodes() []*Node {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]*Node(nil), e.nodes...)
}

// NodeConfig tunes one node.
type NodeConfig struct {
	// NoResponse is how long a branch waits for its first response (Kamailio
	// fr_timer). Mobile termination needs time for paging: default 32s.
	NoResponse time.Duration
	// Ringing is how long an INVITE branch may ring after a provisional
	// response (Timer C, Kamailio fr_inv_timer). Default 180s.
	Ringing time.Duration
	// Aliases are extra host[:port] names that address this node (used to
	// recognise our own Route and Request-URI entries).
	Aliases []string
	// Send100 answers INVITE with 100 Trying immediately. A function that
	// first has to know who is asking (a registrar that challenges)
	// leaves it off and sends its own once it does: a stranger, or a
	// forged address, then gets one answer and not two.
	Send100 bool
}

// Node binds a function to its listeners.
type Node struct {
	E   *Engine
	Fn  Function
	Log *slog.Logger

	cfg       atomic.Pointer[NodeConfig]
	listeners atomic.Pointer[[]*transport.Listener]
	aliases   atomic.Pointer[aliasSet]
	poolRR    atomic.Pointer[string] // host:port of the node's pool

	Active  atomic.Int64 // requests in progress
	leaving atomic.Bool  // Leave
}

// Leave has the node take no more requests from the network. Their senders get
// no answer and turn to another node. Responses, and what functions of this
// process send each other, still pass.
func (n *Node) Leave() { n.leaving.Store(true) }

type aliasSet struct {
	hostPort map[string]bool // "host:port"
	host     map[string]bool // "host" (any port)
}

// NewNode creates a node for fn.
func (e *Engine) NewNode(fn Function, cfg NodeConfig) *Node {
	n := &Node{E: e, Fn: fn, Log: e.Log.With("node", fn.Name())}
	empty := []*transport.Listener{}
	n.listeners.Store(&empty)
	n.SetConfig(cfg)
	e.mu.Lock()
	e.nodes = append(e.nodes, n)
	e.mu.Unlock()
	return n
}

// SetConfig applies node settings.
func (n *Node) SetConfig(cfg NodeConfig) {
	if cfg.NoResponse <= 0 {
		cfg.NoResponse = 32 * time.Second
	}
	if cfg.Ringing <= 0 {
		cfg.Ringing = 180 * time.Second
	}
	n.cfg.Store(&cfg)
	n.rebuildAliases()
}

// Config returns the node settings.
func (n *Node) Config() NodeConfig { return *n.cfg.Load() }

// SetListeners replaces the listeners this node sends and receives on.
func (n *Node) SetListeners(ls []*transport.Listener) {
	cp := append([]*transport.Listener(nil), ls...)
	n.listeners.Store(&cp)
	n.rebuildAliases()
}

// Listeners returns the node's listeners.
func (n *Node) Listeners() []*transport.Listener { return *n.listeners.Load() }

func (n *Node) rebuildAliases() {
	a := &aliasSet{hostPort: map[string]bool{}, host: map[string]bool{}}
	if ls := n.listeners.Load(); ls != nil {
		for _, l := range *ls {
			a.hostPort[strings.ToLower(sip.HostPort(l.Host(), l.Port()))] = true
			a.hostPort[strings.ToLower(sip.HostPort(l.Cfg.Addr.Addr().Unmap().String(), int(l.Cfg.Addr.Port())))] = true
		}
	}
	if c := n.cfg.Load(); c != nil {
		for _, al := range c.Aliases {
			al = strings.ToLower(strings.TrimSpace(al))
			if al == "" {
				continue
			}
			if u, err := sip.ParseURI("sip:" + al); err == nil && u.Port != 0 {
				a.hostPort[strings.ToLower(sip.HostPort(u.Host, u.Port))] = true
			} else {
				a.host[strings.Trim(al, "[]")] = true
			}
		}
	}
	n.aliases.Store(a)
}

// IsLocal reports whether a URI addresses this node.
func (n *Node) IsLocal(u *sip.URI) bool {
	if !u.IsSIP() {
		return false
	}
	a := n.aliases.Load()
	host := strings.ToLower(u.Host)
	if a.host[strings.Trim(host, "[]")] {
		return true
	}
	return a.hostPort[sip.HostPort(host, u.PortOrDefault())]
}

// Elsewhere reports whether a route entry of this node's names an address that
// another node holds now (transport.Manager.SetAway). The entry is that node's
// then: a request that this one sent on from there would not get its answers. A
// request that came to this node at the address is for it all the same, as it
// still has the call (Engine.Keeps).
func (n *Node) Elsewhere(u *sip.URI, in *sip.Message) bool {
	ip, ok := u.IP()
	if !ok || n.E.TM == nil || in != nil && in.Recv != nil && in.Recv.Local.Addr().Unmap() == ip.Unmap() {
		return false
	}
	return n.E.TM.IsAway(ip)
}

// EntryAt is a route entry of this node's, with all that it says of its dialog,
// moved to the address of another one (at): a node that holds that address knows
// it for its own there. What topology hiding had sealed in it is left out, as this
// node has put it back on the route.
func EntryAt(e, at *sip.URI) string {
	u := *at
	u.Params = sip.DelParam(sip.DelParam(e.Params, "transport"), thParam)
	if t := at.Transport(); t != "" {
		u.SetParam("transport", t)
	}
	return "<" + u.String() + ">"
}

// SetPoolRR makes the node record-route with its pool's name (host:port,
// "" to stop) towards the network's own elements, so later requests in a
// dialog reach whichever member of the pool is alive. Entries facing a
// party outside (a carrier) keep the node's own address.
func (n *Node) SetPoolRR(hostport string) {
	if hostport == "" {
		n.poolRR.Store(nil)
		return
	}
	n.poolRR.Store(&hostport)
}

// poolURI is a listener's Record-Route URI with the pool's host and port.
func poolURI(l *transport.Listener, pool string) string {
	u, err := sip.ParseURI(l.URI("", true))
	if err != nil {
		return l.URI("", true)
	}
	host, port, err := net.SplitHostPort(pool)
	if err != nil {
		u.Host, u.Port = pool, 0
	} else {
		u.Host = host
		u.Port, _ = strconv.Atoi(port)
	}
	return u.String()
}

// IsLocalString parses and checks a URI or name-addr.
func (n *Node) IsLocalString(s string) bool {
	u, err := sip.ParseURI(sip.StripAngle(s))
	return err == nil && n.IsLocal(&u)
}

// Listener picks the node's listener for a protocol and address family.
func (n *Node) Listener(proto string, dst netip.Addr) *transport.Listener {
	return transport.SelectListener(n.Listeners(), proto, dst)
}

// sourceListener honors a dialog's local egress Route if it is a concrete
// listener compatible with the resolved next hop. Pool aliases and transport
// changes keep the normal source selection.
func (n *Node) sourceListener(t Target, dst transport.Target) *transport.Listener {
	if t.Listener != nil {
		return t.Listener
	}
	if u := t.RouteSource; u != nil {
		if l := n.listenerAt(u); usable(l, dst) {
			return l
		}
	}
	return n.Listener(dst.Proto, dst.Addr.Addr())
}

// listenerAt is this node's listener that a URI names, if it has one.
func (n *Node) listenerAt(u *sip.URI) *transport.Listener {
	proto := u.Transport()
	if proto == "" {
		proto = "udp"
		if u.Scheme == "sips" {
			proto = "tls"
		}
	}
	for _, l := range n.Listeners() {
		if strings.EqualFold(l.Cfg.Proto, proto) && sip.EqualHost(l.Host(), u.Host) && l.Port() == u.PortOrDefault() {
			return l
		}
	}
	return nil
}

// DefaultListener returns the first listener of the node.
func (n *Node) DefaultListener() *transport.Listener {
	if ls := n.Listeners(); len(ls) > 0 {
		return ls[0]
	}
	return nil
}

// Handler returns the transport handler for one of this node's listeners.
func (n *Node) Handler() transport.Handler {
	return func(m *sip.Message) {
		if g := n.E.Guard.Load(); g != nil && !g.Allow(m) {
			return
		}
		if n.leaving.Load() && m.StatusCode == 0 && m.Recv != nil && !m.Recv.Loopback {
			return
		}
		n.E.TL.Receive(n, m)
	}
}

// ---------------------------------------------------------------- request

type evKind int

const (
	evResponse evKind = iota
	evFailure
	evCancel
	evAction
)

type event struct {
	kind   evKind
	b      *Branch
	resp   *sip.Message
	err    error
	action func()
}

// Branch is one forwarded copy of a request.
type Branch struct {
	ID       int
	Req      *sip.Message
	CT       *txn.ClientTx
	Target   transport.Target
	Listener *transport.Listener
	Final    *sip.Message
	// Local reports that Final was made here: the next hop gave no
	// answer (408) or could not be reached (503). Unsent reports that the
	// request has not left this node.
	Local, Unsent bool
	// Retried is set by a function that has sent the request to the same next
	// hop again because of Final, with the credentials it was asked for. What
	// comes of that is the next hop's answer, and Final is none for the caller.
	Retried  bool
	Data     any
	done     bool
	accepted *sip.Message      // final answer after the proxy applied media and identity changes
	refused  map[string]func() // ACKs for unforwarded 2xx, protected by Request.mu
	// spec and alts let a branch whose next hop does not answer move on
	// to the next address of the same name (RFC 3263 §4.3).
	spec Target
	alts []transport.Target
	hide bool
}

// Request is the proxy context of one server transaction.
type Request struct {
	// overloadPassed: overload control let this request through for its
	// next forwarding (Overload.Holding).
	overloadPassed string
	Node           *Node
	ST             *txn.ServerTx
	In             *sip.Message // as received; do not modify
	Out            *sip.Message // working copy: routes preprocessed, Max-Forwards decremented
	Ctx            context.Context
	// PoppedRoutes are our own Route entries removed during preprocessing
	// (their parameters carry state such as ;orig).
	PoppedRoutes []sip.Addr
	Start        time.Time
	// Topology hiding: HideUpstream marks a request from a hidden peer (a
	// carrier), whose responses are stripped; FromHidden an in-dialog
	// request from one (restored on arrival); HideOut a request going to
	// one, stripped as it leaves.
	HideUpstream, FromHidden, HideOut bool
	// ExternalUpstream marks a request from outside the network (a
	// carrier): our Record-Route facing it keeps the node's address.
	ExternalUpstream bool
	// IngressRRParams identifies the incoming border leg on the routes
	// installed by this request, including routes to application servers.
	IngressRRParams string
	Data            any

	// OnReply sees each response before it is forwarded; returning false
	// drops it (final responses still count for the branch).
	OnReply func(b *Branch, resp *sip.Message) bool
	// OnFailure runs when every branch has failed, with the best response.
	// It may forward new branches or reply; return true if it did.
	OnFailure func(best *sip.Message) bool
	// OnDone runs once at the end with the final response sent upstream.
	OnDone func(final *sip.Message)
	// OnCancel runs when the caller cancels.
	OnCancel func()

	cancel    context.CancelFunc
	mu        sync.Mutex
	q         []event
	sig       chan struct{}
	branches  []*Branch
	replied   int
	discarded bool // ended without an answer (Discard)
	cancelled bool
	finished  atomic.Bool
	stuck     atomic.Bool
	sent      *sip.Message
}

// Method returns the request method.
func (r *Request) Method() string { return r.In.Method }

// Cancelled reports whether the caller cancelled.
func (r *Request) Cancelled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cancelled
}

// CancelPending cancels outstanding branches through the same serialized
// path used when the caller sends CANCEL.
func (r *Request) CancelPending() { r.post(event{kind: evCancel}) }

// AfterFunc queues f on the request loop. A timer must not inspect mutable
// branch state from a separate goroutine while a new branch is being sent.
func (r *Request) AfterFunc(d time.Duration, f func()) *time.Timer {
	return time.AfterFunc(d, func() { r.post(event{kind: evAction, action: f}) })
}

// CancelBranches runs on the request loop. Unlike a caller CANCEL, this
// stops the ringing branches but permits a later diversion to voicemail.
func (r *Request) CancelBranches() {
	for _, b := range r.Branches() {
		if !b.done && b.CT != nil {
			b.CT.Cancel()
		}
	}
}

// MayFork checks for an answer, global failure or caller cancellation,
// including events which arrived while the request was resolving a hop.
func (r *Request) MayFork() bool {
	if r.ST != nil && (r.ST.Cancelled() || r.ST.FinalSent()) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancelled || r.replied >= 200 || r.discarded || r.finished.Load() {
		return false
	}
	for _, ev := range r.q {
		if ev.kind == evCancel || ev.kind == evResponse && (ev.resp.StatusCode/100 == 2 || ev.resp.StatusCode/100 == 6) {
			return false
		}
	}
	return true
}

// Replied returns the final status sent upstream (0 when none).
func (r *Request) Replied() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.replied
}

// Branches returns the branches created so far.
func (r *Request) Branches() []*Branch {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*Branch(nil), r.branches...)
}

// IsInDialog reports whether the request carries a To tag.
func (r *Request) IsInDialog() bool { return r.In.ToTag() != "" }

// PoppedParam returns a parameter of the first popped Route (e.g. "orig").
func (r *Request) PoppedParam(name string) (string, bool) {
	for i := range r.PoppedRoutes {
		if v, ok := r.PoppedRoutes[i].URI.Param(name); ok {
			return v, true
		}
	}
	return "", false
}

// HandleRequest implements txn.RequestHandler. A panic anywhere in the
// request's handling ends that request only: it is answered 500 if nothing
// final was sent, and its pending branches are cancelled.
func (n *Node) HandleRequest(st *txn.ServerTx) {
	n.Active.Add(1)
	defer n.Active.Add(-1)
	ctx, cancel := context.WithCancel(context.Background())
	r := &Request{Node: n, ST: st, In: st.Req, Out: st.Req.Clone(), Ctx: ctx, cancel: cancel, Start: time.Now(),
		sig: make(chan struct{}, 1)}
	defer cancel()
	defer safe.Handle(n.Log, "sip request", func(any) { r.abandon() })
	cfg := n.Config()
	if cfg.Send100 && st.Req.Method == sip.MethodInvite {
		_ = st.Respond(sip.NewResponse(st.Req, 100, "Trying", ""))
	}
	mf := r.In.MaxForwards()
	switch {
	case mf == 0:
		r.Reply(483, "", nil)
		return
	case mf < 0:
		r.Out.Set(sip.HdrMaxForwards, "70")
	default:
		r.Out.Set(sip.HdrMaxForwards, strconv.Itoa(mf-1))
	}
	r.preprocessRoutes()
	if r.In.Method == sip.MethodBye {
		n.E.acks.hungUp(st)
	}
	st.OnCancel(func(*sip.Message) { r.post(event{kind: evCancel}) })
	if !safe.Run(n.Log, "sip request handler", func() { n.Fn.OnRequest(r) }) {
		if r.Replied() == 0 && len(r.Branches()) == 0 {
			r.Reply(500, "Server Internal Error", nil)
		}
	}
	r.loop()
}

// abandon ends a request whose handling panicked: the caller gets 500
// unless a final response went up already, and the branches still
// pending are cancelled, so that nothing waits for a loop that has gone.
func (r *Request) abandon() {
	r.finished.Store(true)
	safe.Run(r.Node.Log, "sip request clean-up", func() {
		if r.Replied() < 200 && !r.ST.FinalSent() {
			r.Reply(500, "Server Internal Error", nil)
		}
		for _, b := range r.Branches() {
			if b.CT != nil {
				b.CT.Cancel()
			}
		}
	})
}

// preprocessRoutes implements RFC 3261 §16.4: undo strict routing by the
// previous hop and remove our own Route entries.
func (r *Request) preprocessRoutes() {
	m := r.Out
	if normaliseRoutes(m) {
		if f := r.Node.E.RoutesNormalised; f != nil {
			f(r.Node)
		}
	}
	h := r.Node.E.Hider.Load()
	if h != nil && r.unhideRequest(h) {
		r.FromHidden = true
	}
	// Our Record-Route URIs never carry a user part, so a local Request-URI
	// with one (a user agent's Contact on this node, such as the TAS's)
	// is a real target, not a strict router's rewrite.
	if u, err := sip.ParseURI(m.RequestURI); err == nil && u.User == "" && r.Node.IsLocal(&u) {
		if routes := m.Values(sip.HdrRoute); len(routes) > 0 {
			// The previous hop was a strict router: the R-URI is our Record-
			// Route entry and the real target is the last Route value.
			last := routes[len(routes)-1]
			if a, err := sip.ParseAddr(last); err == nil && !r.Node.IsLocal(&a.URI) {
				m.RequestURI = a.URI.String()
				m.Del(sip.HdrRoute)
				for _, v := range routes[:len(routes)-1] {
					m.Add(sip.HdrRoute, v)
				}
				r.PoppedRoutes = append(r.PoppedRoutes, sip.Addr{URI: u})
			}
		}
	}
	for {
		top := m.First(sip.HdrRoute)
		if top == "" {
			return
		}
		a, err := sip.ParseAddr(top)
		if err != nil || !r.Node.IsLocal(&a.URI) || r.Node.Elsewhere(&a.URI, r.In) {
			return
		}
		r.PoppedRoutes = append(r.PoppedRoutes, a)
		m.PopFirst(sip.HdrRoute)
		if tok, ok := a.URI.Param(thParam); ok && h != nil {
			if r.FromHidden {
				// From the hidden peer: put back what it was not shown.
				if hidden, ok := h.open(tok); ok {
					for i := len(hidden) - 1; i >= 0; i-- {
						m.Prepend(sip.HdrRoute, hidden[i])
					}
				}
			} else {
				r.HideOut = true // on its way to the hidden peer
			}
		}
	}
}

func (r *Request) post(ev event) {
	r.mu.Lock()
	r.q = append(r.q, ev)
	r.mu.Unlock()
	select {
	case r.sig <- struct{}{}:
	default:
	}
}

// Response builds a response to the request with our To tag.
func (r *Request) Response(code int, reason string) *sip.Message {
	return sip.NewResponse(r.In, code, reason, r.ST.ToTag())
}

// Reply sends a locally generated response. extra headers are appended.
func (r *Request) Reply(code int, reason string, extra []sip.Header) {
	resp := r.Response(code, reason)
	resp.Headers = append(resp.Headers, extra...)
	r.Send(resp)
}

// Send sends a response upstream through the server transaction.
func (r *Request) Send(resp *sip.Message) {
	code := resp.StatusCode
	r.mu.Lock()
	if r.replied >= 200 && !(code/100 == 2 && r.In.Method == sip.MethodInvite) {
		r.mu.Unlock()
		return
	}
	if code >= 200 && r.replied < 200 {
		r.replied = code
		r.sent = resp
	}
	r.mu.Unlock()
	if r.HideUpstream || r.FromHidden {
		if h := r.Node.E.Hider.Load(); h != nil {
			r.hideResponse(h, resp)
		}
	}
	if ov := r.Node.E.Overload.Load(); ov != nil {
		ov.ask(r.In, resp)
	}
	if err := r.ST.Respond(resp); err != nil {
		r.Node.Log.Debug("response send failed", "code", code, "err", err)
	}
}

// hopKey names a next hop for overload control.
func hopKey(t transport.Target) string {
	return strings.ToLower(t.Proto) + "|" + t.Addr.String()
}

// Discard ends the request without answering it: the sender is banned, or
// is being ignored. Nothing more is sent for it, retransmissions included.
func (r *Request) Discard() {
	r.mu.Lock()
	r.discarded = true
	r.mu.Unlock()
	r.ST.Terminate()
}

// Target describes one forwarding destination.
type Target struct {
	URI         string              // new Request-URI ("" keeps the current one)
	NextHop     string              // outbound proxy URI, overrides Route/R-URI
	Dst         *transport.Target   // resolved destination, overrides everything
	Listener    *transport.Listener // source listener (default: by protocol and family)
	RouteSource *sip.URI            // prefer the matching local Record-Route when forwarding a dialog
	Routes      []string            // Route values pushed on top, first is topmost
	// RecordRoute adds our Record-Route (two when the request changes
	// listener). RRParams are appended to our URI (";orig", ";ftag=...").
	RecordRoute bool
	RRParams    string
	// RRUpstream and RRDownstream override the Record-Route URIs facing the
	// previous and the next hop (P-CSCF protected ports).
	RRUpstream   string
	RRDownstream string
	Modify       func(m *sip.Message)
	// CanSend is checked after next-hop resolution, also on DNS failover.
	// It runs on the request loop and can veto a superseded branch.
	CanSend    func() bool
	NoResponse time.Duration // overrides NodeConfig.NoResponse for this branch
	// Hide strips the request for a peer outside the trust domain
	// (topology hiding).
	Hide    bool
	Ringing time.Duration // overrides NodeConfig.Ringing
	Proto   string        // default protocol when the URI has none
	Data    any
	// ToHolder: when the next hop is a floating address of this function that
	// another node holds, that node's own address is tried first
	// (Engine.Holder). The dialog's later requests must not depend on which of
	// the two it was.
	ToHolder bool
	// ExternalDown marks a next hop outside the network: our Record-Route
	// facing it keeps the node's address (not the pool's).
	ExternalDown bool
	// Large is where the request goes instead when it is too big for one
	// datagram: the same peer over a stream (RFC 3261 §18.1.1), from
	// LargeListener. The datagram destination stays as the fallback for a
	// peer that takes no connection.
	Large         *transport.Target
	LargeListener *transport.Listener
	// DstAlts are where the request goes next, in order, when Dst does not
	// answer: the other addresses of the name Dst was resolved from (RFC
	// 3263 §4.3), as a name's other addresses are when Dst is unset.
	DstAlts []transport.Target
	// Vetted says the function chose the next hop itself, as a server it
	// is configured to send to (an application server an iFC names, the
	// I-CSCF or S-CSCF it hands requests to), not one the request named:
	// the egress guard then lets it be on loopback, or at a port of this
	// node's own address where no SIP listener of the node is, though
	// never at an address no SIP server has (egress.go).
	Vetted bool
}

// UDPLimit is the largest request sent in one datagram when the next hop
// can also be reached over a stream (RFC 3261 §18.1.1). A handset's IMS
// bearer has a small MTU (1300 to 1400 bytes), and fragments rarely get
// through it.
const UDPLimit = 1300

// ErrCancelled is returned by Forward after the caller cancelled.
var ErrCancelled = errors.New("proxy: request cancelled")

// Forward sends the request to one target as a new branch.
func (r *Request) Forward(t Target) (*Branch, error) {
	if r.Cancelled() {
		return nil, ErrCancelled
	}
	n := r.Node
	if r.IngressRRParams != "" {
		t.RecordRoute = true
		t.RRParams += r.IngressRRParams
	}
	m := r.Out.Clone()
	if t.URI != "" {
		m.RequestURI = t.URI
	}
	for i := len(t.Routes) - 1; i >= 0; i-- {
		m.Prepend(sip.HdrRoute, t.Routes[i])
	}
	dsts, err := r.Node.nextHops(r.Ctx, m, t)
	if err != nil {
		return nil, err
	}
	if dsts, err = n.permitted(m, dsts, t); err != nil {
		return nil, err
	}
	if t.CanSend != nil && !t.CanSend() {
		return nil, ErrCancelled
	}
	dst := dsts[0]
	sock := n.sourceListener(t, dst)
	// Too big for one datagram: over the stream, the datagram as the
	// fallback. Our Via and Record-Route are still to come (room for them).
	large := false
	if t.Large != nil && t.LargeListener != nil && dst.Proto == "UDP" {
		room := 120
		if t.RecordRoute {
			room += 240
		}
		if len(m.Bytes())+room > UDPLimit && n.permit(m, *t.Large, false, t.Vetted) {
			large = true
			dsts = append([]transport.Target{*t.Large}, dsts...)
			dst, sock = *t.Large, t.LargeListener
		}
	}
	if sock == nil {
		return nil, transport.ErrNoListener
	}
	ourRR := 0
	if t.RecordRoute {
		// Two entries when the request changes interface: the lower one faces
		// the previous hop, the top one the next hop.
		in := r.ST.Listener()
		pool := n.poolRR.Load()
		down := t.RRDownstream
		if down == "" {
			if pool != nil && !t.ExternalDown {
				down = poolURI(sock, *pool) + t.RRParams
			} else {
				down = sock.URI("", true) + t.RRParams
			}
		}
		up := t.RRUpstream
		if up == "" && in != nil {
			u := in.URI("", true) + t.RRParams
			if pool != nil && !r.ExternalUpstream {
				u = poolURI(in, *pool) + t.RRParams
			}
			if in != sock || t.RRDownstream != "" || u != down {
				up = u
			}
		}
		if r.HideUpstream {
			// Our entry facing the hidden peer carries what it must not see.
			if up != "" && up != down {
				up += ";" + thParam
			} else {
				down += ";" + thParam
			}
		}
		if up != "" && up != down {
			m.Prepend(sip.HdrRecordRoute, "<"+up+">")
			ourRR = 2
		} else {
			ourRR = 1
		}
		m.Prepend(sip.HdrRecordRoute, "<"+down+">")
	}
	branch := sip.NewBranch()
	via := sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, false)
	if ov := n.E.Overload.Load(); ov != nil {
		checked := r.overloadPassed
		r.overloadPassed = ""
		if ov.remote(n, dst) {
			if hop := hopKey(dst); hop != checked && ov.hold(hop, m) {
				return nil, ErrShed
			}
			via += viaMark
		}
	}
	m.Prepend(sip.HdrVia, via)
	if t.Modify != nil {
		t.Modify(m)
	}
	hide := false
	if h := n.E.Hider.Load(); h != nil && (t.Hide || r.HideOut) {
		h.hideRequest(m, sock, ourRR)
		hide = true
	}
	cfg := n.Config()
	b := &Branch{Req: m, Target: dst, Listener: sock, Data: t.Data, spec: t, alts: dsts[1:], hide: hide}
	ringing := cfg.Ringing
	if t.Ringing > 0 {
		ringing = t.Ringing
	}
	noResponse := cfg.NoResponse
	if t.NoResponse > 0 {
		noResponse = t.NoResponse
	} else if fo := time.Duration(n.E.FailoverTimeout.Load()); len(b.alts) > 0 && fo > 0 {
		noResponse = fo
		if m.Method != sip.MethodInvite {
			// Such a request is confirmed late: a next hop that waits for a
			// phone says so only after OtherTrying.
			noResponse = max(fo, n.E.TL.Timers().OtherTrying()*3/2)
		}
	}
	r.mu.Lock()
	b.ID = len(r.branches)
	r.branches = append(r.branches, b)
	r.mu.Unlock()
	ct, err := n.E.TL.Send(m, branch, sock, dst, txn.ClientEvents{
		NoResponse: noResponse, Ringing: ringing,
		// Asked when a connection has been opened for the request, which this
		// loop waits for: the CANCEL is still in its queue then.
		Wanted: func() bool { return !r.ST.Cancelled() },
		Response: func(_ *txn.ClientTx, resp *sip.Message) {
			if r.finished.Load() {
				// Nothing reads the request's events any more. A 2xx
				// repeating the answer this branch sent upstream goes up
				// again through the server transaction, as RelayLater would
				// have it; anything else is dropped.
				if resp.StatusCode/100 == 2 && r.In.Method == sip.MethodInvite {
					r.repeatAnswer(b, resp)
				}
				return
			}
			r.post(event{kind: evResponse, b: b, resp: resp})
		},
		Failure: func(_ *txn.ClientTx, err error) { r.post(event{kind: evFailure, b: b, err: err}) },
	})
	if err != nil {
		r.mu.Lock()
		b.done = true
		r.mu.Unlock()
		if large && r.ST.Cancelled() {
			return nil, ErrCancelled // while the connection was tried
		}
		if large {
			// The peer takes no connection: the datagram after all.
			n.Log.Debug("stream to the peer failed; sending the datagram", "method", r.In.Method, "peer", dst.Addr.String(), "err", err)
			t.Large = nil
			return r.Forward(t)
		}
		return nil, err
	}
	r.mu.Lock()
	b.CT = ct
	r.mu.Unlock()
	return b, nil
}

// Relay forwards along the existing Route set / Request-URI.
func (r *Request) Relay(recordRoute bool) error {
	_, err := r.Forward(Target{RecordRoute: recordRoute})
	return err
}

// ForwardOrFail forwards and replies with an error when that fails.
func (r *Request) ForwardOrFail(t Target) bool {
	if _, err := r.Forward(t); err != nil {
		r.Fail(err)
		return false
	}
	return true
}

// Fail replies to a request that could not be forwarded, as ForwardOrFail
// does: 487 when the caller cancelled it, 503 with the reason otherwise.
func (r *Request) Fail(err error) {
	if errors.Is(err, ErrCancelled) {
		r.Reply(487, "", nil)
		return
	}
	r.Node.Log.Debug("forward failed", "method", r.In.Method, "ruri", r.Out.RequestURI, "err", err)
	r.Reply(503, "Service Unavailable", []sip.Header{{Name: sip.HdrReason, Value: `SIP;cause=503;text="` + errText(err) + `"`}})
}

func errText(err error) string {
	s := err.Error()
	return strings.NewReplacer(`"`, "'", "\r", " ", "\n", " ").Replace(s)
}

// retryAlt replaces a branch whose next hop failed with one to the next
// address of the same name, when there is one.
func (r *Request) retryAlt(b *Branch) bool {
	r.mu.Lock()
	if len(b.alts) == 0 || r.cancelled || b.done {
		r.mu.Unlock()
		return false
	}
	alt, rest, spec := b.alts[0], b.alts[1:], b.spec
	r.mu.Unlock()
	spec.Dst = &alt
	spec.DstAlts = nil // the ones left are the new branch's (below)
	spec.Large = nil   // the alternative is the datagram the stream replaced
	nb, err := r.Forward(spec)
	if err != nil {
		return false
	}
	r.mu.Lock()
	nb.alts = rest
	b.done = true // replaced
	r.mu.Unlock()
	r.Node.Log.Info("next hop did not answer; trying the next address", "method", r.In.Method, "failed", b.Target.Addr.String(), "next", alt.Addr.String())
	return true
}

// nextHop resolves the destination of an outgoing request (RFC 3261 §16.6
// steps 6-7, RFC 3263).
func (n *Node) nextHop(ctx context.Context, m *sip.Message, t Target) (transport.Target, error) {
	ts, err := n.nextHops(ctx, m, t)
	if err != nil {
		return transport.Target{}, err
	}
	return ts[0], nil
}

// nextHops is nextHop with the other addresses of the name, in order.
func (n *Node) nextHops(ctx context.Context, m *sip.Message, t Target) ([]transport.Target, error) {
	ts, err := n.resolveHops(ctx, m, t)
	ts = n.E.kept(m, ts)
	if t.ToHolder || m.ToTag() != "" {
		ts = n.E.toHolder(ts)
	}
	return ts, err
}

// toHolder puts the holder's own address before a floating address that this
// process stands by for (Engine.Holder). Only for requests whose Record-Route
// says nothing new of where the dialog's next ones go: those within a dialog,
// and those with a Record-Route of their own (Target.ToHolder).
func (e *Engine) toHolder(ts []transport.Target) []transport.Target {
	if e.Holder == nil || e.TM == nil {
		return ts
	}
	for i, t := range ts {
		if t.Here {
			continue
		}
		l := e.TM.AwayListener(t.Proto, t.Addr)
		if l == nil {
			continue
		}
		if own, ok := e.Holder(l); ok && !slices.ContainsFunc(ts, func(o transport.Target) bool { return o.Proto == own.Proto && o.Addr == own.Addr }) {
			return slices.Insert(slices.Clone(ts), i, own)
		}
	}
	return ts
}

// kept marks the next hops of a hang-up that are a function of this process
// which has the call, although its address has moved to another node since. That
// node does not know the call: the function would never hear of its end, and
// hold its record, its media and its bearer for hours.
func (e *Engine) kept(m *sip.Message, ts []transport.Target) []transport.Target {
	if m.Method != sip.MethodBye || e.Keeps == nil || e.TM == nil {
		return ts
	}
	for i, t := range ts {
		if l := e.TM.AwayListener(t.Proto, t.Addr); l != nil && e.Keeps(l, m) {
			ts = slices.Clone(ts)
			ts[i].Here = true
		}
	}
	return ts
}

func (n *Node) resolveHops(ctx context.Context, m *sip.Message, t Target) ([]transport.Target, error) {
	if t.Dst != nil {
		return append([]transport.Target{*t.Dst}, t.DstAlts...), nil
	}
	hop := t.NextHop
	if hop == "" {
		if top := m.First(sip.HdrRoute); top != "" {
			a, err := sip.ParseAddr(top)
			if err != nil {
				return nil, fmt.Errorf("bad Route %q: %w", top, err)
			}
			if !a.URI.HasParam("lr") {
				// Next hop is a strict router (§16.6 step 6).
				m.Add(sip.HdrRoute, "<"+m.RequestURI+">")
				m.PopFirst(sip.HdrRoute)
				m.RequestURI = a.URI.String()
			}
			hop = a.URI.String()
		} else {
			hop = m.RequestURI
		}
	}
	u, err := sip.ParseURI(sip.StripAngle(hop))
	if err != nil {
		return nil, err
	}
	if !u.IsSIP() {
		return nil, fmt.Errorf("cannot route to %s URI", u.Scheme)
	}
	proto := t.Proto
	if proto == "" {
		proto = "UDP"
	}
	// Affinity: one user's registrations go to one node of a pool (its
	// authentication challenge is there); other requests spread by call.
	key := m.CallID()
	if m.Method == sip.MethodRegister {
		if to, err := m.ToAddr(); err == nil {
			key = to.URI.AOR()
		}
	}
	targets, err := n.E.Res.ResolveKey(ctx, &u, proto, key)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, ErrUnresolvable
	}
	return targets, nil
}

func (r *Request) safetyExpired() {
	r.stuck.Store(true)
	select {
	case r.sig <- struct{}{}:
	default:
	}
}

// loop delivers branch events until the transaction is complete. A panic
// while handling one (in OnReply or OnFailure, say) ends the request: it
// is answered 500 if nothing final went upstream, and its branches are
// cancelled.
func (r *Request) loop() {
	defer func() {
		r.finished.Store(true)
		r.cancel()
		if r.OnDone != nil {
			r.mu.Lock()
			sent := r.sent
			r.mu.Unlock()
			safe.Run(r.Node.Log, "sip request done", func() { r.OnDone(sent) })
		}
		if o := r.Node.E.Observe; o != nil {
			r.mu.Lock()
			sent := r.sent
			r.mu.Unlock()
			safe.Run(r.Node.Log, "sip observer", func() { o(r.Node, r, sent) })
		}
	}()
	safety := timerwheel.Default.AfterFunc(15*time.Minute, r.safetyExpired)
	defer safety.Stop()
	for {
		ev, more, last := r.next()
		if last != nil {
			last()
		}
		if !more {
			return
		}
		if !safe.Run(r.Node.Log, "sip request event", func() { r.handle(ev) }) {
			r.abandon()
			return
		}
	}
}

// next waits for the next event. When there is none and the request is
// over it reports false, with what is still to be done (last): the final
// response upstream if none went, or giving up on a request stuck past the
// safety limit.
func (r *Request) next() (ev event, more bool, last func()) {
	for {
		ev, more, last, wait := r.take()
		if !wait {
			return ev, more, last
		}
		<-r.sig
	}
}

// take is next without the waiting. Its lock is released by a deferred
// call: should anything here panic, the transport readers that post
// events must not find it held.
func (r *Request) take() (ev event, more bool, last func(), wait bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.q) > 0 {
		ev = r.q[0]
		r.q = r.q[1:]
		return ev, true, nil, false
	}
	if over, answer := r.overLocked(); over {
		return ev, false, answer, false
	}
	if r.stuck.Load() {
		// Repeated provisional replies can postpone Timer C past this
		// safety limit. Finish both hops instead of orphaning the server
		// transaction. Queued finals were processed first.
		cancelled := r.cancelled
		return ev, false, func() { r.giveUp(cancelled) }, false
	}
	return ev, false, nil, true
}

// overLocked reports whether the transaction is over: every branch
// finished. If nothing final went upstream (the function returned without
// replying, or every forward failed) answer sends the best branch
// response, or 487 or 500.
func (r *Request) overLocked() (over bool, answer func()) {
	for _, b := range r.branches {
		if !b.done {
			return false, nil
		}
	}
	if r.replied >= 200 || r.discarded {
		return true, nil
	}
	var best *sip.Message
	for _, b := range r.branches {
		if b.Final != nil {
			best = r.bestLocked()
			break
		}
	}
	switch {
	case r.cancelled:
		return true, func() { r.Reply(487, "", nil) }
	case best != nil:
		return true, func() { r.Send(best) }
	}
	return true, func() {
		r.Node.Log.Warn("request left unanswered; replying 500", "method", r.In.Method)
		r.Reply(500, "No Route", nil)
	}
}

// giveUp ends a request stuck past the safety limit.
func (r *Request) giveUp(cancelled bool) {
	r.Node.Log.Warn("request stuck; giving up", "method", r.In.Method, "call_id", r.In.CallID())
	if cancelled {
		r.Reply(487, "", nil)
	} else {
		r.Reply(408, "", nil)
	}
	for _, b := range r.Branches() {
		if b.CT != nil {
			b.CT.Cancel()
		}
	}
}

func (r *Request) handle(ev event) {
	switch ev.kind {
	case evAction:
		ev.action()
	case evCancel:
		r.mu.Lock()
		if r.cancelled {
			r.mu.Unlock()
			return
		}
		r.cancelled = true
		pending := []*Branch{}
		for _, b := range r.branches {
			if !b.done && b.CT != nil {
				pending = append(pending, b)
			}
		}
		noBranches := len(r.branches) == 0
		r.mu.Unlock()
		if r.OnCancel != nil {
			r.OnCancel()
		}
		for _, b := range pending {
			b.CT.Cancel()
		}
		if noBranches || len(pending) == 0 {
			r.Reply(487, "", nil)
		}
	case evFailure:
		// A next hop that has answered anything is there. It is the party
		// beyond it that did not answer in time, and asking for that party
		// by another way would ring, or deliver, twice.
		heard := ev.b.CT != nil && ev.b.CT.Heard()
		silent := errors.Is(ev.err, txn.ErrTimeout) && !errors.Is(ev.err, txn.ErrPeerGone) && !errors.Is(ev.err, txn.ErrConnLost)
		ev.b.Unsent = errors.Is(ev.err, txn.ErrUnsent)
		if !errors.Is(ev.err, txn.ErrUnsent) && !(silent && heard) {
			r.Node.E.Res.MarkDown(ev.b.Target, 30*time.Second)
		}
		// A phone that rings already would refuse the same call from another
		// node (RFC 3261 §8.2.2.2): that call has failed, and the caller can
		// place it again.
		rung := errors.Is(ev.err, txn.ErrPeerGone) && ev.b.CT != nil && ev.b.CT.Rang()
		// Otherwise the next address is tried whatever the method (RFC 3263
		// §4.3). A MESSAGE whose connection was lost is most often one that
		// the peer closed as it arrived, unread. In the rare case that only
		// the answer was lost, its text arrives twice, as it does when the
		// sender tries again by itself.
		if !rung && !(silent && heard) && r.retryAlt(ev.b) {
			return
		}
		code, reason := 408, "Request Timeout"
		if !errors.Is(ev.err, txn.ErrTimeout) {
			code, reason = 503, "Service Unavailable"
		}
		resp := sip.NewResponse(ev.b.Req, code, reason, "")
		r.handleResponse(ev.b, resp, true)
	case evResponse:
		r.handleResponse(ev.b, ev.resp, false)
	}
}

func (r *Request) handleResponse(b *Branch, resp *sip.Message, local bool) {
	code := resp.StatusCode
	invite := r.In.Method == sip.MethodInvite
	retrans2xx, ok := r.settle(b, resp, local)
	if !ok {
		return
	}
	if !local && !retrans2xx {
		if o := r.Node.E.Received; o != nil {
			o(r.Node, r, resp)
		}
	}
	up := resp
	switch {
	case code == 100:
		return
	case code < 200:
		if r.OnReply != nil && !r.OnReply(b, up) {
			return
		}
		if r.Replied() < 200 {
			r.Send(up)
		}
		return
	case code < 300:
		if retrans2xx && r.replayRefusal(b, up.ToTag()) {
			return
		}
		if retrans2xx && b.accepted != nil && b.accepted.ToTag() == up.ToTag() {
			_ = r.ST.Respond(b.accepted.Clone())
			return
		}
		if r.OnReply != nil && !r.OnReply(b, up) {
			return
		}
		r.Send(up)
		if invite {
			b.accepted = up.Clone()
		}
		if invite && !retrans2xx {
			for _, o := range r.Branches() {
				if o != b && !o.done && o.CT != nil {
					o.CT.Cancel()
				}
			}
			if b.CT != nil {
				b.CT.RelayLater(r.relayLater(b))
			}
		}
		return
	}
	// Final failure on this branch.
	if r.OnReply != nil {
		r.OnReply(b, up)
	}
	if r.Replied() >= 200 {
		return
	}
	best, cancelled, nBranches, failed := r.allFailed()
	if !failed {
		return
	}
	if !cancelled && r.OnFailure != nil && r.OnFailure(best) {
		r.mu.Lock()
		more := len(r.branches) > nBranches || r.replied >= 200
		r.mu.Unlock()
		if more {
			return
		}
	}
	if cancelled && best.StatusCode/100 != 6 {
		r.Reply(487, "", nil)
		return
	}
	r.Send(best)
}

// settle records a response on its branch. Every response carries our Via
// on top: received ones from the next hop, local ones (408/503) because
// they are built from our request. The message is ours alone, so it is
// stripped in place, and what topology hiding removed is restored. It
// reports whether the response is a 2xx repeated on a finished branch, and
// false for a response to ignore.
func (r *Request) settle(b *Branch, resp *sip.Message, local bool) (retrans2xx, ok bool) {
	code := resp.StatusCode
	r.mu.Lock()
	defer r.mu.Unlock()
	if b.done && !(code/100 == 2 && r.In.Method == sip.MethodInvite) {
		return false, false
	}
	retrans2xx = b.done && code/100 == 2
	if ov := r.Node.E.Overload.Load(); ov != nil && !local && ov.feedback(r.Node, b.Target, resp) {
		ov.learn(hopKey(b.Target), resp) // what the next hop asks of us, in our Via
	}
	resp.PopFirst(sip.HdrVia)
	if b.hide && !local {
		if h := r.Node.E.Hider.Load(); h != nil {
			r.unhideResponse(h, resp)
		}
	}
	if code >= 200 && !b.done {
		b.done = true
		b.Final = resp
		b.Local = local
	}
	return retrans2xx, true
}

// allFailed reports, once every branch has its final response, the best
// of them (none being a 2xx), whether the caller cancelled, and how many
// branches there were.
func (r *Request) allFailed() (best *sip.Message, cancelled bool, n int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.branches {
		if !o.done {
			return nil, false, 0, false
		}
	}
	return r.bestLocked(), r.cancelled, len(r.branches), true
}

// bestLocked picks the response to forward (RFC 3261 §16.7 step 6).
func (r *Request) bestLocked() *sip.Message {
	var best *sip.Message
	score := func(c int) int {
		switch {
		case c/100 == 6:
			return 0
		case c == 401 || c == 407:
			return 10
		case c == 486 || c == 600:
			return 11
		case c == 484 || c == 485 || c == 415 || c == 420 || c == 488:
			return 12
		case c/100 == 3:
			return 20
		case c == 408 || c == 480:
			return 40
		case c/100 == 4:
			return 30
		case c == 503:
			return 60
		default:
			return 50
		}
	}
	var challenges []sip.Header
	for _, b := range r.branches {
		if b.Final == nil || b.Retried {
			continue
		}
		up := b.Final
		if c := up.StatusCode; c == 401 || c == 407 {
			for _, h := range up.Headers {
				if h.Name == sip.HdrWWWAuthenticate || h.Name == sip.HdrProxyAuthenticate {
					challenges = append(challenges, h)
				}
			}
		}
		if best == nil || score(up.StatusCode) < score(best.StatusCode) {
			best = up
		}
	}
	if best == nil {
		return sip.NewResponse(r.In, 408, "Request Timeout", r.ST.ToTag())
	}
	if (best.StatusCode == 401 || best.StatusCode == 407) && len(challenges) > 1 {
		best = best.Clone()
		best.Del(sip.HdrWWWAuthenticate)
		best.Del(sip.HdrProxyAuthenticate)
		best.Headers = append(best.Headers, challenges...)
	}
	return best
}

// ---------------------------------------------------------------- ACK

// Ack is an end-to-end ACK being routed statelessly.
type Ack struct {
	Node         *Node
	In           *sip.Message
	Out          *sip.Message
	PoppedRoutes []sip.Addr
	hideOut      bool
	before       *sip.Message // handleAck
	attempt      ackAttempt
}

// HandleAck implements txn.RequestHandler.
func (n *Node) HandleAck(m *sip.Message) { n.handleAck(m, nil, firstAck) }

// handleAck routes an ACK. One that is dealt with for the second time (AcksAgain)
// has the body that this node gave it before, if it did: a session description
// that answered an offer then would be taken for an offer now.
func (n *Node) handleAck(m, before *sip.Message, attempt ackAttempt) {
	defer safe.Recover(n.Log, "sip ACK")
	a := &Ack{Node: n, In: m, Out: m.Clone(), before: before, attempt: attempt}
	if before != nil {
		a.Out.SetBody("", nil)
		a.Out.Del(sip.HdrContentEncoding)
	}
	if mf := m.MaxForwards(); mf == 0 {
		return
	} else if mf > 0 {
		a.Out.Set(sip.HdrMaxForwards, strconv.Itoa(mf-1))
	}
	r := &Request{Node: n, Out: a.Out}
	r.preprocessRoutes()
	a.PoppedRoutes, a.hideOut = r.PoppedRoutes, r.HideOut
	n.Fn.OnAck(a)
}

// PoppedParam returns a parameter of the popped Route entries.
func (a *Ack) PoppedParam(name string) (string, bool) {
	for i := range a.PoppedRoutes {
		if v, ok := a.PoppedRoutes[i].URI.Param(name); ok {
			return v, true
		}
	}
	return "", false
}

// Forward relays the ACK statelessly (a new Via with a branch derived from
// the incoming one, so retransmissions map to the same branch).
func (a *Ack) Forward(t Target) error {
	m := a.Out
	if a.before != nil {
		m.SetBody(a.before.Get(sip.HdrContentType), a.before.Body)
		if v := a.before.Get(sip.HdrContentEncoding); v != "" {
			m.Set(sip.HdrContentEncoding, v)
		}
	}
	if t.URI != "" {
		m.RequestURI = t.URI
	}
	for i := len(t.Routes) - 1; i >= 0; i-- {
		m.Prepend(sip.HdrRoute, t.Routes[i])
	}
	dsts, err := a.Node.nextHops(context.Background(), m, t)
	if err != nil {
		return err
	}
	if dsts, err = a.Node.permitted(m, dsts, t); err != nil {
		return err
	}
	// Not to a node that is known to have stopped: nothing would send it again. If
	// that became known only while the function chose the way, it chooses anew.
	e, stands := a.Node.E, 0
	if e.TL.IsGone(dsts[0].Addr) && !(e.OfEmergency != nil && e.OfEmergency(a.In)) {
		stands = slices.IndexFunc(dsts, func(d transport.Target) bool { return !e.TL.IsGone(d.Addr) })
	}
	if stands < 0 {
		if a.attempt != lastAck {
			e.acks.retryLast(a)
		}
		return txn.ErrPeerGone
	}
	dst := dsts[stands]
	sock := a.Node.sourceListener(t, dst)
	if sock == nil {
		return transport.ErrNoListener
	}
	in, _ := a.In.TopVia()
	branch := sip.MagicCookie + "a" + shortHash(in.Branch()+a.Node.Fn.Name())
	m.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, false))
	if t.Modify != nil {
		t.Modify(m)
	}
	if h := a.Node.E.Hider.Load(); h != nil && (a.hideOut || t.Hide) {
		h.hideRequest(m, sock, 0)
	}
	if e.acks.keep.Load() > 0 {
		if e.TM.IsLoopback(dst) {
			e.TL.LinkACK(a.In, m)
		} else if e.CoreAddr(dst.Addr.Addr()) {
			x := sentAck{node: a.Node, in: a.In, dst: netip.AddrPortFrom(dst.Addr.Addr().Unmap(), dst.Addr.Port()), at: time.Now()}
			if !bytes.Equal(m.Body, a.In.Body) {
				x.out = m
			}
			e.acks.add(x, a.attempt)
		}
	}
	_, err = a.Node.E.TM.Send(sock, m, dst)
	return err
}

func shortHash(s string) string {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return strconv.FormatUint(h, 36)
}

// ---------------------------------------------------------------- late 2xx

// lateSends bounds the goroutines that handle 2xx responses arriving after
// a branch's first: beyond it they are dropped, and the answerer, which
// repeats its 2xx until it is acknowledged, sends them again.
var lateSends = make(chan struct{}, 1024)

// detach runs f on a pooled goroutine if one of lateSends is free.
func detach(f func()) {
	select {
	case lateSends <- struct{}{}:
	default:
		return
	}
	gopool.Default.Go(func() {
		defer func() { <-lateSends }()
		f()
	})
}

// relayLater returns the handler for the 2xx responses that reach branch b
// once its first 2xx went upstream (RFC 6026 §7.2: they are passed to the
// proxy, which forwards them through the server transaction, now in the
// Accepted state). A retransmission goes up exactly as the answer already
// sent, with the same public SDP, identities and route set; another fork's
// answer (a new To tag) is processed like the first. The handler is called
// on the transport reader that received the response, which must not wait
// on the network, so the work is done elsewhere.
func (r *Request) relayLater(b *Branch) func(*sip.Message) {
	answers := map[string]*sip.Message{b.accepted.ToTag(): b.accepted}
	onReply := r.OnReply
	var mu sync.Mutex
	return func(resp *sip.Message) {
		detach(func() {
			mu.Lock()
			defer mu.Unlock()
			tag := resp.ToTag()
			if accepted := answers[tag]; accepted != nil {
				_ = r.ST.Respond(accepted.Clone())
				return
			}
			resp.PopFirst(sip.HdrVia)
			if b.hide {
				if h := r.Node.E.Hider.Load(); h != nil {
					r.unhideResponse(h, resp)
				}
			}
			if r.replayRefusal(b, tag) {
				return
			}
			if onReply == nil || onReply(b, resp) {
				r.Send(resp)
				answers[tag] = resp.Clone()
			}
		})
	}
}

// repeatAnswer sends a retransmitted 2xx of branch b upstream again as the
// answer b sent. It is for a branch without RelayLater, once the request
// loop has finished; b.accepted was set before the loop finished.
func (r *Request) repeatAnswer(b *Branch, resp *sip.Message) {
	accepted := b.accepted
	if accepted == nil || accepted.ToTag() != resp.ToTag() {
		return
	}
	detach(func() { _ = r.ST.Respond(accepted.Clone()) })
}

// ---------------------------------------------------------------- UAC

// NewRequest builds a locally originated out-of-dialog request.
func NewRequest(method, ruri, from, to, callID string, cseq int) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri, Headers: make([]sip.Header, 0, 12)}
	m.Headers = append(m.Headers,
		sip.Header{Name: sip.HdrMaxForwards, Value: "70"},
		sip.Header{Name: sip.HdrFrom, Value: from},
		sip.Header{Name: sip.HdrTo, Value: to},
		sip.Header{Name: sip.HdrCallID, Value: callID},
		sip.Header{Name: sip.HdrCSeq, Value: strconv.Itoa(cseq) + " " + method})
	return m
}

// SendRequest sends a locally originated request from this node and waits
// for its final response. The request's Route set (if any) decides the next
// hop, otherwise the Request-URI, unless nextHop is given. Those can be
// another party's (a reg-event NOTIFY goes to the Contact and the route
// set of the SUBSCRIBE), so the egress guard holds the destination to
// every rule, as NextHop does (ErrRefused).
func (n *Node) SendRequest(ctx context.Context, m *sip.Message, nextHop string, timeout time.Duration) (*sip.Message, error) {
	return n.sendRequest(ctx, m, Target{NextHop: nextHop}, timeout)
}

// SendRequestVetted is SendRequest for a request to a server the function
// is configured to send to (Target.Vetted): an application server an iFC
// names, a trunk, the S-CSCF of a registration's Service-Route. That
// server may be on loopback, or at a port of this node's own address, but
// never at an address no SIP server has.
func (n *Node) SendRequestVetted(ctx context.Context, m *sip.Message, nextHop string, timeout time.Duration) (*sip.Message, error) {
	return n.sendRequest(ctx, m, Target{NextHop: nextHop, Vetted: true}, timeout)
}

// SendRequestFrom is SendRequestVetted for a server that knows this node by the
// address of listener l.
func (n *Node) SendRequestFrom(ctx context.Context, m *sip.Message, l *transport.Listener, timeout time.Duration) (*sip.Message, error) {
	return n.sendRequest(ctx, m, Target{Listener: l, Vetted: true}, timeout)
}

func (n *Node) sendRequest(ctx context.Context, m *sip.Message, t Target, timeout time.Duration) (*sip.Message, error) {
	dst, err := n.NextHopTo(ctx, m, t)
	if err != nil {
		return nil, err
	}
	if t.Listener != nil {
		return n.SendRequestVia(m, t.Listener, dst, timeout)
	}
	return n.SendRequestTo(m, dst, timeout)
}

// NextHop resolves where a request this node originates goes: its top
// Route, otherwise its Request-URI (RFC 3261 §8.1.2, RFC 3263). Those are
// often another party's (a route set and a remote target learnt in a
// dialog), so the egress guard holds the destination to every rule, as it
// does a relayed request's (ErrRefused).
func (n *Node) NextHop(ctx context.Context, m *sip.Message) (transport.Target, error) {
	return n.NextHopTo(ctx, m, Target{})
}

// NextHopTo is NextHop for a request sent as t says: through t.NextHop,
// over t.Proto, or to t.Dst when set, and to a server t marks Vetted (one
// the function is configured to use) on loopback or at a port of this
// node's own address as well.
func (n *Node) NextHopTo(ctx context.Context, m *sip.Message, t Target) (transport.Target, error) {
	dsts, err := n.NextHops(ctx, m, t)
	if err != nil {
		return transport.Target{}, err
	}
	return dsts[0], nil
}

// NextHops lists, in order, where Forward would send a request as t says:
// the destinations its next hop resolves to, less those the egress guard
// refuses (counted, ErrRefused when none is left). Like Forward it
// rewrites m for a next hop that is a strict router (RFC 3261 §16.6 step
// 6). A function that checks where a request goes before it forwards
// pins those it keeps (Target.Dst and DstAlts), so they are not resolved
// and counted again.
func (n *Node) NextHops(ctx context.Context, m *sip.Message, t Target) ([]transport.Target, error) {
	dsts, err := n.nextHops(ctx, m, t)
	if err != nil {
		return nil, err
	}
	return n.permitted(m, dsts, t)
}

// SendRequestTo sends a locally originated request to a resolved target.
func (n *Node) SendRequestTo(m *sip.Message, dst transport.Target, timeout time.Duration) (*sip.Message, error) {
	return n.SendRequestVia(m, n.Listener(dst.Proto, dst.Addr.Addr()), dst, timeout)
}

// SendRequestVia sends a locally originated request from a given listener
// (a P-CSCF's protected client port, say). The target is one NextHop or
// NextHopTo resolved, which the egress guard has checked as the function
// asked, or one the function checked itself (the flow a handset
// registered over): it is held only to the rule nothing waives, that no
// request goes to an address no SIP server has (ErrRefused).
func (n *Node) SendRequestVia(m *sip.Message, sock *transport.Listener, dst transport.Target, timeout time.Duration) (*sip.Message, error) {
	if sock == nil {
		return nil, transport.ErrNoListener
	}
	if !n.permit(m, dst, false, true) {
		return nil, ErrRefused
	}
	branch := sip.NewBranch()
	m.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, true))
	return n.E.TL.Request(m, branch, sock, dst, timeout)
}
