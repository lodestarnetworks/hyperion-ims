// Package txn implements the RFC 3261 §17 transaction layer (with the
// RFC 6026 Accepted state) over sharded tables, so request/response matching
// scales across cores without a global lock.
package txn

import (
	"hash/maphash"
	"log/slog"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/stripe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Timers holds the RFC 3261 timer base values.
type Timers struct {
	T1 time.Duration // RTT estimate, 500ms
	T2 time.Duration // max retransmit interval for non-INVITE, 4s
	T4 time.Duration // max time a message stays in the network, 5s
	// NoResponse bounds the wait for any response (Timer B / F). Mobile
	// terminating calls need room for paging, so the default is 64*T1 = 32s.
	NoResponse time.Duration
	// Linger is how long a finished transaction stays to absorb
	// retransmissions (Timers D, J, L, M; Kamailio's wt_timer). 0 keeps the
	// RFC 3261 values (32s), which costs memory at high call rates.
	Linger time.Duration
}

// DefaultTimers returns RFC 3261 defaults (Linger 0: 64*T1).
func DefaultTimers() Timers {
	return Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, NoResponse: 32 * time.Second}
}

// RequestHandler receives new server transactions and stateless requests.
type RequestHandler interface {
	// HandleRequest is called on a new goroutine for each new server
	// transaction, after the ACKs that its sender sent before it (ackOrder).
	HandleRequest(st *ServerTx)
	// HandleAck is called (on a new goroutine) for an ACK that matches no
	// server transaction: the end-to-end ACK of a 2xx.
	HandleAck(m *sip.Message)
}

// Stats counts transaction events.
type Stats struct {
	ServerCreated, ClientCreated, Retransmissions, RxRetransmissions, Timeouts, StrayResponses, Absorbed stripe.Counter
	// DatagramAnswers are responses taken although they came as datagrams
	// to requests sent over a connection (ClientTx.answers).
	DatagramAnswers stripe.Counter
	// ConnResent are requests sent again because the connection they went
	// on closed before anything came back, and ConnLost those given up for
	// the same reason (ClientTx.connLost).
	ConnResent, ConnLost stripe.Counter
	// PeerGone are requests ended because their next hop had failed.
	PeerGone stripe.Counter
	// ACKYields counts scheduling opportunities granted during bursts of
	// local acknowledgements. An expired wait alone cannot prove an overtake.
	ACKYields, ACKWaitExpired stripe.Counter
}

// wait returns the linger time replacing an RFC 3261 64*T1 wait.
func (t Timers) wait() time.Duration {
	if t.Linger > 0 {
		return t.Linger
	}
	return 64 * t.T1
}

// Layer owns all transactions.
type Layer struct {
	gone         atomic.Pointer[map[netip.AddrPort]bool] // SetGone
	TM           *transport.Manager
	Log          *slog.Logger
	Stats        Stats
	timers       atomic.Pointer[Timers]
	gate         admission
	draining     atomic.Bool
	noCallsMu    sync.Mutex
	noCalls      atomic.Pointer[map[netip.Addr]bool] // TakeNoCalls
	drainRefused atomic.Uint64
	invites      atomic.Int64

	srv  shards[*ServerTx]
	cli  shards[*ClientTx]
	acks ackOrder

	// Peer, when set, reports whether an address is where another live node of
	// the cluster takes SIP.
	Peer func(at netip.AddrPort) bool

	// ServerHeader is added to locally generated responses when set.
	ServerHeader atomic.Pointer[string]

	// StillTakes, when set, reports whether a new call from the network is let in
	// during a drain, as no other node can take it yet.
	StillTakes func(m *sip.Message) bool

	// datagramPeers are the addresses whose datagram answers have been
	// logged: the first from each is.
	datagramPeers addrSet
	// exported is done once the layer's counts are metrics (ExportOnce).
	exported sync.Once
}

// ExportOnce runs f the first time it is called. f makes the layer's
// counts metrics, which must happen once however often settings are
// applied.
func (l *Layer) ExportOnce(f func()) { l.exported.Do(f) }

// NewLayer creates a transaction layer.
func NewLayer(tm *transport.Manager, log *slog.Logger) *Layer {
	if log == nil {
		log = slog.Default()
	}
	l := &Layer{TM: tm, Log: log.With("component", "txn")}
	t := DefaultTimers()
	l.timers.Store(&t)
	l.SetLimits(Limits{})
	l.srv.init()
	l.cli.init()
	return l
}

// SetTimers replaces the timer values (applies to new transactions).
func (l *Layer) SetTimers(t Timers) {
	d := DefaultTimers()
	if t.T1 <= 0 {
		t.T1 = d.T1
	}
	if t.T2 <= 0 {
		t.T2 = d.T2
	}
	if t.T4 <= 0 {
		t.T4 = d.T4
	}
	if t.NoResponse <= 0 {
		t.NoResponse = 64 * t.T1
	}
	if t.Linger < 0 {
		t.Linger = 0
	}
	l.timers.Store(&t)
}

// Timers returns the current timer values.
func (l *Layer) Timers() Timers { return *l.timers.Load() }

// OtherTrying is how long a request other than INVITE has been without an
// answer when it gets a 100: when a client's retransmissions have slowed down
// to one every T2 (RFC 4320 §4.1).
func (t Timers) OtherTrying() time.Duration { return 7 * t.T1 }

// Counts returns the number of live server and client transactions.
func (l *Layer) Counts() (int, int) { return l.srv.count(), l.cli.count() }

// ---------------------------------------------------------------- shards

const nShards = 256

type shard[T any] struct {
	mu sync.Mutex
	m  map[string]T
}

type shards[T comparable] struct {
	seed maphash.Seed
	s    [nShards]shard[T]
}

func (s *shards[T]) init() {
	s.seed = maphash.MakeSeed()
	for i := range s.s {
		s.s[i].m = make(map[string]T, 64)
	}
}

func (s *shards[T]) of(key string) *shard[T] {
	return &s.s[maphash.String(s.seed, key)%nShards]
}

func (s *shards[T]) get(key string) (T, bool) {
	sh := s.of(key)
	sh.mu.Lock()
	v, ok := sh.m[key]
	sh.mu.Unlock()
	return v, ok
}

// getOrPut returns the existing value or stores the new one. The shard
// stays locked while mk runs, so it is unlocked by a deferred call: a
// panic in mk must not leave a 256th of all transactions locked.
func (s *shards[T]) getOrPut(key string, mk func() T) (T, bool) {
	sh := s.of(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if v, ok := sh.m[key]; ok {
		return v, false
	}
	v := mk()
	var zero T
	if v == zero {
		return zero, false
	}
	sh.m[key] = v
	return v, true
}

// Remove only this transaction. A late timer must never erase a
// successor that happens to have the same key or release its budget.
func (s *shards[T]) del(key string, expected T) bool {
	sh := s.of(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if current, ok := sh.m[key]; !ok || current != expected {
		return false
	}
	delete(sh.m, key)
	return true
}

func (s *shards[T]) count() int {
	n := 0
	for i := range s.s {
		s.s[i].mu.Lock()
		n += len(s.s[i].m)
		s.s[i].mu.Unlock()
	}
	return n
}

// ---------------------------------------------------------------- keys

// serverKey implements RFC 3261 §17.2.3 matching, with an RFC 2543 fallback.
func serverKey(m *sip.Message, method string) string {
	via, ok := m.TopVia()
	if !ok {
		return ""
	}
	if method == sip.MethodAck {
		method = sip.MethodInvite
	}
	br := via.Branch()
	if strings.HasPrefix(br, sip.MagicCookie) {
		return br + "|" + strings.ToLower(via.SentBy()) + "|" + method
	}
	num, _, _ := m.CSeq()
	return "2543|" + m.CallID() + "|" + m.FromTag() + "|" + strconv.FormatUint(uint64(num), 10) + "|" + via.SentBy() + "|" + method
}

func clientKey(branch, method string) string {
	if method == sip.MethodAck {
		method = sip.MethodInvite
	}
	return branch + "|" + method
}

// ---------------------------------------------------------------- receive

// Receive is the transport handler for one SIP function: requests go to h,
// responses to their client transactions.
func (l *Layer) Receive(h RequestHandler, m *sip.Message) {
	if !m.IsRequest() {
		l.receiveResponse(m)
		return
	}
	if err := m.Validate(); err != nil {
		if m.Recv != nil {
			l.Log.Debug("invalid request dropped", "err", err, "src", m.Recv.Src.String())
		}
		if m.Method != sip.MethodAck && m.Get(sip.HdrVia) != "" {
			l.respondStateless(m, 400, "Bad Request ("+err.Error()+")", 0)
		}
		return
	}
	fixVia(m)
	switch m.Method {
	case sip.MethodAck:
		if st, ok := l.srv.get(serverKey(m, sip.MethodAck)); ok && st.ackAbsorbs(m) {
			l.Stats.Absorbed.Add(1)
			return
		}
		local := m.Recv != nil && m.Recv.Loopback
		l.DispatchAck(m, func() { h.HandleAck(m) })
		// A co-located sender can fill the run queues before handlers get
		// CPU time. Yield only during a burst, never wait for another call.
		if local && l.acks.congested() {
			l.Stats.ACKYields.Add(1)
			runtime.Gosched()
		}
		return
	case sip.MethodCancel:
		l.receiveCancel(h, m)
		return
	}
	key := serverKey(m, m.Method)
	if key == "" {
		return
	}
	if l.leftToOthers(key, m) {
		return
	}
	st, created := l.acceptServer(key, m)
	if st == nil {
		l.respondStateless(m, 503, "Service Unavailable", l.gate.limits.Load().retryAfter(m, key))
		return
	}
	if !created {
		l.Stats.RxRetransmissions.Add(1)
		st.retransmission(m)
		return
	}
	l.Stats.ServerCreated.Add(1)
	// Even a reliable hop needs to distinguish a slow downstream request
	// from an unresponsive proxy (RFC 3261 §17.2.1). For other requests than
	// INVITE a 100 may not come before it can no longer hold up the final
	// answer, and must come then (RFC 4320 §4.1).
	trying := 200 * time.Millisecond
	if !st.invite {
		trying = l.Timers().OtherTrying()
	}
	// The timer callback reads and clears trying under the transaction lock.
	st.mu.Lock()
	st.trying = after(trying, st.autoTrying)
	st.mu.Unlock()
	acks := l.acks.before(m)
	gopool.Default.Go(func() {
		if acks != nil {
			deadline := time.Now().Add(ackWait)
			if handle := l.acks.take(acks); handle != nil {
				// Already scheduled, but no worker has started this ACK. Give it
				// this worker. The waiting transaction keeps its original deadline
				// and can proceed independently, even if the handler blocks.
				gopool.Default.Go(func() { l.afterACKs(acks, deadline, h, st) })
				handle()
				return
			}
			l.afterACKs(acks, deadline, h, st)
			return
		}
		defer st.work.release()
		l.handle(h, st)
	})
}

func (l *Layer) afterACKs(a *acksOf, deadline time.Time, h RequestHandler, st *ServerTx) {
	defer st.work.release()
	l.awaitACKs(a.over, time.Until(deadline))
	l.handle(h, st)
}

// handle runs the transaction user for a new request. Should it panic, the
// request is answered 500 unless it has had its final response, so that
// the sender does not wait for one that never comes.
func (l *Layer) handle(h RequestHandler, st *ServerTx) {
	req := st.request()
	defer safe.Handle(l.Log, "sip request handler", func(any) {
		if req != nil && !st.FinalSent() {
			_ = st.Respond(sip.NewResponse(req, 500, "Server Internal Error", st.ToTag()))
		}
	})
	h.HandleRequest(st)
}

// fixVia adds received and fills rport on the top Via (RFC 3261 §18.2.1,
// RFC 3581) so responses retrace the path the request actually took.
func fixVia(m *sip.Message) {
	if m.Recv == nil {
		return
	}
	via, ok := m.TopVia()
	if !ok {
		return
	}
	src := m.Recv.Src
	ip := src.Addr().String()
	changed := false
	if a, err := netip.ParseAddr(via.HostAddrStr()); err != nil || a.Unmap() != src.Addr() {
		via.Params = sip.SetParam(via.Params, "received", ip)
		changed = true
	}
	if v, has := via.Param("rport"); has && v == "" {
		via.Params = sip.SetParam(via.Params, "rport", strconv.Itoa(int(src.Port())))
		if !changed {
			via.Params = sip.SetParam(via.Params, "received", ip)
		}
		changed = true
	}
	if changed {
		m.ReplaceFirst(sip.HdrVia, via.String())
	}
}

func (l *Layer) receiveCancel(h RequestHandler, m *sip.Message) {
	key := serverKey(m, sip.MethodCancel)
	cst, created := l.acceptServer(key, m)
	if cst == nil {
		// Even if both the base and dialog reserve are full, cancellation
		// must release its existing INVITE. No new transaction is retained.
		inv, ok := l.srv.get(serverKey(m, sip.MethodInvite))
		if !ok {
			l.respondStateless(m, 481, "", 0)
			return
		}
		if target, sock := ResponseTarget(m); sock != nil {
			l.reply(sock, sip.NewResponse(m, 200, "", inv.ToTag()), target)
		}
		inv.cancelled(m)
		return
	}
	if !created {
		cst.retransmission(m)
		return
	}
	inv, ok := l.srv.get(serverKey(m, sip.MethodInvite))
	if !ok {
		cst.Respond(sip.NewResponse(m, 481, "", ""))
		return
	}
	cst.Respond(sip.NewResponse(m, 200, "", inv.ToTag()))
	inv.cancelled(m)
}

// respondStateless answers a request without creating a transaction.
func (l *Layer) respondStateless(req *sip.Message, code int, reason string, retryAfter int) {
	fixVia(req)
	resp := sip.NewResponse(req, code, reason, sip.NewTag())
	if retryAfter > 0 {
		resp.Add(sip.HdrRetryAfter, strconv.Itoa(retryAfter))
	}
	t, sock := ResponseTarget(req)
	if sock == nil {
		return
	}
	l.reply(sock, resp, t)
}

// reply sends a response from the goroutine of the transport reader that
// delivered the request, which must not wait on the network: in memory to
// a co-located function, otherwise with Post.
func (l *Layer) reply(sock *transport.Listener, resp *sip.Message, t transport.Target) {
	if l.TM.IsLoopback(t) {
		_, _ = l.TM.Send(sock, resp, t)
		return
	}
	_ = l.TM.Post(sock, resp.Bytes(), t)
}

// ResponseTarget computes where a response to req goes (RFC 3261 §18.2.2,
// RFC 3581) and the listener to send it from.
func ResponseTarget(req *sip.Message) (transport.Target, *transport.Listener) {
	var sock *transport.Listener
	if req.Recv == nil {
		return transport.Target{}, nil
	}
	sock, _ = req.Recv.Socket.(*transport.Listener)
	t := transport.Target{Proto: req.Recv.Proto, Addr: req.Recv.Src, Loopback: req.Recv.Loopback}
	if c, ok := req.Recv.Conn.(*transport.Conn); ok {
		// The response goes over the connection the request came on. Should
		// that one have closed, RFC 3261 §18.2.2 has a new one opened to the
		// received address and the Via's sent-by port (or the transport's
		// default), where the peer listens; never to the source port, which
		// was the peer's own end of the closed connection.
		t.Conn = c
		if via, ok := req.TopVia(); ok {
			port := via.Port
			if port == 0 {
				port = 5060
				if t.Proto == "TLS" || t.Proto == "WSS" {
					port = 5061
				}
			}
			t.Addr = netip.AddrPortFrom(req.Recv.Src.Addr(), uint16(port))
		}
		return t, sock
	}
	// IPsec-3GPP uses paired UE and P-CSCF ports. Sending a response
	// to a different Via port would miss the reverse XFRM policy.
	if sock != nil && sock.Cfg.ReplyToSource != nil && sock.Cfg.ReplyToSource(req.Recv.Local, req.Recv.Src) {
		return t, sock
	}
	via, ok := req.TopVia()
	if !ok {
		return t, sock
	}
	if rp, has := via.Param("rport"); has && rp != "" {
		return t, sock
	}
	port := via.Port
	if port == 0 {
		port = 5060
	}
	t.Addr = netip.AddrPortFrom(req.Recv.Src.Addr(), uint16(port))
	return t, sock
}

// receiveResponse hands a response to its client transaction. One that
// matches none, or whose top Via is not the one the transaction's request
// carried, is discarded (RFC 3261 §18.1.2 as RFC 6026 §8.10 has it: only a
// stateless proxy forwards such a response). In particular it is never
// sent on to the address its next Via names, which its sender chose.
func (l *Layer) receiveResponse(m *sip.Message) {
	via, ok := m.TopVia()
	if !ok {
		return
	}
	method := m.CSeqMethod()
	ct, found := l.cli.get(clientKey(via.Branch(), method))
	ok, dgram := false, false
	if found {
		ok, dgram = ct.answers(m, &via)
	}
	if !ok {
		l.Stats.StrayResponses.Add(1)
		return
	}
	if dgram {
		l.Stats.DatagramAnswers.Add(1)
		if l.datagramPeers.add(m.Recv.Src.Addr().Unmap()) {
			l.Log.Info("a response to a request sent over a connection came as a datagram from where the request went; taken",
				"src", m.Recv.Src.String(), "local", m.Recv.Local.String(), "sent_over", ct.dst.Proto, "status", m.StatusCode, "method", method)
		}
	}
	ct.receive(m)
}

// addrSet is a set of addresses that keeps to maxAddrs: once full, it
// starts again.
type addrSet struct {
	mu sync.Mutex
	m  map[netip.Addr]struct{}
}

const maxAddrs = 4096

// add adds ip and reports whether it was new.
func (s *addrSet) add(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[ip]; ok {
		return false
	}
	if s.m == nil || len(s.m) >= maxAddrs {
		s.m = make(map[netip.Addr]struct{})
	}
	s.m[ip] = struct{}{}
	return true
}

// after schedules a transaction timer on the shared timing wheel.
func after(d time.Duration, fn func()) *timerwheel.Timer { return timerwheel.Default.AfterFunc(d, fn) }
