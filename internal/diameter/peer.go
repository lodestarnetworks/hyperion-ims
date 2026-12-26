package diameter

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// PeerState follows the RFC 6733 §5.6 peer state machine (simplified: no
// election because concurrent connections to one peer are tolerated;
// requests use the one open longest, see Node.route).
type PeerState int32

const (
	StateClosed PeerState = iota
	StateWaitCEA
	StateWaitCER
	StateOpen
	StateSuspect
	StateClosing
)

func (s PeerState) String() string {
	return [...]string{"closed", "wait-cea", "wait-cer", "open", "suspect", "closing"}[s]
}

// ErrPeerClosed is returned for requests pending on a connection that closed.
var ErrPeerClosed = errors.New("diameter: peer connection closed")

// ErrNoRoute is returned when no open peer can carry a request.
var ErrNoRoute = errors.New("diameter: no route to destination")

// Peer is one transport connection to a Diameter peer.
type Peer struct {
	node       *Node
	conn       net.Conn
	Transport  string
	Initiator  bool
	Config     *PeerConfig
	RemoteAddr string
	log        atomic.Pointer[slog.Logger] // named after the peer once it is known

	remoteIPs []netip.Addr // where the connection comes from (each address of an SCTP association)
	localIPs  []netip.Addr // this end's addresses, advertised as Host-IP-Address

	state atomic.Int32

	mu            sync.Mutex
	host, realm   string
	product       string
	vendorID      uint32
	originStateID uint32
	apps          map[uint32]bool
	pending       map[uint32]chan *Message
	hbh           uint32
	openedAt      time.Time
	dwPending     bool
	dwMisses      int
	discCause     int64

	lastRx  atomic.Int64
	rxCount atomic.Uint64
	txCount atomic.Uint64

	wturn     chan struct{} // held while a message is written (see send)
	done      chan struct{}
	closeOnce sync.Once
	slot      *inboundSlot // the listener's count of this connection, if inbound
}

// newPeer wraps a connection, or returns nil when its transport is already
// gone: an SCTP association that was shut down or aborted before it was
// accepted, or just after it was set up, has no peer addresses left, and
// its RemoteAddr is nil.
func newPeer(n *Node, conn net.Conn, transport string, initiator bool, pc *PeerConfig) *Peer {
	ra := conn.RemoteAddr()
	if ra == nil {
		return nil
	}
	p := &Peer{
		node:       n,
		conn:       conn,
		Transport:  transport,
		Initiator:  initiator,
		Config:     pc,
		RemoteAddr: ra.String(),
		remoteIPs:  addrIPs(ra),
		localIPs:   addrIPs(conn.LocalAddr()),
		pending:    map[uint32]chan *Message{},
		hbh:        rand.Uint32(),
		wturn:      make(chan struct{}, 1),
		done:       make(chan struct{}),
		discCause:  -1,
	}
	p.log.Store(n.log.With("peer_addr", p.RemoteAddr, "transport", transport))
	p.lastRx.Store(time.Now().UnixNano())
	return p
}

// logger returns the connection's logger.
func (p *Peer) logger() *slog.Logger { return p.log.Load() }

// State returns the current peer state.
func (p *Peer) State() PeerState { return PeerState(p.state.Load()) }

// setState changes the state and tells the observer. The observer runs on
// whatever goroutine changes the state, timers' included, so a panic in it
// is contained here.
func (p *Peer) setState(s PeerState) {
	if PeerState(p.state.Swap(int32(s))) != s && p.node.hooks.OnPeerState != nil {
		safe.Run(p.logger(), "diameter peer state hook", func() { p.node.hooks.OnPeerState(p) })
	}
}

// Host returns the peer's Origin-Host learned during capabilities exchange.
func (p *Peer) Host() string { p.mu.Lock(); defer p.mu.Unlock(); return p.host }

// Realm returns the peer's Origin-Realm.
func (p *Peer) Realm() string { p.mu.Lock(); defer p.mu.Unlock(); return p.realm }

// Supports reports whether an application was negotiated with this peer.
func (p *Peer) Supports(app uint32) bool {
	if app == AppCommon {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.apps[app]
}

// Open reports whether the peer can carry application traffic.
func (p *Peer) Open() bool { return p.State() == StateOpen }

// Done is closed when the connection terminates.
func (p *Peer) Done() <-chan struct{} { return p.done }

// PeerInfo is a snapshot of a peer for status reporting.
type PeerInfo struct {
	Host          string    `json:"host"`
	Realm         string    `json:"realm"`
	Address       string    `json:"address"`
	Transport     string    `json:"transport"`
	State         string    `json:"state"`
	Initiator     bool      `json:"initiator"`
	Configured    bool      `json:"configured"`
	Applications  []string  `json:"applications"`
	Product       string    `json:"product,omitempty"`
	OriginStateID uint32    `json:"origin_state_id,omitempty"`
	OpenedAt      time.Time `json:"opened_at,omitempty"`
	LastActivity  time.Time `json:"last_activity,omitempty"`
	RxMessages    uint64    `json:"rx_messages"`
	TxMessages    uint64    `json:"tx_messages"`
}

// Info returns a status snapshot.
func (p *Peer) Info() PeerInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	var apps []string
	for id := range p.apps {
		if id != AppCommon {
			apps = append(apps, AppName(id))
		}
	}
	sort.Strings(apps)
	return PeerInfo{
		Host: p.host, Realm: p.realm, Address: p.RemoteAddr, Transport: p.Transport,
		State: p.State().String(), Initiator: p.Initiator, Configured: p.Config != nil,
		Applications: apps, Product: p.product, OriginStateID: p.originStateID,
		OpenedAt: p.openedAt, LastActivity: time.Unix(0, p.lastRx.Load()),
		RxMessages: p.rxCount.Load(), TxMessages: p.txCount.Load(),
	}
}

// write sends a message the connection itself needs (an answer, a
// watchdog, the capabilities exchange), waiting for its turn at most as
// long as a write may take.
func (p *Peer) write(m *Message) error {
	ctx, cancel := context.WithTimeout(context.Background(), p.node.cfg.WriteTimeout)
	defer cancel()
	return p.send(ctx, m)
}

// send serialises and sends one message. Writers take turns, and one
// waiting for its turn gives up when ctx ends or the connection closes, so
// that nobody waits behind a stalled peer for longer than its caller can.
// The write itself is bounded by Config.WriteTimeout; when it fails the
// connection is closed and its requests fail over (a message written in
// part cannot be taken back).
func (p *Peer) send(ctx context.Context, m *Message) error {
	b := m.Encode()
	select {
	case p.wturn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		return ErrPeerClosed
	}
	err := p.conn.SetWriteDeadline(time.Now().Add(p.node.cfg.WriteTimeout))
	if err == nil {
		_, err = p.conn.Write(b)
	}
	<-p.wturn
	if err != nil {
		p.logger().Warn("diameter write failed", "err", err)
		p.close()
		return err
	}
	p.txCount.Add(1)
	if h := p.node.hooks.OnMessage; h != nil {
		h(false, p, m)
	}
	return nil
}

// roundTrip sends a request on this connection and waits for its answer.
func (p *Peer) roundTrip(ctx context.Context, m *Message, force bool) (*Message, error) {
	ch := make(chan *Message, 1)
	p.mu.Lock()
	if !force && p.State() != StateOpen {
		p.mu.Unlock()
		return nil, ErrPeerClosed
	}
	p.hbh++
	m.HopByHop = p.hbh
	p.pending[m.HopByHop] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, m.HopByHop)
		p.mu.Unlock()
	}()
	if err := p.send(ctx, m); err != nil {
		return nil, err
	}
	select {
	case a := <-ch:
		return a, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.done:
		return nil, ErrPeerClosed
	}
}

func (p *Peer) close() {
	p.closeOnce.Do(func() {
		p.setState(StateClosed)
		close(p.done)
		p.slot.exchanged()
		_ = p.conn.Close()
		p.node.removePeer(p)
		p.logger().Info("diameter peer disconnected", "host", p.Host())
	})
}

// readLoop processes inbound messages until the connection fails. A panic
// while handling one ends only this connection.
func (p *Peer) readLoop() {
	defer p.close()
	defer safe.Recover(p.logger(), "diameter reader")
	limit := maxCapabilitiesSize // the first message is the CER or CEA
	for {
		raw, err := readMessage(p.conn, limit)
		limit = MaxMessageSize
		if err != nil {
			select {
			case <-p.done:
			default:
				if !errors.Is(err, net.ErrClosed) {
					p.logger().Debug("diameter read ended", "err", err)
				}
			}
			return
		}
		p.lastRx.Store(time.Now().UnixNano())
		p.rxCount.Add(1)
		m, derr := Decode(raw)
		if m == nil {
			p.logger().Warn("diameter decode failed; closing", "err", derr)
			return
		}
		if h := p.node.hooks.OnMessage; h != nil {
			h(true, p, m)
		}
		if m.IsRequest() {
			p.node.handleRequest(p, m, derr)
		} else {
			p.onAnswer(m)
		}
	}
}

func (p *Peer) onAnswer(m *Message) {
	if m.Code == CmdDeviceWatchdog {
		p.mu.Lock()
		p.dwPending, p.dwMisses = false, 0
		p.mu.Unlock()
		if p.State() == StateSuspect {
			p.setState(StateOpen)
		}
	}
	p.mu.Lock()
	ch := p.pending[m.HopByHop]
	delete(p.pending, m.HopByHop)
	p.mu.Unlock()
	if ch != nil {
		ch <- m
	} else if m.Code != CmdDeviceWatchdog {
		p.logger().Debug("diameter answer without pending request", "code", m.Code, "hbh", m.HopByHop)
	}
}

// watchdog implements RFC 3539 device watchdog supervision: the timer Tw
// (with its jitter) restarts whenever something is received, and when it
// expires on a quiet connection a watchdog request goes out; two expiries
// without its answer close the connection.
//
// The timer follows the last message received. A fixed tick compared with
// the idle time skips a turn whenever the tick runs a little short of Tw
// (or the previous answer arrived just after it), leaving up to two
// intervals between watchdogs: a peer that drops a connection quiet for
// 45 s kept dropping this one at Tw = 30 s.
func (p *Peer) watchdog() {
	tw := p.node.cfg.WatchdogInterval
	jitter := func() time.Duration { return tw - 2*time.Second + time.Duration(rand.Int64N(int64(4*time.Second))) }
	interval := jitter()
	t := time.NewTimer(interval)
	defer t.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-t.C:
		}
		st := p.State()
		if st == StateOpen || st == StateSuspect {
			idle := time.Since(time.Unix(0, p.lastRx.Load()))
			p.mu.Lock()
			pending := p.dwPending
			if !pending && idle < interval {
				// Something arrived since the timer was set: it runs
				// from then.
				p.mu.Unlock()
				wait := interval - idle
				if wait < 10*time.Millisecond {
					wait = 10 * time.Millisecond
				}
				t.Reset(wait)
				continue
			}
			if pending {
				p.dwMisses++
			}
			misses := p.dwMisses
			p.mu.Unlock()
			switch {
			case pending && misses >= 2:
				p.logger().Warn("diameter watchdog expired; closing connection", "host", p.Host())
				p.close()
				return
			case pending:
				p.setState(StateSuspect)
			default:
				p.mu.Lock()
				p.dwPending = true
				p.mu.Unlock()
				dwr := NewRequest(CmdDeviceWatchdog, AppCommon)
				dwr.Flags = FlagRequest
				dwr.EndToEnd = p.node.nextE2E()
				p.node.addIdentity(dwr)
				p.mu.Lock()
				p.hbh++
				dwr.HopByHop = p.hbh
				p.mu.Unlock()
				_ = p.write(dwr)
			}
		}
		interval = jitter()
		t.Reset(interval)
	}
}

// onCER handles capabilities exchange as responder.
func (p *Peer) onCER(m *Message) {
	// The connection has identified itself (or will be closed): it no
	// longer counts against the limit on connections awaiting a CER.
	p.slot.exchanged()
	n := p.node
	ans := m.Answer()
	ans.Flags = 0
	host, realm := m.OriginHostValue(), m.OriginRealmValue()
	fail := func(code uint32, msg string) {
		ans.Result(code)
		if code >= 3000 && code < 4000 {
			ans.Flags |= FlagError
		}
		n.addCapabilities(ans, p, nil)
		if msg != "" {
			ans.Add(ErrorMessage.Str(msg))
		}
		_ = p.write(ans)
		p.logger().Warn("diameter CER rejected", "origin_host", host, "result", code, "reason", msg)
		time.AfterFunc(200*time.Millisecond, p.close)
	}
	if host == "" || realm == "" {
		fail(ResultMissingAVP, "Origin-Host and Origin-Realm are required")
		return
	}
	pc, why := n.admit(host, p.remoteIPs)
	if why != "" {
		fail(ResultUnknownPeer, why)
		return
	}
	if p.Transport != "tls" {
		if sec := m.FindAll(InbandSecurityID); len(sec) > 0 {
			ok := false
			for _, s := range sec {
				if s.Uint32() == 0 {
					ok = true
				}
			}
			if !ok {
				fail(ResultNoCommonSecurity, "in-band TLS is not supported; use the TLS listener")
				return
			}
		}
	}
	common := n.commonApps(remoteApps(m), pc)
	if len(common) == 0 {
		fail(ResultNoCommonApplication, "no common application")
		return
	}
	p.applyCapabilities(m, pc, common)
	ans.Result(ResultSuccess)
	n.addCapabilities(ans, p, common)
	if err := p.write(ans); err == nil {
		p.setState(StateOpen)
		p.logger().Info("diameter peer connected", "host", host, "realm", realm, "product", p.product, "apps", p.Info().Applications)
	}
}

func (p *Peer) applyCapabilities(m *Message, pc *PeerConfig, common map[uint32]bool) {
	p.mu.Lock()
	p.host, p.realm = m.OriginHostValue(), m.OriginRealmValue()
	p.product = m.Str(ProductName)
	p.vendorID = m.U32(VendorID)
	p.originStateID = m.U32(OriginStateID)
	p.apps = common
	p.Config = pc
	p.openedAt = time.Now()
	p.log.Store(p.node.log.With("peer", p.host, "peer_addr", p.RemoteAddr, "transport", p.Transport))
	p.mu.Unlock()
}

func remoteApps(m *Message) map[uint32]bool {
	apps := map[uint32]bool{}
	for _, a := range m.FindAll(AuthApplicationID) {
		apps[a.Uint32()] = true
	}
	for _, a := range m.FindAll(AcctApplicationID) {
		apps[a.Uint32()] = true
	}
	for _, v := range m.FindAll(VendorSpecificApplicationID) {
		if x := v.Child(AuthApplicationID); x != nil {
			apps[x.Uint32()] = true
		}
		if x := v.Child(AcctApplicationID); x != nil {
			apps[x.Uint32()] = true
		}
	}
	return apps
}

func (p *Peer) onDPR(m *Message) {
	p.mu.Lock()
	p.discCause = int64(m.U32(DisconnectCause))
	p.mu.Unlock()
	ans := m.Answer()
	ans.Flags = 0
	ans.Result(ResultSuccess)
	p.node.addIdentity(ans)
	p.setState(StateClosing)
	_ = p.write(ans)
	p.logger().Info("diameter peer requested disconnect", "host", p.Host(), "cause", m.U32(DisconnectCause))
	time.AfterFunc(250*time.Millisecond, p.close)
}

func hostMatches(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:])
	}
	return pattern == "*" || pattern == host
}

func (p *Peer) opened() time.Time { p.mu.Lock(); defer p.mu.Unlock(); return p.openedAt }
