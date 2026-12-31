package diameter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// AppSpec declares an application supported by the node.
type AppSpec struct {
	ID     uint32
	Vendor uint32 // non-zero for vendor-specific applications
	Acct   bool
}

// Handler serves one inbound request. Returning nil sends no answer.
type Handler func(ctx context.Context, p *Peer, req *Message) *Message

// PeerConfig describes a statically configured peer.
type PeerConfig struct {
	Host      string            `yaml:"host" json:"host"`           // Origin-Host, exact or "*.suffix"
	Realm     string            `yaml:"realm" json:"realm"`         // informational / routing
	Address   string            `yaml:"address" json:"address"`     // host:port to dial when Connect
	Transport string            `yaml:"transport" json:"transport"` // tcp | sctp | tls
	Connect   bool              `yaml:"connect" json:"connect"`
	Apps      []string          `yaml:"applications" json:"applications"` // allowed apps; empty = all
	Members   []string          `yaml:"members" json:"members"`           // CNF member scope ("*" = all)
	Labels    map[string]string `yaml:"labels" json:"labels,omitempty"`
	TLS       *tls.Config       `yaml:"-" json:"-"`
	// Sources are the networks the peer may connect from, besides the IP
	// of Address (when Address is an IP literal). An inbound connection
	// is admitted under the peer's name only from these addresses.
	Sources []netip.Prefix `yaml:"sources" json:"sources,omitempty"`
}

// Route maps a destination realm to an ordered list of peer hosts.
type Route struct {
	Realm string   `yaml:"realm" json:"realm"` // exact realm or "*"
	Peers []string `yaml:"peers" json:"peers"`
}

// Hooks receive observability callbacks. All are optional.
type Hooks struct {
	OnMessage   func(inbound bool, p *Peer, m *Message)
	OnRequest   func(p *Peer, req, ans *Message, d time.Duration, inbound bool, err error)
	OnPeerState func(p *Peer)
}

// Config configures a Diameter node.
type Config struct {
	OriginHost       string
	OriginRealm      string
	HostAliases      []string
	HostIPs          []net.IP
	ProductName      string
	VendorID         uint32
	FirmwareRevision uint32
	WatchdogInterval time.Duration
	RequestTimeout   time.Duration
	HandlerTimeout   time.Duration
	MaxInflight      int
	// AllowUnknownPeers admits inbound connections from hosts that are not
	// configured peers, and configured peers that have neither an IP
	// address nor sources from anywhere. Without it a connection is
	// admitted only from a configured peer's own addresses, under that
	// peer's name. A configured peer's name is never admitted from
	// addresses that are not its own.
	AllowUnknownPeers bool
	Peers             []PeerConfig
	Routes            []Route
	// ServesRealm decides whether Destination-Realm values are accepted;
	// nil accepts OriginRealm only.
	ServesRealm func(realm string) bool
	Logger      *slog.Logger
	// SessionsGoOn says that sessions of this node may go on when its process
	// has ended, as another node looks after them. It then sends no
	// Origin-State-Id: its peers would take a new one to say that all sessions
	// from before are over (RFC 6733 §8.16).
	SessionsGoOn bool
	// DSCP marks every peer connection with this DiffServ code point (0 = unset).
	DSCP int
	// WriteTimeout bounds the writing of one message (default 10 s). A
	// peer that accepts nothing for that long is not reading, and its
	// connection is closed so that requests fail over.
	WriteTimeout time.Duration
	// MaxConnections bounds the connections the listeners keep open at
	// once (default 256), and MaxPendingCER those of them that have not
	// finished the capabilities exchange (default 32; at most 8 of these
	// from one address). Connections beyond them are closed at once.
	MaxConnections int
	MaxPendingCER  int
}

// Node is a Diameter endpoint that serves applications and originates
// requests towards connected peers.
type Node struct {
	cfg      Config
	log      *slog.Logger
	hooks    Hooks
	handlers map[uint64]Handler
	apps     []AppSpec

	mu        sync.RWMutex
	peers     map[*Peer]struct{}
	listeners []net.Listener

	stateID uint32
	e2e     atomic.Uint32
	sid     atomic.Uint64
	sem     chan struct{}
	ocSeq   atomic.Uint64
	closing atomic.Bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	dup     *dupCache

	listenOnce sync.Once
	refusedAt  atomic.Int64  // when a refused connection was last logged
	suppressed atomic.Uint64 // refused connections not logged since
	inbound    inboundLimits
}

// NewNode creates a node. Register handlers before calling Listen/Start.
func NewNode(cfg Config) *Node {
	if cfg.WatchdogInterval <= 0 {
		cfg.WatchdogInterval = 30 * time.Second
	}
	if cfg.WatchdogInterval < 6*time.Second {
		cfg.WatchdogInterval = 6 * time.Second // RFC 3539 minimum
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	if cfg.HandlerTimeout <= 0 {
		cfg.HandlerTimeout = 4 * time.Second
	}
	if cfg.MaxInflight <= 0 {
		cfg.MaxInflight = 4096
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 10 * time.Second
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 256
	}
	if cfg.MaxPendingCER <= 0 {
		cfg.MaxPendingCER = 32
	}
	if cfg.ProductName == "" {
		cfg.ProductName = "Hyperion IMS"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.Peers = normalisePeers(cfg.Peers)
	ctx, cancel := context.WithCancel(context.Background())
	n := &Node{
		cfg:      cfg,
		log:      cfg.Logger.With("component", "diameter"),
		handlers: map[uint64]Handler{},
		peers:    map[*Peer]struct{}{},
		stateID:  uint32(time.Now().Unix()),
		sem:      make(chan struct{}, cfg.MaxInflight),
		ctx:      ctx,
		cancel:   cancel,
		dup:      newDupCache(16384),
	}
	n.e2e.Store(uint32(time.Now().Unix()&0xfff)<<20 | rand.Uint32()&0xfffff)
	return n
}

// SetHooks installs observability hooks.
func (n *Node) SetHooks(h Hooks) { n.hooks = h }

// Identity returns the node's Origin-Host and Origin-Realm.
func (n *Node) Identity() (string, string) { return n.cfg.OriginHost, n.cfg.OriginRealm }

// OriginStateID returns the value advertised in Origin-State-Id.
func (n *Node) OriginStateID() uint32 { return n.stateID }

// Handle registers a handler and declares the application as supported.
func (n *Node) Handle(app AppSpec, cmd uint32, h Handler) {
	n.handlers[uint64(app.ID)<<32|uint64(cmd)] = h
	for _, a := range n.apps {
		if a.ID == app.ID {
			return
		}
	}
	n.apps = append(n.apps, app)
}

// Advertise declares an application this node uses as a client only, so
// it is offered in capabilities exchange without serving any command.
func (n *Node) Advertise(app AppSpec) {
	for _, a := range n.apps {
		if a.ID == app.ID {
			return
		}
	}
	n.apps = append(n.apps, app)
}

// Apps returns the supported applications.
func (n *Node) Apps() []AppSpec { return append([]AppSpec(nil), n.apps...) }

// NewSessionID returns a unique Session-Id per RFC 6733 §8.8.
func (n *Node) NewSessionID() string {
	return fmt.Sprintf("%s;%d;%d", n.cfg.OriginHost, n.stateID, n.sid.Add(1))
}

func (n *Node) nextE2E() uint32 { return n.e2e.Add(1) }

func (n *Node) addIdentity(m *Message) {
	if !m.Has(OriginHost) {
		m.Add(OriginHost.Str(n.cfg.OriginHost))
	}
	if !m.Has(OriginRealm) {
		m.Add(OriginRealm.Str(n.cfg.OriginRealm))
	}
}

func (n *Node) addStateID(m *Message) {
	if !n.cfg.SessionsGoOn {
		m.Add(OriginStateID.U32(n.stateID))
	}
}

// addCapabilities appends the CER/CEA capability AVPs. When common is nil all
// local applications are advertised.
func (n *Node) addCapabilities(m *Message, p *Peer, common map[uint32]bool) {
	n.addIdentity(m)
	ips := n.cfg.HostIPs
	if len(ips) == 0 {
		// The connection's own addresses, taken when it was set up: a
		// closed SCTP association reports none (LocalAddr is nil).
		for _, ip := range p.localIPs {
			ips = append(ips, net.IP(ip.AsSlice()))
		}
	}
	if len(ips) == 0 {
		ips = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	for _, ip := range ips {
		m.Add(HostIPAddress.Addr(ip))
	}
	m.Add(VendorID.U32(n.cfg.VendorID), ProductName.Str(n.cfg.ProductName))
	n.addStateID(m)
	vendors := map[uint32]bool{}
	for _, a := range n.apps {
		if a.Vendor != 0 && !vendors[a.Vendor] {
			vendors[a.Vendor] = true
			m.Add(SupportedVendorID.U32(a.Vendor))
		}
	}
	for _, a := range n.apps {
		if common != nil && !common[a.ID] {
			continue
		}
		idDef := AuthApplicationID
		if a.Acct {
			idDef = AcctApplicationID
		}
		if a.Vendor != 0 {
			m.Add(VendorSpecificApplicationID.Group(VendorID.U32(a.Vendor), idDef.U32(a.ID)))
		} else {
			m.Add(idDef.U32(a.ID))
		}
	}
	if n.cfg.FirmwareRevision != 0 {
		m.Add(FirmwareRevision.U32(n.cfg.FirmwareRevision))
	}
}

func (n *Node) commonApps(remote map[uint32]bool, pc *PeerConfig) map[uint32]bool {
	common := map[uint32]bool{}
	for _, a := range n.apps {
		if remote[a.ID] || remote[AppRelay] {
			if pc != nil && len(pc.Apps) > 0 && !appAllowed(pc.Apps, a.ID) {
				continue
			}
			common[a.ID] = true
		}
	}
	return common
}

// appAliases are other names operators use for an application.
var appAliases = map[uint32][]string{AppCreditControl: {"Gy", "CC", "Credit-Control"}, AppBaseAccounting: {"Rf", "Accounting", "Base-Accounting"}}

func appAllowed(list []string, id uint32) bool {
	for _, s := range list {
		if strings.EqualFold(s, AppName(id)) || s == itoa(id) || s == "*" {
			return true
		}
		for _, alias := range appAliases[id] {
			if strings.EqualFold(s, alias) {
				return true
			}
		}
	}
	return false
}

// normalisePeers copies the peer list with its sources in the form
// connections report addresses in (IPv4-mapped prefixes as IPv4).
func normalisePeers(in []PeerConfig) []PeerConfig {
	out := append([]PeerConfig(nil), in...)
	for i := range out {
		var src []netip.Prefix
		for _, p := range out[i].Sources {
			if !p.IsValid() {
				continue
			}
			if a := p.Addr(); a.Is4In6() { // ::ffff:a.b.c.d/n is a.b.c.d/(n-96)
				p = netip.PrefixFrom(a.Unmap(), max(p.Bits()-96, 0))
			}
			src = append(src, p.Masked())
		}
		out[i].Sources = src
	}
	return out
}

// addrIPs returns the IP addresses of a transport address: one for TCP,
// every address of the association for SCTP ("ip1/ip2:port").
func addrIPs(a net.Addr) []netip.Addr {
	switch v := a.(type) {
	case nil:
		return nil
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return []netip.Addr{ip.Unmap()}
		}
		return nil
	}
	s := a.String()
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	var out []netip.Addr
	for _, h := range strings.Split(s, "/") {
		if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			out = append(out, ip.Unmap().WithZone(""))
		}
	}
	return out
}

// own returns the IP of the peer's Address, if that is an IP literal.
func (pc *PeerConfig) own() (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(pc.Address)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

// bound reports whether the peer has addresses that a connection can be
// checked against.
func (pc *PeerConfig) bound() bool {
	_, ok := pc.own()
	return ok || len(pc.Sources) > 0
}

// admits reports whether a connection from the addresses ips may be the
// peer: each is the IP of its Address or within one of its Sources. A
// multi-homed SCTP peer names its own further addresses in its INIT, so
// every address of the association must be the peer's.
func (pc *PeerConfig) admits(ips []netip.Addr) bool {
	if len(ips) == 0 {
		return false
	}
	own, hasOwn := pc.own()
	for _, ip := range ips {
		ok := hasOwn && ip == own
		for _, s := range pc.Sources {
			ok = ok || s.Contains(ip)
		}
		if !ok {
			return false
		}
	}
	return true
}

// admit decides whether an inbound connection from the addresses ips
// whose CER names host may open, and as which configured peer. The
// Origin-Host is only the sender's claim: it selects a configured peer,
// which is then admitted from its own addresses alone, so that no other
// host can take its name, its traffic and the requests only it may send
// (RFC 6733 §2.7 leaves peer authorisation to the node; without TLS the
// source address is what can be checked). why is empty when the
// connection is admitted; pc is then nil for an unknown peer
// (AllowUnknownPeers).
func (n *Node) admit(host string, ips []netip.Addr) (pc *PeerConfig, why string) {
	for i := range n.cfg.Peers {
		c := &n.cfg.Peers[i]
		switch {
		case !hostMatches(c.Host, host):
			continue
		case c.admits(ips):
			return c, ""
		case c.bound():
			why = "source address is not one of this peer's"
		case n.cfg.AllowUnknownPeers:
			return c, ""
		default:
			why = "no address or sources are configured for this peer"
		}
	}
	if why == "" && !n.cfg.AllowUnknownPeers {
		why = "peer not configured"
	}
	return nil, why
}

// knownSource reports whether ips are the addresses of a configured peer.
func (n *Node) knownSource(ips []netip.Addr) bool {
	for i := range n.cfg.Peers {
		if n.cfg.Peers[i].admits(ips) {
			return true
		}
	}
	return false
}

// refuse closes an inbound connection at once. Refusals are logged at
// most once a second, so that a scan cannot flood the log.
func (n *Node) refuse(conn net.Conn, why string) {
	addr := "unknown"
	if a := conn.RemoteAddr(); a != nil {
		addr = a.String()
	}
	_ = conn.Close()
	now, last := time.Now().UnixNano(), n.refusedAt.Load()
	if now-last < int64(time.Second) || !n.refusedAt.CompareAndSwap(last, now) {
		n.suppressed.Add(1)
		return
	}
	n.log.Warn("diameter connection refused", "address", addr, "reason", why, "unlogged_refusals", n.suppressed.Swap(0))
}

func (n *Node) servesRealm(r string) bool {
	if strings.EqualFold(r, n.cfg.OriginRealm) {
		return true
	}
	if n.cfg.ServesRealm != nil {
		return n.cfg.ServesRealm(r)
	}
	return false
}

func (n *Node) isLocalHost(h string) bool {
	if strings.EqualFold(h, n.cfg.OriginHost) {
		return true
	}
	for _, a := range n.cfg.HostAliases {
		if strings.EqualFold(h, a) {
			return true
		}
	}
	return false
}

func (n *Node) addPeer(p *Peer) {
	n.mu.Lock()
	n.peers[p] = struct{}{}
	n.mu.Unlock()
}

func (n *Node) removePeer(p *Peer) {
	n.mu.Lock()
	delete(n.peers, p)
	n.mu.Unlock()
}

// handleRequest validates and dispatches one inbound request.
func (n *Node) handleRequest(p *Peer, m *Message, decodeErr error) {
	switch m.Code {
	case CmdCapabilitiesExchange:
		if p.State() == StateWaitCER {
			p.onCER(m)
		} else {
			ans := m.ErrorAnswer(ResultUnableToComply, "capabilities already exchanged")
			n.addIdentity(ans)
			_ = p.write(ans)
		}
		return
	case CmdDeviceWatchdog:
		ans := m.Answer()
		ans.Flags = 0
		ans.Result(ResultSuccess)
		n.addIdentity(ans)
		n.addStateID(ans)
		_ = p.write(ans)
		return
	case CmdDisconnectPeer:
		p.onDPR(m)
		return
	}
	if st := p.State(); st != StateOpen && st != StateSuspect {
		p.logger().Warn("diameter request before capabilities exchange; closing", "code", m.Code)
		p.close()
		return
	}
	reject := func(code uint32, msg string, failed ...*AVP) {
		ans := m.ErrorAnswer(code, msg, failed...)
		n.finalize(m, ans)
		_ = p.write(ans)
		if h := n.hooks.OnRequest; h != nil {
			h(p, m, ans, 0, true, nil)
		}
	}
	var aerr *AVPError
	if errors.As(decodeErr, &aerr) {
		reject(aerr.Code, aerr.Msg)
		return
	}
	for _, rr := range m.FindAll(RouteRecord) {
		if n.isLocalHost(rr.String()) {
			reject(ResultLoopDetected, "")
			return
		}
	}
	if dh := m.Str(DestinationHost); dh != "" && !n.isLocalHost(dh) {
		reject(ResultUnableToDeliver, "Destination-Host is not served by this node", DestinationHost.Str(dh))
		return
	}
	if dr := m.Str(DestinationRealm); dr != "" && !n.servesRealm(dr) {
		reject(ResultRealmNotServed, "", DestinationRealm.Str(dr))
		return
	}
	if !p.Supports(m.AppID) {
		reject(ResultApplicationUnsupported, "")
		return
	}
	h := n.handlers[uint64(m.AppID)<<32|uint64(m.Code)]
	if h == nil {
		reject(ResultCommandUnsupported, "")
		return
	}
	origin := m.OriginHostValue()
	if m.Flags&FlagRetransmitted != 0 {
		if cached := n.dup.get(origin, m.EndToEnd); cached != nil {
			cached.HopByHop = m.HopByHop
			_ = p.write(cached)
			return
		}
	}
	select {
	case n.sem <- struct{}{}:
	default:
		reject(ResultTooBusy, "overloaded")
		return
	}
	go func() {
		defer func() { <-n.sem }()
		defer safe.Recover(n.log, "diameter request")
		start := time.Now()
		ctx, cancel := context.WithTimeout(n.ctx, n.cfg.HandlerTimeout)
		defer cancel()
		var ans *Message
		func() {
			defer safe.Handle(n.log, "diameter handler "+AppName(m.AppID)+" "+itoa(m.Code), func(any) {
				ans = m.ErrorAnswer(ResultUnableToComply, "internal error")
			})
			ans = h(ctx, p, m)
		}()
		if ans == nil {
			return
		}
		n.finalize(m, ans)
		if err := p.write(ans); err == nil {
			n.dup.put(origin, m.EndToEnd, ans)
		}
		if hk := n.hooks.OnRequest; hk != nil {
			hk(p, m, ans, time.Since(start), true, nil)
		}
	}()
}

// finalize fills identity, echoes Proxy-Info and adds DOIC overload reports.
func (n *Node) finalize(req, ans *Message) {
	ans.HopByHop, ans.EndToEnd = req.HopByHop, req.EndToEnd
	pos := 0
	if len(ans.AVPs) > 0 && ans.AVPs[0].Is(SessionID) {
		pos = 1
	}
	var ins []*AVP
	if !ans.Has(OriginHost) {
		ins = append(ins, OriginHost.Str(n.cfg.OriginHost))
	}
	if !ans.Has(OriginRealm) {
		ins = append(ins, OriginRealm.Str(n.cfg.OriginRealm))
	}
	if len(ins) > 0 {
		ans.AVPs = append(ans.AVPs[:pos], append(ins, ans.AVPs[pos:]...)...)
	}
	for _, pi := range req.FindAll(ProxyInfo) {
		ans.Add(ProxyInfo.Raw(pi.Data))
	}
	if req.Has(OCSupportedFeatures) {
		ans.Add(OCSupportedFeatures.Group(OCFeatureVector.U64(1)))
		load := float64(len(n.sem)) / float64(cap(n.sem))
		if load >= 0.8 {
			reduction := uint32((load - 0.7) * 300)
			if reduction > 100 {
				reduction = 100
			}
			ans.Add(OCOLR.Group(
				OCSequenceNumber.U64(n.ocSeq.Add(1)),
				OCReportType.U32(0),
				OCReductionPercent.U32(reduction),
				OCValidityDuration.U32(10),
			))
		}
	}
}

// Load returns the fraction of request handling capacity in use.
func (n *Node) Load() float64 { return float64(len(n.sem)) / float64(cap(n.sem)) }

// Send originates a request, routing by Destination-Host then Destination-
// Realm, failing over to alternate peers with the T flag set.
func (n *Node) Send(ctx context.Context, m *Message) (*Message, error) {
	return n.send(ctx, m, false)
}

// SendDirect permits only open connections whose peer identity matches
// Destination-Host. Never send this request through a realm fallback or proxy.
func (n *Node) SendDirect(ctx context.Context, m *Message) (*Message, error) {
	if len(m.FindAll(DestinationHost)) != 1 || m.Str(DestinationHost) == "" {
		return nil, ErrNoRoute
	}
	return n.send(ctx, m, true)
}

func (n *Node) send(ctx context.Context, m *Message, direct bool) (*Message, error) {
	n.addIdentity(m)
	if m.EndToEnd == 0 {
		m.EndToEnd = n.nextE2E()
	}
	m.Flags |= FlagRequest
	host := m.Str(DestinationHost)
	peers := n.route(host, m.Str(DestinationRealm), m.AppID)
	if direct {
		peers = slices.DeleteFunc(peers, func(p *Peer) bool { return !strings.EqualFold(p.Host(), host) })
	}
	if len(peers) == 0 {
		return nil, ErrNoRoute
	}
	var lastErr error
	for i, p := range peers {
		if i > 0 {
			m.Flags |= FlagRetransmitted
		}
		rctx, cancel := context.WithTimeout(ctx, n.cfg.RequestTimeout)
		start := time.Now()
		ans, err := p.roundTrip(rctx, m, false)
		cancel()
		if hk := n.hooks.OnRequest; hk != nil {
			hk(p, m, ans, time.Since(start), false, err)
		}
		if err == nil {
			if c, _, _ := ans.ResultCodes(); (c == ResultUnableToDeliver || c == ResultTooBusy) && i < len(peers)-1 {
				lastErr = fmt.Errorf("diameter: peer %s answered %d", p.Host(), c)
				continue
			}
			return ans, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// route returns candidate open peers for a destination.
func (n *Node) route(host, realm string, app uint32) []*Peer {
	n.mu.RLock()
	defer n.mu.RUnlock()
	var out []*Peer
	seen := map[*Peer]bool{}
	add := func(p *Peer) {
		if !seen[p] && p.Open() && p.Supports(app) {
			seen[p] = true
			out = append(out, p)
		}
	}
	// Connections with one identity are tried in the order they opened:
	// the one open longest keeps the traffic, so a newer connection under
	// the same name cannot take it over (RFC 6733 §5.6.4 keeps a single
	// connection per peer). A broken connection leaves the list when its
	// watchdog finds it out.
	byOpened := func(list []*Peer) {
		sort.Slice(list, func(i, j int) bool { return list[i].opened().Before(list[j].opened()) })
		for _, p := range list {
			add(p)
		}
	}
	if host != "" {
		var direct []*Peer
		for p := range n.peers {
			if strings.EqualFold(p.Host(), host) {
				direct = append(direct, p)
			}
		}
		byOpened(direct)
	}
	for _, rt := range n.cfg.Routes {
		if rt.Realm != "*" && !strings.EqualFold(rt.Realm, realm) {
			continue
		}
		for _, h := range rt.Peers {
			var cands []*Peer
			for p := range n.peers {
				if hostMatches(h, p.Host()) {
					cands = append(cands, p)
				}
			}
			byOpened(cands)
		}
	}
	if realm != "" {
		var same []*Peer
		for p := range n.peers {
			if strings.EqualFold(p.Realm(), realm) {
				same = append(same, p)
			}
		}
		byOpened(same)
	}
	return out
}

// Peers returns status for connected peers and configured-but-idle peers.
func (n *Node) Peers() []PeerInfo {
	n.mu.RLock()
	var out []PeerInfo
	connected := map[string]bool{}
	for p := range n.peers {
		info := p.Info()
		out = append(out, info)
		connected[strings.ToLower(info.Host)] = true
	}
	n.mu.RUnlock()
	for _, pc := range n.cfg.Peers {
		if strings.Contains(pc.Host, "*") || connected[strings.ToLower(pc.Host)] {
			continue
		}
		out = append(out, PeerInfo{Host: pc.Host, Realm: pc.Realm, Address: pc.Address, Transport: pc.Transport,
			State: StateClosed.String(), Initiator: pc.Connect, Configured: true, Applications: pc.Apps})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// OpenPeers returns the number of peers in the open state.
func (n *Node) OpenPeers() int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	c := 0
	for p := range n.peers {
		if p.Open() {
			c++
		}
	}
	return c
}

// Disconnect sends DPR to and closes every connection to host.
func (n *Node) Disconnect(host string, cause uint32) int {
	n.mu.RLock()
	var list []*Peer
	for p := range n.peers {
		if strings.EqualFold(p.Host(), host) {
			list = append(list, p)
		}
	}
	n.mu.RUnlock()
	for _, p := range list {
		n.sendDPR(context.Background(), p, cause)
	}
	return len(list)
}

// sendDPR asks the peer to disconnect (waiting for its answer at most 2 s,
// or until ctx ends) and closes the connection.
func (n *Node) sendDPR(ctx context.Context, p *Peer, cause uint32) {
	if p.Open() {
		dpr := NewRequest(CmdDisconnectPeer, AppCommon)
		dpr.Flags = FlagRequest
		dpr.EndToEnd = n.nextE2E()
		n.addIdentity(dpr)
		dpr.Add(DisconnectCause.U32(cause))
		p.setState(StateClosing)
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, _ = p.roundTrip(ctx, dpr, true)
		cancel()
	}
	p.close()
}

// warnAdmission tells the operator, when the node starts listening, which
// peers its admission rules leave out or let in from anywhere.
func (n *Node) warnAdmission() {
	if n.cfg.AllowUnknownPeers {
		n.log.Warn("diameter: unknown peers are admitted (allow_unknown_peers): any host that reaches a listener " +
			"can connect under a name no configured peer has, and configured peers without an address or sources from anywhere")
		return
	}
	for _, pc := range n.cfg.Peers {
		if !pc.bound() {
			n.log.Warn("diameter peer has no IP address or sources, so it cannot connect to this node's listeners", "peer", pc.Host)
		}
	}
}

// CloseListeners stops accepting connections and leaves those already
// made as they are, so that a node replacing this one can listen on the
// same addresses before this one is closed.
func (n *Node) CloseListeners() {
	n.mu.Lock()
	lns := n.listeners
	n.listeners = nil
	n.mu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
}

// Listen starts accepting connections. transport is tcp, sctp or tls.
func (n *Node) Listen(transport, addr string, tlsConf *tls.Config) (net.Addr, error) {
	var ln net.Listener
	var err error
	switch transport {
	case "tcp", "":
		transport = "tcp"
		ln, err = net.Listen("tcp", addr)
	case "tls":
		if tlsConf == nil {
			return nil, errors.New("diameter: tls listener requires a TLS configuration")
		}
		ln, err = tls.Listen("tcp", addr, tlsConf)
	case "sctp":
		ln, err = listenSCTP(addr)
	default:
		return nil, fmt.Errorf("diameter: unknown transport %q", transport)
	}
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.listeners = append(n.listeners, ln)
	n.mu.Unlock()
	n.listenOnce.Do(n.warnAdmission)
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer safe.Recover(n.log, "diameter listener")
		for {
			conn, err := ln.Accept()
			if err != nil {
				if n.closing.Load() || errors.Is(err, net.ErrClosed) {
					return
				}
				n.log.Warn("diameter accept failed", "err", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			// Only configured peers can be admitted: a connection from
			// anywhere else is closed before anything is read from it.
			ips := addrIPs(conn.RemoteAddr())
			if !n.cfg.AllowUnknownPeers && !n.knownSource(ips) {
				n.refuse(conn, "not the address of a configured peer")
				continue
			}
			var src netip.Addr
			if len(ips) > 0 {
				src = ips[0]
			}
			slot, why := n.inbound.take(src, n.cfg.MaxConnections, n.cfg.MaxPendingCER)
			if slot == nil {
				n.refuse(conn, why)
				continue
			}
			n.wg.Add(1)
			go func() {
				defer n.wg.Done()
				defer slot.release()
				defer safe.Handle(n.log, "diameter connection", func(any) { _ = conn.Close() })
				n.serve(conn, transport, nil, false, slot)
			}()
		}
	}()
	n.log.Info("diameter listening", "transport", transport, "address", ln.Addr().String())
	return ln.Addr(), nil
}

// Start dials every peer configured with connect: true and keeps the
// connections up with exponential back-off.
func (n *Node) Start() {
	for i := range n.cfg.Peers {
		pc := &n.cfg.Peers[i]
		if !pc.Connect || pc.Address == "" {
			continue
		}
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.maintain(pc)
		}()
	}
}

func (n *Node) maintain(pc *PeerConfig) {
	backoff := time.Second
	for !n.closing.Load() {
		var long, refused bool
		safe.Run(n.log, "diameter peer "+pc.Host, func() { long, refused = n.connect(pc) })
		if long {
			backoff = time.Second
		}
		if refused {
			backoff = 5 * time.Minute
		}
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// connect dials the peer and serves the connection until it ends. It
// reports whether the connection lasted long enough to start the back-off
// again, and whether the peer asked not to be called again. A panic ends
// only this attempt; maintain dials again.
func (n *Node) connect(pc *PeerConfig) (long, refused bool) {
	conn, err := dialPeer(n.ctx, pc)
	if err != nil {
		n.log.Debug("diameter dial failed", "peer", pc.Host, "address", pc.Address, "err", err)
		return false, false
	}
	defer safe.Handle(n.log, "diameter peer "+pc.Host, func(any) { _ = conn.Close() })
	start := time.Now()
	p := n.serveConn(conn, pc.Transport, pc, true)
	long = time.Since(start) > 30*time.Second
	if p != nil {
		p.mu.Lock()
		refused = p.discCause == int64(DisconnectDoNotWantToTalkToYou)
		p.mu.Unlock()
	}
	return long, refused
}

func dialPeer(ctx context.Context, pc *PeerConfig) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch pc.Transport {
	case "sctp":
		return dialSCTP(pc.Address)
	case "tls":
		d := &tls.Dialer{Config: pc.TLS}
		return d.DialContext(dctx, "tcp", pc.Address)
	default:
		var d net.Dialer
		return d.DialContext(dctx, "tcp", pc.Address)
	}
}

// serveConn runs one connection to completion and returns its peer, or
// nil when the connection was gone before it could be served. A panic
// while serving it ends only this connection.
func (n *Node) serveConn(conn net.Conn, transport string, pc *PeerConfig, initiator bool) *Peer {
	return n.serve(conn, transport, pc, initiator, nil)
}

// serve is serveConn for a connection that holds an inbound slot (nil for
// one the node dialled).
func (n *Node) serve(conn net.Conn, transport string, pc *PeerConfig, initiator bool, slot *inboundSlot) *Peer {
	if n.closing.Load() {
		_ = conn.Close()
		return nil
	}
	if n.cfg.DSCP > 0 {
		if err := SetDSCP(conn, n.cfg.DSCP); err != nil {
			n.log.Debug("diameter DSCP marking failed", "err", err)
		}
	}
	p := newPeer(n, conn, transport, initiator, pc)
	if p == nil {
		_ = conn.Close()
		n.log.Debug("diameter connection ended before it could be served", "transport", transport)
		return nil
	}
	p.slot = slot
	defer safe.Handle(p.logger(), "diameter connection", func(any) { p.close() })
	n.addPeer(p)
	// A peer may send its capabilities as soon as TCP connects. Set the
	// initial state before the reader can dispatch a message or EOF.
	if initiator {
		p.setState(StateWaitCEA)
	} else {
		p.setState(StateWaitCER)
	}
	go p.readLoop()
	if initiator {
		cer := NewRequest(CmdCapabilitiesExchange, AppCommon)
		cer.Flags = FlagRequest
		cer.EndToEnd = n.nextE2E()
		n.addCapabilities(cer, p, nil)
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		cea, err := p.roundTrip(ctx, cer, true)
		cancel()
		if err != nil || !cea.Succeeded() {
			code := uint32(0)
			if cea != nil {
				code, _, _ = cea.ResultCodes()
			}
			n.log.Warn("diameter capabilities exchange failed", "peer", pc.Host, "err", err, "result", code)
			p.close()
			<-p.done
			return p
		}
		common := n.commonApps(remoteApps(cea), pc)
		p.applyCapabilities(cea, pc, common)
		p.setState(StateOpen)
		p.logger().Info("diameter peer connected", "host", p.Host(), "realm", p.Realm(), "initiator", true)
	} else {
		time.AfterFunc(10*time.Second, func() {
			if p.State() == StateWaitCER {
				p.logger().Warn("diameter CER timeout")
				p.close()
			}
		})
	}
	p.watchdog()
	return p
}

// Close stops listeners, sends DPR to all peers and waits for connections to
// drain or ctx to expire.
func (n *Node) Close(ctx context.Context) {
	if n.closing.Swap(true) {
		return
	}
	n.mu.Lock()
	for _, ln := range n.listeners {
		_ = ln.Close()
	}
	var peers []*Peer
	for p := range n.peers {
		peers = append(peers, p)
	}
	n.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		go func() { defer wg.Done(); n.sendDPR(ctx, p, DisconnectRebooting) }()
	}
	waitFor(ctx, wg.Wait)
	// A peer that has not answered its DPR by now is closed: a stalled
	// peer must not hold up a shutdown or a configuration reload.
	for _, p := range peers {
		p.close()
	}
	n.cancel()
	waitFor(ctx, n.wg.Wait)
}

// waitFor runs wait until it returns or ctx ends.
func waitFor(ctx context.Context, wait func()) {
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// dupCache remembers recent answers so retransmitted requests (T flag) get
// the original answer instead of being processed twice (RFC 6733 §5.5.4).
type dupCache struct {
	mu   sync.Mutex
	m    map[dupKey]*Message
	ring []dupKey
	pos  int
}

type dupKey struct {
	host string
	e2e  uint32
}

func newDupCache(size int) *dupCache {
	return &dupCache{m: make(map[dupKey]*Message, size), ring: make([]dupKey, size)}
}

func (c *dupCache) put(host string, e2e uint32, ans *Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := dupKey{host, e2e}
	old := c.ring[c.pos]
	if old.host != "" {
		delete(c.m, old)
	}
	c.ring[c.pos] = k
	c.pos = (c.pos + 1) % len(c.ring)
	c.m[k] = ans
}

func (c *dupCache) get(host string, e2e uint32) *Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.m[dupKey{host, e2e}]; a != nil {
		return a.Clone()
	}
	return nil
}
