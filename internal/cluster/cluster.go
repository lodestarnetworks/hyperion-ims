// Package cluster joins Hyperion IMS nodes at several sites into one IMS.
//
// Nodes keep a TLS link (mutually authenticated by the cluster's own
// certificate authority) to every other node. Over these links they
//
//   - tell each other who they are, which functions they run and at which
//     SIP addresses, and notice within seconds when a node stops answering;
//   - replicate state with last-writer-wins items versioned by a hybrid
//     logical clock: each change is pushed at once, and a periodic
//     anti-entropy pass (digests, then versions, then the missing items)
//     repairs anything lost while nodes were apart;
//   - call each other (RPC), which the console uses to manage any node
//     from any other.
//
// Pools turn a function into an ordered list of live nodes (this node
// first, then its site, then the nearest other sites), which is how one
// S-CSCF name served by every core in the country fails over.
package cluster

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Frame is one message on a cluster link.
type Frame struct {
	Selective bool                `json:"sync1,omitempty"` // hello supports selective repair v1
	Buckets   map[string][]byte   `json:"leaves,omitempty"`
	T         string              `json:"t"`
	ID        uint64              `json:"id,omitempty"`
	Member    *Member             `json:"m,omitempty"`
	Members   []Peer              `json:"ms,omitempty"`
	Items     []Item              `json:"it,omitempty"`
	Digest    map[string]string   `json:"dg,omitempty"`
	Vers      map[string][]Ver    `json:"vs,omitempty"`
	Want      map[string][]string `json:"w,omitempty"`
	Sent      int64               `json:"ts,omitempty"`
	Method    string              `json:"mt,omitempty"`
	Body      json.RawMessage     `json:"b,omitempty"`
	Err       string              `json:"e,omitempty"`
}

// maxFrame bounds a frame from a node that proved its identity (a request
// forwarded from the console carries up to 48 MiB). maxJoinFrame bounds
// one from a client without a certificate, which has proved nothing yet:
// a join request is a name, a token's secret and a certificate request,
// well under 4 KiB.
const (
	maxFrame     = 64 << 20
	maxJoinFrame = 64 << 10
)

var errFrameTooBig = errors.New("cluster: frame too large")

func writeFrame(w io.Writer, f *Frame) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(b) > maxFrame {
		return errFrameTooBig
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func readFrame(r io.Reader) (*Frame, error) {
	f, _, err := readFrameLimit(r, maxFrame)
	return f, err
}

// readFrameLimit reads a frame of at most limit bytes and returns its
// size. A length over the limit is refused before anything is allocated.
func readFrameLimit(r io.Reader, limit uint32) (*Frame, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > limit {
		return nil, 0, errFrameTooBig
	}
	b, err := readBody(r, int(n))
	if err != nil {
		return nil, 0, err
	}
	f := &Frame{}
	return f, int(n), json.Unmarshal(b, f)
}

// readBody reads n bytes into memory that grows as they arrive, so a peer
// that announces a large frame holds only as much as it has really sent.
func readBody(r io.Reader, n int) ([]byte, error) {
	const step = 1 << 20
	b := make([]byte, 0, min(n, step))
	for len(b) < n {
		if len(b) == cap(b) {
			grown := make([]byte, len(b), min(n, 2*cap(b)))
			copy(grown, b)
			b = grown
		}
		m, err := io.ReadFull(r, b[len(b):cap(b)])
		b = b[:len(b)+m]
		if err != nil {
			return nil, err
		}
	}
	return b, nil
}

type tlsDialer struct{ timeout time.Duration }

func (d *tlsDialer) dial(addr string, cfg *tls.Config) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	td := &tls.Dialer{NetDialer: &net.Dialer{Timeout: d.timeout, KeepAlive: 15 * time.Second, Control: dialControl}, Config: cfg}
	c, err := td.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

// Member is a node as this node sees it.
type Member struct {
	Name    string              `json:"name"`
	Site    string              `json:"site"`
	Addr    string              `json:"addr"`
	Version string              `json:"version"`
	Roles   []string            `json:"roles"`
	SIP     map[string][]string `json:"sip,omitempty"` // function -> ["udp:10.0.0.1:6060", ...]
	HTTP    string              `json:"http,omitempty"`
	Wants   []string            `json:"wants,omitempty"` // namespaces it keeps (empty: all)
	Started time.Time           `json:"started"`
	Stats   map[string]int64    `json:"stats,omitempty"`

	// CA is the fingerprint of the authority that issued the node's
	// certificate (authority rotation waits for every node to move).
	CA string `json:"ca,omitempty"`
	// Floating are the node's claims on floating addresses (package
	// failover).
	Floating []failover.Claim `json:"floating,omitempty"`
	// TransferProof: the node's P-CSCF gives the proof that a handset's
	// own REFER came from it (core.Env.SignTransfer), which a TAS needs
	// to carry out a subscriber's transfer. Nodes built before the proof
	// never send it.
	TransferProof bool `json:"transfer_proof,omitempty"`

	State string    `json:"state"` // alive, dead, left, joining
	Seen  time.Time `json:"seen"`
	RTT   int64     `json:"rtt_us"`
	Self  bool      `json:"self,omitempty"`
}

// Has reports whether the member runs a function.
func (m *Member) Has(role string) bool { return slices.Contains(m.Roles, role) }

// WantsNS reports whether the member keeps a namespace.
func (m *Member) WantsNS(ns string) bool { return len(m.Wants) == 0 || slices.Contains(m.Wants, ns) }

// Peer is a member's name and address, as gossiped.
type Peer struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	Site string `json:"site,omitempty"`
}

// Options configure a node.
type Options struct {
	Dir        string
	Node       string // must be the name in the node's certificate ("" takes it from there)
	Site       string
	Listen     string
	Advertise  string
	Peers      []string
	Heartbeat  time.Duration
	DeadAfter  time.Duration
	Tombstones time.Duration
	// AntiEntropy is how often each link compares contents (default 10s).
	AntiEntropy time.Duration
	// RenewCheck is how often the certificate's expiry is checked (6h).
	RenewCheck time.Duration
	Version    string
	Log        *slog.Logger
}

// RPCHandler answers a call from another node.
type RPCHandler func(ctx context.Context, from string, body json.RawMessage) (any, error)

// ErrUnreachable is returned for calls to a node without a live link.
var ErrUnreachable = errors.New("cluster: node unreachable")

// Cluster is this node's membership in a cluster.
type Cluster struct {
	opt  Options
	idp  atomic.Pointer[identity]
	log  *slog.Logger
	clk  hlc
	st   *store
	info Info

	mu       sync.RWMutex
	self     Member
	members  map[string]*Member
	links    map[string]*link
	dialing  map[string]bool
	addrName map[string]string // dialled address -> node name

	hmu      sync.RWMutex
	handlers map[string]func(Item)
	batches  map[string]func([]Item)
	rpcs     map[string]RPCHandler

	// An item from another node is stored and applied under its
	// namespace's lock, and local changes are made under it, so that a
	// slow namespace holds up only itself.
	nsMu    sync.Mutex
	nsLocks map[string]*sync.Mutex

	pmu     sync.Mutex
	pending map[uint64]pendingCall

	// pkiMu serialises changes to the node's certificates and trust
	// bundle.
	pkiMu sync.Mutex

	peerSaveMu sync.Mutex
	flushMu    sync.Mutex
	qmu        sync.Mutex
	queue      []Item
	kick       chan struct{}

	statsFn atomic.Pointer[func() map[string]int64]
	// OnMember is called when a member's state changes.
	OnMember func(m Member, previous string)

	sent, recv, applied atomic.Int64
	lastAE              atomic.Int64

	// joinSlots admits the connections without a certificate (nodes
	// joining) served at once; joinsRefused counts those turned away.
	joinSlots    chan struct{}
	joinsRefused atomic.Int64
	joinWarned   atomic.Int64
	// unverified admits the connections whose peer has not shown who it
	// is yet; handshakesRefused counts those turned away.
	unverified        preauth
	handshakesRefused atomic.Int64
	handshakeWarned   atomic.Int64
	// backlogs holds each peer's frames waiting for this node's workers,
	// over all the links to it (guarded by mu). applyDrops counts the
	// frames left out while a peer's backlog was full.
	backlogs   map[string]*backlog
	applyDrops atomic.Int64
	// applying counts the links' workers, which Stop waits for.
	applying sync.WaitGroup
	// Tests shrink these (0: applyBudget and maxQueued).
	budgetBytes  int64
	budgetFrames int64

	ln        net.Listener
	srvTLS    *tls.Config
	stop      chan struct{}
	stopped   atomic.Bool
	wg        sync.WaitGroup
	renewKick chan struct{}
	// OnCertificate is told when the node's certificate is renewed.
	OnCertificate func(expires time.Time)
}

// New loads this node's identity and replicated state.
func New(opt Options) (*Cluster, error) {
	id, err := loadIdentity(opt.Dir)
	if err != nil {
		return nil, fmt.Errorf("cluster certificates in %s: %w (run 'hyperion-ims cluster init' or 'cluster join')", opt.Dir, err)
	}
	if opt.Node == "" {
		opt.Node = id.name
	}
	if opt.Node != id.name {
		return nil, fmt.Errorf("cluster: node.name is %q but the certificate in %s is for %q", opt.Node, opt.Dir, id.name)
	}
	if opt.Heartbeat <= 0 {
		opt.Heartbeat = time.Second
	}
	if opt.DeadAfter <= 0 {
		opt.DeadAfter = 5 * opt.Heartbeat
	}
	if opt.Tombstones <= 0 {
		opt.Tombstones = 24 * time.Hour
	}
	if opt.AntiEntropy <= 0 {
		opt.AntiEntropy = 10 * time.Second
	}
	if opt.Advertise == "" {
		opt.Advertise = opt.Listen
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	c := &Cluster{opt: opt, log: opt.Log.With("component", "cluster"), st: newStore(),
		members: map[string]*Member{}, links: map[string]*link{}, dialing: map[string]bool{}, addrName: map[string]string{},
		handlers: map[string]func(Item){}, batches: map[string]func([]Item){}, rpcs: map[string]RPCHandler{}, pending: map[uint64]pendingCall{},
		kick: make(chan struct{}, 1), stop: make(chan struct{}), renewKick: make(chan struct{}, 1),
		joinSlots: make(chan struct{}, maxJoining)}
	c.idp.Store(id)
	c.info, _ = ReadInfo(opt.Dir)
	// A revocation closes any link to the node at once.
	c.handlers[nsRevoked] = func(it Item) {
		if !it.Del {
			go c.ForgetNode(it.Key)
		}
	}
	c.self = Member{Name: opt.Node, Site: opt.Site, Addr: opt.Advertise, Version: opt.Version, Started: time.Now().UTC(),
		State: "alive", Self: true, CA: id.issuerFP}
	c.handlers[nsCA] = c.applyBundle
	c.nsLock(nsCA, true)
	c.nsLock(nsRevoked, true)
	c.rpcs["cluster.renew"] = c.handleRenew
	n, maxRev, err := c.st.load(c.replicaPath(), time.Now())
	c.clk.observe(maxRev)
	if err != nil {
		c.log.Warn("replicated state not all loaded: what is missing comes back from the other nodes", "items", n, "err", err)
	} else if n > 0 {
		c.log.Info("replicated state loaded", "items", n)
	}
	for _, p := range c.loadPeers() {
		if p.Name != c.self.Name && ValidName(p.Name) {
			c.members[p.Name] = &Member{Name: p.Name, Addr: p.Addr, Site: p.Site, State: "dead"}
		}
	}
	return c, nil
}

func (c *Cluster) replicaPath() string { return filepath.Join(c.opt.Dir, "replica.json") }
func (c *Cluster) peersPath() string   { return filepath.Join(c.opt.Dir, "members.json") }

func (c *Cluster) loadPeers() []Peer {
	var ps []Peer
	if b, err := os.ReadFile(c.peersPath()); err == nil {
		_ = json.Unmarshal(b, &ps)
	}
	return ps
}

func (c *Cluster) savePeers() {
	c.peerSaveMu.Lock()
	defer c.peerSaveMu.Unlock()
	c.mu.RLock()
	ps := make([]Peer, 0, len(c.members))
	for _, m := range c.members {
		if m.Addr != "" {
			ps = append(ps, Peer{Name: m.Name, Addr: m.Addr, Site: m.Site})
		}
	}
	c.mu.RUnlock()
	sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
	b, _ := json.MarshalIndent(ps, "", "  ")
	tmp := c.peersPath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, c.peersPath())
	}
}

// Name is this node's name.
func (c *Cluster) Name() string { return c.opt.Node }

// Secret is the cluster's shared secret (nil when the files lack one).
func (c *Cluster) Secret() []byte {
	b, _ := ReadSecret(c.opt.Dir)
	return b
}

// Done is closed when the node stops.
func (c *Cluster) Done() <-chan struct{} { return c.stop }

// Dir is where the cluster's files are.
func (c *Cluster) Dir() string { return c.opt.Dir }

// Site is this node's site.
func (c *Cluster) Site() string { return c.opt.Site }

// ClusterName is the cluster's name.
func (c *Cluster) ClusterName() string { return c.info.Name }

// CanAdmit reports whether this node holds the authority's key.
func (c *Cluster) CanAdmit() bool { return c.ident().caKey != nil }

// Addr is the address other nodes reach this one at.
func (c *Cluster) Addr() string { return c.opt.Advertise }

// CertExpiry is when this node's certificate expires.
func (c *Cluster) CertExpiry() time.Time { return c.ident().expiry }

// SetLocal publishes what this node runs.
func (c *Cluster) SetLocal(roles []string, sip map[string][]string, wants []string, http string) {
	c.mu.Lock()
	c.self.Roles = append([]string(nil), roles...)
	c.self.SIP = sip
	c.self.Wants = append([]string(nil), wants...)
	for _, ns := range []string{nsRevoked, nsCA} {
		if len(wants) > 0 && !slices.Contains(c.self.Wants, ns) {
			c.self.Wants = append(c.self.Wants, ns)
		}
	}
	c.self.HTTP = http
	c.mu.Unlock()
}

// SetTransferProof publishes whether this node's P-CSCF gives the proof
// of its handsets' transfers (Member.TransferProof; sent with its next
// heartbeat).
func (c *Cluster) SetTransferProof(on bool) {
	c.mu.Lock()
	c.self.TransferProof = on
	c.mu.Unlock()
}

// SetFloating publishes this node's claims on floating addresses (sent
// with its next heartbeat).
func (c *Cluster) SetFloating(claims []failover.Claim) {
	c.mu.Lock()
	c.self.Floating = append([]failover.Claim(nil), claims...)
	c.mu.Unlock()
}

// SetStats installs the function that reports this node's figures.
func (c *Cluster) SetStats(f func() map[string]int64) { c.statsFn.Store(&f) }

// Handle installs the function that applies other nodes' items of a
// namespace to this node. It runs one item at a time.
func (c *Cluster) Handle(ns string, f func(Item)) {
	c.nsLock(ns, true)
	c.hmu.Lock()
	c.handlers[ns] = f
	c.hmu.Unlock()
}

// HandleBatch installs the function that applies other nodes' items of a
// namespace a batch at a time, for namespaces whose items cost much to
// apply one by one: it gets the items of a received batch (of up to
// repairBatch items) that changed something, the newest of each key, in
// order, after the batch's other items. It takes the place of Handle for
// the namespace.
func (c *Cluster) HandleBatch(ns string, f func([]Item)) {
	c.nsLock(ns, true)
	c.hmu.Lock()
	if c.batches == nil {
		c.batches = map[string]func([]Item){}
	}
	c.batches[ns] = f
	c.hmu.Unlock()
}

// nsLock is a namespace's lock. It is made (create) for the namespaces
// this node writes or applies, all named in its code; a namespace that
// only passes through this node has none, and needs none.
func (c *Cluster) nsLock(ns string, create bool) *sync.Mutex {
	c.nsMu.Lock()
	defer c.nsMu.Unlock()
	mu := c.nsLocks[ns]
	if mu == nil && create {
		if c.nsLocks == nil {
			c.nsLocks = map[string]*sync.Mutex{}
		}
		mu = &sync.Mutex{}
		c.nsLocks[ns] = mu
	}
	return mu
}

// HandleRPC installs a method other nodes can call.
func (c *Cluster) HandleRPC(method string, h RPCHandler) {
	c.hmu.Lock()
	c.rpcs[method] = h
	c.hmu.Unlock()
}

// Start listens and connects to the other nodes.
func (c *Cluster) Start() error {
	ln, err := net.Listen("tcp", c.opt.Listen)
	if err != nil {
		return fmt.Errorf("cluster listener %s: %w", c.opt.Listen, err)
	}
	c.ln = ln
	c.srvTLS = c.serverTLS()
	if c.opt.Advertise == "" || c.opt.Advertise == c.opt.Listen {
		// A port chosen by the system (tests) is learnt from the socket.
		if _, port, _ := net.SplitHostPort(c.opt.Listen); port == "0" {
			c.mu.Lock()
			c.self.Addr = ln.Addr().String()
			c.opt.Advertise = c.self.Addr
			c.mu.Unlock()
		}
	}
	c.wg.Add(4)
	go c.acceptLoop()
	go c.renewLoop()
	go c.heartbeat()
	go c.flusher()
	go c.persister()
	for _, p := range append(append([]string(nil), c.opt.Peers...), c.info.Peers...) {
		c.ensureDial(p)
	}
	c.mu.RLock()
	for _, m := range c.members {
		go c.ensureDial(m.Addr)
	}
	c.mu.RUnlock()
	c.log.Info("cluster started", "node", c.self.Name, "site", c.self.Site, "listen", c.opt.Listen, "cluster", c.info.Name)
	return nil
}

// Stop says goodbye to the other nodes and saves state.
func (c *Cluster) Stop() {
	if c.stopped.Swap(true) {
		return
	}
	// Queue all pending changes before the peer processes our departure.
	// Link writers deliver these frames in FIFO order.
	c.flushQueue()
	c.mu.RLock()
	ls := make([]*link, 0, len(c.links))
	for _, l := range c.links {
		ls = append(ls, l)
	}
	c.mu.RUnlock()
	for _, l := range ls {
		l.send(&Frame{T: "bye"})
	}
	// The peer closes its stream after processing the goodbye. Bound
	// total shutdown time even if a peer has lost connectivity.
	deadline := time.NewTimer(500 * time.Millisecond)
wait:
	for _, l := range ls {
		select {
		case <-l.quit:
		case <-deadline.C:
			break wait
		}
	}
	deadline.Stop()
	close(c.stop)
	if c.ln != nil {
		c.ln.Close()
	}
	for _, l := range ls {
		l.close("stopping")
	}
	// Links that came up meanwhile.
	c.mu.RLock()
	ls = ls[:0]
	for _, l := range c.links {
		ls = append(ls, l)
	}
	c.mu.RUnlock()
	for _, l := range ls {
		l.close("stopping")
	}
	c.wg.Wait()
	// What the links' workers are applying is applied before the last
	// checkpoint (what they still had queued is dropped, and comes again
	// from the peers).
	applied := make(chan struct{})
	go func() { c.applying.Wait(); close(applied) }()
	select {
	case <-applied:
	case <-time.After(stopApplyWait):
		c.log.Warn("cluster stopped while replicated items were still being applied")
	}
	// Nodes of earlier versions read only the checkpoint: one holding
	// every item lets this node go back to such a version.
	switch sv, err := c.st.checkpoint(c.replicaPath(), true); {
	case !sv.complete:
		c.log.Warn("replicated state not saved in full: before starting an earlier version of hyperion-ims here, run 'hyperion-ims cluster checkpoint -config FILE'", "err", err)
	case err != nil:
		c.log.Warn("replicated state saved in full, but the large items' own files not updated", "items", sv.items, "large", sv.large, "err", err)
	default:
		c.log.Info("replicated state saved in full", "items", sv.items, "large", sv.large)
	}
	c.savePeers()
}

// ---------------------------------------------------------------- links

type link struct {
	c         *Cluster
	name      string
	nc        net.Conn
	outbound  bool
	selective bool
	out       chan *Frame
	quit      chan struct{}
	once      sync.Once
	// work holds the frames the link's worker applies in the order they
	// came (replicated items and repair): the reader goes on reading,
	// heartbeats included, while they are applied. backlog counts them,
	// with those of the other links to the same peer.
	work    chan queuedFrame
	backlog *backlog
	// heard is when the last bytes came from the peer (unix ns), or when
	// the peer's goodbye last waited for the frames before it (settle).
	heard atomic.Int64
}

type queuedFrame struct {
	f *Frame
	n int
}

// backlog counts a peer's frames waiting for this node's workers, over all
// the links to the peer: a link that replaces another one shares the
// budget with its predecessor's frames, still being applied, rather than
// getting one of its own.
type backlog struct {
	bytes, frames atomic.Int64
	// dropped counts the frames left out since the last anti-entropy pass
	// that was to bring them back, and warned is when that was last
	// logged (unix ns).
	dropped, warned atomic.Int64
}

// applyBudget and maxQueued bound a peer's frames waiting for this node's
// workers. Past them its frames are left out until the workers catch up,
// and an anti-entropy pass then brings them back.
const (
	applyBudget = 64 << 20
	maxQueued   = 1024
)

// writeWait is how long a link may take to send each piece of a frame.
const writeWait = 15 * time.Second

// stopApplyWait bounds how long Stop waits for the links' workers, and
// settleWait how long a goodbye waits for the frames that came before it.
const (
	stopApplyWait = 5 * time.Second
	settleWait    = 5 * time.Second
)

// limits are the bounds of a peer's backlog.
func (c *Cluster) limits() (bytes, frames int64) {
	bytes, frames = c.budgetBytes, c.budgetFrames
	if bytes <= 0 {
		bytes = applyBudget
	}
	if frames <= 0 {
		frames = maxQueued
	}
	return bytes, frames
}

// backlogOf is the backlog of a peer's frames, shared by its links.
func (c *Cluster) backlogOf(name string) *backlog {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.backlogs[name]
	if b == nil {
		if c.backlogs == nil {
			c.backlogs = map[string]*backlog{}
		}
		b = &backlog{}
		c.backlogs[name] = b
	}
	return b
}

// newLink makes the link to a peer over nc.
func (c *Cluster) newLink(name string, nc net.Conn, outbound, selective bool) *link {
	return &link{c: c, name: name, nc: nc, outbound: outbound, selective: selective, out: make(chan *Frame, 4096),
		quit: make(chan struct{}), work: make(chan queuedFrame, maxQueued), backlog: c.backlogOf(name)}
}

func (l *link) send(f *Frame) bool {
	select {
	case <-l.quit:
		return false
	default:
	}
	select {
	case l.out <- f:
		return true
	case <-l.quit:
		return false
	default:
		l.close("send queue full")
		return false
	}
}

func (l *link) writer() {
	bw := bufio.NewWriterSize(deadlineWriter{nc: l.nc, wait: writeWait}, 64<<10)
	for {
		select {
		case f := <-l.out:
			if err := writeFrame(bw, f); err != nil {
				if errors.Is(err, errFrameTooBig) {
					l.c.log.Warn("frame too large, dropped", "peer", l.name, "type", f.T)
					continue
				}
				l.close("write: " + err.Error())
				return
			}
			l.c.sent.Add(1)
			if len(l.out) == 0 {
				if err := bw.Flush(); err != nil {
					l.close("write: " + err.Error())
					return
				}
			}
		case <-l.quit:
			return
		}
	}
}

// deadlineWriter writes in pieces, each with its own deadline: a large
// frame on a slow link fails only when the link stops moving.
type deadlineWriter struct {
	nc   net.Conn
	wait time.Duration
}

func (w deadlineWriter) Write(p []byte) (int, error) {
	const piece = 256 << 10
	done := 0
	for done < len(p) {
		end := min(len(p), done+piece)
		_ = w.nc.SetWriteDeadline(time.Now().Add(w.wait))
		n, err := w.nc.Write(p[done:end])
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

// progressReader reads a link's connection. Whatever arrives shows the peer
// alive, and the link is given up after idle without anything arriving
// (not idle per frame): a large frame on a slow link takes as long as it
// needs while it moves.
type progressReader struct {
	l     *link
	idle  time.Duration
	armed time.Time
}

func (r *progressReader) Read(p []byte) (int, error) {
	if now := time.Now(); now.Sub(r.armed) > r.idle/4 {
		_ = r.l.nc.SetReadDeadline(now.Add(r.idle))
		r.armed = now
	}
	n, err := r.l.nc.Read(p)
	if n > 0 {
		r.l.heard.Store(time.Now().UnixNano())
	}
	return n, err
}

// reader reads the link's frames. Heartbeats, membership and calls are
// handled at once; the rest goes to the link's worker (applier), so that
// neither a slow handler nor a large frame delays the heartbeats behind.
// It never waits for the worker: what the peer sends is read as it comes,
// so its heartbeats show at any time whether it is still there.
func (l *link) reader() {
	defer close(l.work)
	where := "cluster link " + l.name
	defer safe.Handle(l.c.log, where, func(any) { l.close("reader failed") })
	br := bufio.NewReaderSize(&progressReader{l: l, idle: 3 * l.c.opt.DeadAfter}, 64<<10)
	for {
		f, n, err := readFrameLimit(br, maxFrame)
		if err != nil {
			l.close("read: " + err.Error())
			return
		}
		l.c.recv.Add(1)
		if !l.c.received(l, f) {
			continue
		}
		switch {
		case ordered(f.T):
			l.enqueue(f, n)
		case f.T == "bye":
			// What came before the goodbye is applied first, and the peer
			// has left before its connection closes.
			if !l.settle() {
				return
			}
			safe.Run(l.c.log, where, func() { l.c.handle(l, f) })
		default:
			safe.Run(l.c.log, where, func() { l.c.handle(l, f) })
		}
	}
}

// ordered reports whether a frame goes to the link's worker: replicated
// items and repair do; heartbeats, membership and calls do not.
func ordered(t string) bool {
	switch t {
	case "items", "root1", "leaves1", "vers1", "digest", "vers", "want":
		return true
	}
	return false
}

// enqueue hands an ordered frame of n bytes to the link's worker. While
// the peer's frames already waiting are over its budget, the frame is left
// out instead: the reader goes on, so the peer is never held up by this
// node's backlog (its writes would time out), and once the backlog is
// applied an anti-entropy pass with the peer fetches what was left out.
// Items are last-writer-wins, so one that comes late or twice does no
// harm. A frame finds room whatever its size when nothing waits.
func (l *link) enqueue(f *Frame, n int) {
	b := l.backlog
	budget, frames := l.c.limits()
	if q := b.bytes.Load(); q > 0 && (q+int64(n) > budget || b.frames.Load() >= frames) {
		l.drop()
		return
	}
	b.frames.Add(1)
	b.bytes.Add(int64(n))
	select {
	case l.work <- queuedFrame{f: f, n: n}:
	default:
		// The worker's own queue is full (a link racing its successor).
		b.frames.Add(-1)
		b.bytes.Add(-int64(n))
		l.drop()
	}
}

// drop counts an ordered frame left out while the peer's backlog was full.
// The warning is repeated, at most once a minute for each peer, for as
// long as its frames are left out: a worker that does not catch up (a
// handler that never returns keeps its frame in the backlog) leaves out
// everything the peer replicates while both nodes still answer each
// other's heartbeats, and only this shows it.
func (l *link) drop() {
	c, b := l.c, l.backlog
	c.applyDrops.Add(1)
	n := b.dropped.Add(1)
	now := time.Now().UnixNano()
	// The clock set back ends the minute, rather than silencing the
	// warning until the clock is past the last one again.
	if last := b.warned.Load(); now-last > int64(time.Minute) || now < last {
		b.warned.Store(now)
		c.log.Warn("this node is behind applying another node's replicated items: the next ones are left out, and fetched again once it catches up",
			"peer", l.name, "left_out", n, "backlog_bytes", b.bytes.Load(), "backlog_frames", b.frames.Load())
	}
	// The worker may have caught up meanwhile.
	c.repairAfterDrops(b, l.name)
}

// repairAfterDrops runs an anti-entropy pass with a peer some of whose
// frames were left out, once its backlog is applied: the pass fetches
// them. Either side may start a pass, whatever the repair version.
func (c *Cluster) repairAfterDrops(b *backlog, name string) {
	if b.bytes.Load() != 0 || b.dropped.Load() == 0 {
		return
	}
	c.mu.RLock()
	l := c.links[name]
	c.mu.RUnlock()
	if l == nil || l.backlog != b {
		return
	}
	if n := b.dropped.Swap(0); n > 0 {
		c.log.Info("caught up with another node's replicated items: fetching those left out", "peer", name, "left_out", n)
		c.sendDigest(l)
	}
}

// settle waits, before the peer's goodbye is acted on, until the frames
// that came before it are applied, for at most settleWait: the peer then
// leaves with everything it said known here. Meanwhile it is taken for
// alive, as it said it is leaving, not that it failed.
func (l *link) settle() bool {
	b := l.backlog
	if b.bytes.Load() == 0 {
		return true
	}
	deadline := time.Now().Add(settleWait)
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for b.bytes.Load() > 0 && time.Now().Before(deadline) {
		l.heard.Store(time.Now().UnixNano())
		select {
		case <-t.C:
		case <-l.quit:
			return false
		}
	}
	return true
}

// applier applies the link's ordered frames one at a time, in the order
// they came, those of a link already closed included. Once the node stops,
// what is left is dropped (another anti-entropy pass brings it back).
func (l *link) applier() {
	defer l.c.applying.Done()
	where := "cluster link " + l.name
	b := l.backlog
	for q := range l.work {
		if !l.c.stopped.Load() {
			safe.Run(l.c.log, where, func() { l.c.handle(l, q.f) })
		}
		b.frames.Add(-1)
		if b.bytes.Add(-int64(q.n)) == 0 {
			l.c.repairAfterDrops(b, l.name)
		}
	}
}

func (l *link) close(why string) {
	l.once.Do(func() {
		close(l.quit)
		l.nc.Close()
		l.c.dropLink(l, why)
	})
}

// keep reports whether l is the link to keep when two exist: the one
// dialled by the node with the smaller name.
func (c *Cluster) keep(l *link) bool { return l.outbound == (c.self.Name < l.name) }

func (c *Cluster) addLink(l *link, m *Member) bool {
	c.mu.Lock()
	if c.stopped.Load() {
		c.mu.Unlock()
		return false
	}
	if old := c.links[l.name]; old != nil {
		if c.keep(old) && !c.keep(l) {
			c.mu.Unlock()
			return false
		}
		defer old.close("replaced")
	}
	c.links[l.name] = l
	// The link's worker, started next, is counted while c.mu is held, so
	// before Stop (which sets c.stopped, then takes c.mu) waits for it.
	c.applying.Add(1)
	prev := ""
	cur := c.members[l.name]
	if cur != nil {
		prev = cur.State
	}
	nm := *m
	nm.State, nm.Seen, nm.Self = "alive", time.Now(), false
	if cur != nil {
		nm.RTT = cur.RTT
	}
	c.members[l.name] = &nm
	c.mu.Unlock()
	if prev != "alive" {
		c.memberChanged(nm, prev)
	}
	c.savePeers()
	return true
}

func (c *Cluster) dropLink(l *link, why string) {
	c.mu.Lock()
	if c.links[l.name] != l {
		c.mu.Unlock()
		return
	}
	delete(c.links, l.name)
	var changed *Member
	prev := ""
	if m := c.members[l.name]; m != nil && m.State == "alive" {
		prev = m.State
		m.State = "dead"
		cp := *m
		changed = &cp
	}
	c.mu.Unlock()
	c.log.Info("cluster link closed", "peer", l.name, "reason", why)
	if changed != nil {
		c.memberChanged(*changed, prev)
	}
}

func (c *Cluster) memberChanged(m Member, prev string) {
	c.log.Info("cluster member", "node", m.Name, "site", m.Site, "state", m.State, "was", prev)
	if f := c.OnMember; f != nil {
		f(m, prev)
	}
}

func (c *Cluster) acceptLoop() {
	defer c.wg.Done()
	for {
		nc, err := c.ln.Accept()
		if err != nil {
			if c.stopped.Load() {
				return
			}
			c.log.Warn("cluster accept", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		// Anyone who reaches the port can start a TLS handshake, and each
		// one holds what its peer sent so far: only so many are served at
		// once, and fewer from one address.
		from := remoteIP(nc)
		if !c.unverified.take(from) {
			c.handshakesRefused.Add(1)
			if now := time.Now().UnixNano(); now-c.handshakeWarned.Load() > int64(time.Minute) {
				c.handshakeWarned.Store(now)
				c.log.Warn("cluster connections refused before their handshake: too many at once", "from", from.String(), "refused", c.handshakesRefused.Load())
			}
			nc.Close()
			continue
		}
		setUserTimeout(nc)
		go c.serveConn(tls.Server(nc, c.srvTLS), from)
	}
}

// remoteIP is the address a connection came from.
func remoteIP(nc net.Conn) netip.Addr {
	if ta, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
		return ta.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// maxUnverified is how many connections are served at once whose peer has
// not shown who it is yet (its TLS handshake not done), and
// maxUnverifiedFrom how many of them from one address; handshakeWait is
// how long a peer has for its handshake.
const (
	maxUnverified     = 64
	maxUnverifiedFrom = 8
	handshakeWait     = 5 * time.Second
)

// preauth counts the connections whose peer has not shown who it is yet,
// in all and by address.
type preauth struct {
	mu    sync.Mutex
	total int
	from  map[netip.Addr]int
}

func (p *preauth) take(ip netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total >= maxUnverified || p.from[ip] >= maxUnverifiedFrom {
		return false
	}
	if p.from == nil {
		p.from = map[netip.Addr]int{}
	}
	p.total++
	p.from[ip]++
	return true
}

func (p *preauth) give(ip netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total--
	if p.from[ip]--; p.from[ip] <= 0 {
		delete(p.from, ip)
	}
}

func (c *Cluster) serveConn(nc *tls.Conn, from netip.Addr) {
	unverified := true
	verified := func() {
		if unverified {
			unverified = false
			c.unverified.give(from)
		}
	}
	defer verified()
	defer safe.Handle(c.log, "cluster connection", func(any) { nc.Close() })
	_ = nc.SetDeadline(time.Now().Add(handshakeWait))
	if err := nc.Handshake(); err != nil {
		nc.Close()
		return
	}
	// The peer showed a certificate from the cluster's authorities (the
	// handshake checks it), or none: a node joining, which the join slots
	// bound from here.
	verified()
	if len(nc.ConnectionState().PeerCertificates) == 0 {
		// Anyone who reaches the port gets this far: only a few such
		// connections are served at once, the others are closed.
		select {
		case c.joinSlots <- struct{}{}:
		default:
			c.joinsRefused.Add(1)
			if now := time.Now().UnixNano(); now-c.joinWarned.Load() > int64(time.Minute) {
				c.joinWarned.Store(now)
				c.log.Warn("cluster connections without a certificate refused: too many at once", "from", nc.RemoteAddr().String(), "refused", c.joinsRefused.Load())
			}
			nc.Close()
			return
		}
		defer func() { <-c.joinSlots }()
		c.serveJoin(nc)
		return
	}
	c.runLink(nc, false)
}

// maxJoining is how many connections without a certificate are served at
// once, and joinRequestWait how long one may take to send its request (a
// joining node sends it as soon as the connection is up).
const (
	maxJoining      = 4
	joinRequestWait = 5 * time.Second
)

// runLink exchanges greetings and serves the link until it closes.
func (c *Cluster) runLink(nc *tls.Conn, outbound bool) {
	defer safe.Handle(c.log, "cluster link", func(any) { nc.Close() })
	name, err := c.ident().verifyPeer(nc.ConnectionState().PeerCertificates)
	if err != nil || name == c.self.Name {
		nc.Close()
		return
	}
	if c.revoked(name) {
		c.log.Warn("cluster link refused: node revoked", "peer", name)
		nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	self := c.selfCopy()
	if err := writeFrame(nc, &Frame{T: "hello", Member: &self, Selective: true}); err != nil {
		nc.Close()
		return
	}
	f, err := readFrame(nc)
	if err != nil || f.T != "hello" || f.Member == nil || f.Member.Name != name {
		nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Time{})
	l := c.newLink(name, nc, outbound, f.Selective)
	if !c.addLink(l, f.Member) {
		nc.Close()
		return
	}
	go l.writer()
	go l.applier()
	safe.Run(c.log, "cluster link "+name, func() { c.linkUp(l) })
	l.reader()
}

func (c *Cluster) linkUp(l *link) {
	l.send(&Frame{T: "members", Members: c.peerList()})
	if b := l.backlog; b != nil && b.dropped.Load() > 0 && b.bytes.Load() == 0 {
		// Frames that came over an earlier link were left out: this node
		// fetches them, whichever node starts repairs.
		c.repairAfterDrops(b, l.name)
		return
	}
	c.startRepair(l)
}

func (c *Cluster) selfCopy() Member {
	c.mu.RLock()
	m := c.self
	c.mu.RUnlock()
	if f := c.statsFn.Load(); f != nil {
		m.Stats = (*f)()
	}
	return m
}

func (c *Cluster) peerList() []Peer {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ps := []Peer{{Name: c.self.Name, Addr: c.self.Addr, Site: c.self.Site}}
	for _, m := range c.members {
		if m.State == "alive" && m.Addr != "" {
			ps = append(ps, Peer{Name: m.Name, Addr: m.Addr, Site: m.Site})
		}
	}
	return ps
}

func (c *Cluster) ensureDial(addr string) {
	if addr == "" {
		return
	}
	c.mu.Lock()
	if addr == c.self.Addr || addr == c.opt.Listen || c.dialing[addr] {
		c.mu.Unlock()
		return
	}
	c.dialing[addr] = true
	c.mu.Unlock()
	c.wg.Add(1)
	go c.dialLoop(addr)
}

// connected reports whether a live link exists to the node at addr.
func (c *Cluster) connected(addr string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	name := c.addrName[addr]
	if name == "" {
		for _, m := range c.members {
			if m.Addr == addr {
				name = m.Name
				break
			}
		}
	}
	if name == "" {
		return false
	}
	_, ok := c.links[name]
	return ok
}

func (c *Cluster) dialLoop(addr string) {
	defer c.wg.Done()
	backoff := 250 * time.Millisecond
	d := &tlsDialer{timeout: 5 * time.Second}
	for {
		select {
		case <-c.stop:
			return
		default:
		}
		if c.connected(addr) {
			if !c.sleep(c.opt.Heartbeat) {
				return
			}
			continue
		}
		nc, err := d.dial(addr, c.clientTLS())
		if err != nil {
			if !c.sleep(backoff) {
				return
			}
			backoff = min(backoff*2, 15*time.Second)
			continue
		}
		backoff = 250 * time.Millisecond
		if name, err := c.ident().verifyPeer(nc.ConnectionState().PeerCertificates); err == nil {
			c.mu.Lock()
			c.addrName[addr] = name
			c.mu.Unlock()
			if name == c.self.Name {
				nc.Close()
				return
			}
		}
		c.runLink(nc, true)
		if !c.sleep(100 * time.Millisecond) {
			return
		}
	}
}

func (c *Cluster) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-c.stop:
		return false
	case <-t.C:
		return true
	}
}

// ---------------------------------------------------------------- messages

// dispatch handles a frame from a link at once, whatever its kind.
func (c *Cluster) dispatch(l *link, f *Frame) {
	if c.received(l, f) {
		c.handle(l, f)
	}
}

// received notes a frame from a link: the peer is alive, and a heartbeat
// brings what it says of itself. It is false for a frame buffered on a
// link replaced since, which must not mark its successor as departed or
// overwrite the new member's heartbeat, and is ignored.
func (c *Cluster) received(l *link, f *Frame) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.links[l.name] != l {
		return false
	}
	if m := c.members[l.name]; m != nil {
		m.Seen = time.Now()
		if f.T == "ping" && f.Member != nil && f.Member.Name == l.name {
			rtt := m.RTT
			nm := *f.Member
			nm.State, nm.Seen, nm.RTT, nm.Self = "alive", time.Now(), rtt, false
			*m = nm
		}
	}
	return true
}

// handle acts on a frame.
func (c *Cluster) handle(l *link, f *Frame) {
	switch f.T {
	case "ping":
		l.send(&Frame{T: "pong", Sent: f.Sent})
	case "pong":
		if f.Sent > 0 {
			rtt := time.Since(time.Unix(0, f.Sent)).Microseconds()
			c.mu.Lock()
			if m := c.members[l.name]; m != nil {
				if m.RTT == 0 {
					m.RTT = rtt
				} else {
					m.RTT = (m.RTT*7 + rtt) / 8
				}
			}
			c.mu.Unlock()
		}
	case "members":
		for _, p := range f.Members {
			c.learn(p)
		}
	case "items":
		c.applyItems(f.Items)
	case "root1":
		if l.selective {
			c.onRoots(l, f.Digest)
		}
	case "leaves1":
		if l.selective {
			c.onLeaves(l, f.Buckets)
		}
	case "vers1":
		if l.selective && len(f.Buckets) > 0 {
			c.compareVersions(l, f.Vers, f.Buckets)
		}
	case "digest":
		c.onDigest(l, f.Digest)
	case "vers":
		c.onVers(l, f.Vers)
	case "want":
		c.onWant(l, f.Want)
	case "rpc":
		go c.onRPC(l, f)
	case "rpcr":
		// Only the node a call went to answers it, on the link it went on.
		c.pmu.Lock()
		p, ok := c.pending[f.ID]
		if ok && p.l == l {
			delete(c.pending, f.ID)
		}
		c.pmu.Unlock()
		if ok && p.l == l {
			p.ch <- f
		}
	case "bye":
		c.mu.Lock()
		if c.links[l.name] != l {
			c.mu.Unlock()
			return
		}
		var changed *Member
		if m := c.members[l.name]; m != nil {
			m.State = "left"
			cp := *m
			changed = &cp
		}
		delete(c.links, l.name)
		c.mu.Unlock()
		if changed != nil {
			c.memberChanged(*changed, "alive")
		}
		l.close("peer left")
	}
}

func (c *Cluster) learn(p Peer) {
	if p.Name == "" || p.Name == c.self.Name || !ValidName(p.Name) || c.revoked(p.Name) {
		return
	}
	c.mu.Lock()
	m := c.members[p.Name]
	isNew := m == nil
	if isNew {
		m = &Member{Name: p.Name, Addr: p.Addr, Site: p.Site, State: "joining"}
		c.members[p.Name] = m
	} else if m.Addr == "" {
		m.Addr = p.Addr
	}
	addr := m.Addr
	c.mu.Unlock()
	if isNew {
		c.savePeers()
	}
	c.ensureDial(addr)
}

func (c *Cluster) heartbeat() {
	defer c.wg.Done()
	t := time.NewTicker(c.opt.Heartbeat)
	defer t.Stop()
	n := 0
	lastAE := time.Now()
	for {
		select {
		case <-c.stop:
			return
		case now := <-t.C:
			n++
			self := c.selfCopy()
			c.mu.RLock()
			ls := make([]*link, 0, len(c.links))
			for _, l := range c.links {
				ls = append(ls, l)
			}
			c.mu.RUnlock()
			for _, l := range ls {
				l.send(&Frame{T: "ping", Member: &self, Sent: now.UnixNano()})
			}
			if n%5 == 0 {
				ps := c.peerList()
				for _, l := range ls {
					l.send(&Frame{T: "members", Members: ps})
				}
			}
			if now.Sub(lastAE) >= c.opt.AntiEntropy {
				lastAE = now
				for _, l := range ls {
					c.startRepair(l)
				}
				c.lastAE.Store(now.UnixNano())
			}
			c.checkDead(now)
			c.st.purge(now)
		}
	}
}

func (c *Cluster) checkDead(now time.Time) {
	var dead []*link
	var changed []Member
	c.mu.Lock()
	for name, m := range c.members {
		if m.State != "alive" {
			continue
		}
		// Anything from the peer, a heartbeat or part of a large frame,
		// shows it alive.
		if l := c.links[name]; l != nil {
			if h := l.heard.Load(); h > 0 && time.Unix(0, h).After(m.Seen) {
				m.Seen = time.Unix(0, h)
			}
		}
		if now.Sub(m.Seen) > c.opt.DeadAfter {
			m.State = "dead"
			changed = append(changed, *m)
			if l := c.links[name]; l != nil {
				dead = append(dead, l)
			}
		}
	}
	c.mu.Unlock()
	for _, m := range changed {
		c.memberChanged(m, "alive")
	}
	for _, l := range dead {
		l.close("no heartbeat")
	}
}

func (c *Cluster) persister() {
	defer c.wg.Done()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			if err := c.st.save(c.replicaPath(), false); err != nil {
				c.log.Warn("replicated state not saved", "err", err)
			}
		}
	}
}

// ---------------------------------------------------------------- replication

// Put records a local change and sends it to the other nodes. exp, when
// set, is when the value stops mattering (a registration's expiry).
func (c *Cluster) Put(ns, key string, data any, exp time.Time) (Item, error) {
	mu := c.nsLock(ns, true)
	mu.Lock()
	defer mu.Unlock()
	return c.putLocked(ns, key, data, exp)
}

func (c *Cluster) putLocked(ns, key string, data any, exp time.Time) (Item, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return Item{}, err
	}
	return c.putRawLocked(ns, key, raw, exp), nil
}

func (c *Cluster) putRawLocked(ns, key string, raw json.RawMessage, exp time.Time) Item {
	it := Item{NS: ns, Key: key, Rev: c.clk.now(), Node: c.self.Name, Data: raw}
	if !exp.IsZero() {
		it.Exp = exp.UnixNano()
	}
	c.st.setIfNewer(it)
	c.enqueue(it)
	return it
}

// Delete records a local deletion.
func (c *Cluster) Delete(ns, key string) {
	mu := c.nsLock(ns, true)
	mu.Lock()
	defer mu.Unlock()
	c.deleteLocked(ns, key)
}

func (c *Cluster) deleteLocked(ns, key string) {
	if cur, ok := c.st.get(ns, key); ok && cur.Del {
		return
	}
	now := c.clk.now()
	it := Item{NS: ns, Key: key, Rev: now, Node: c.self.Name, Del: true, Exp: time.Now().Add(c.opt.Tombstones).UnixNano()}
	c.st.setIfNewer(it)
	c.enqueue(it)
}

// Update runs export with replication paused and publishes what it
// returns: the value (put), or ok=false for a deletion. Exporting inside
// keeps a local change from overwriting a newer one just applied.
func (c *Cluster) Update(ns, key string, export func() (data any, exp time.Time, ok bool)) {
	mu := c.nsLock(ns, true)
	mu.Lock()
	defer mu.Unlock()
	data, exp, ok := export()
	if !ok {
		if cur, found := c.st.get(ns, key); found && !cur.Del {
			c.deleteLocked(ns, key)
		}
		return
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return
	}
	if cur, found := c.st.get(ns, key); found && !cur.Del && string(cur.Data) == string(raw) && expClose(cur.Exp, exp) {
		return // nothing new
	}
	c.putRawLocked(ns, key, raw, exp)
}

func expClose(a int64, b time.Time) bool {
	if b.IsZero() {
		return a == 0
	}
	d := a - b.UnixNano()
	return d > -int64(time.Second) && d < int64(time.Second)
}

// Drop removes an item locally without telling anyone (data that expired
// on its own everywhere).
func (c *Cluster) Drop(ns, key string) { c.st.forget(ns, key) }

// Get returns an item.
func (c *Cluster) Get(ns, key string) (Item, bool) { return c.st.get(ns, key) }

// Items lists a namespace's items (deleted ones included).
func (c *Cluster) Items(ns string) []Item { return c.st.items(ns) }

func (c *Cluster) enqueue(it Item) {
	c.qmu.Lock()
	c.queue = append(c.queue, it)
	c.qmu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *Cluster) flusher() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stop:
			return
		case <-c.kick:
		}
		time.Sleep(5 * time.Millisecond) // gather a burst
		c.flushQueue()
	}
}

// Serialise batch delivery with the shutdown drain, including a batch
// already removed from the queue but not yet submitted to each link.
func (c *Cluster) flushQueue() {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	c.qmu.Lock()
	q := c.queue
	c.queue = nil
	c.qmu.Unlock()
	if len(q) == 0 {
		return
	}
	c.mu.RLock()
	type target struct {
		l *link
		m Member
	}
	ts := make([]target, 0, len(c.links))
	for name, l := range c.links {
		if m := c.members[name]; m != nil {
			ts = append(ts, target{l, *m})
		}
	}
	c.mu.RUnlock()
	for _, t := range ts {
		if len(t.m.Wants) == 0 {
			c.sendItems(t.l, q)
			continue
		}
		var batch []Item
		for _, it := range q {
			if t.m.WantsNS(it.NS) {
				batch = append(batch, it)
			}
		}
		c.sendItems(t.l, batch)
	}
}

// maxSkew bounds how far in the future another node's clock may be.
const maxSkew = 5 * time.Minute

const repairBatch = 256

func (c *Cluster) applyItems(items []Item) {
	// Legacy peers may send a large batch. Preserve order but allow local
	// publications between batches while a restarted peer catches up.
	for len(items) > 0 {
		n := min(len(items), repairBatch)
		c.applyBatch(items[:n])
		items = items[n:]
	}
}

func (c *Cluster) applyBatch(items []Item) {
	now := time.Now()
	c.mu.RLock()
	self := c.self
	c.mu.RUnlock()
	// Namespaces applied a batch at a time stay locked until their batch
	// is applied; they are locked in a fixed order.
	var batched []string
	c.hmu.RLock()
	for _, it := range items {
		if c.batches[it.NS] != nil && !slices.Contains(batched, it.NS) {
			batched = append(batched, it.NS)
		}
	}
	c.hmu.RUnlock()
	sort.Strings(batched)
	for _, ns := range batched {
		mu := c.nsLock(ns, true)
		mu.Lock()
		defer mu.Unlock()
	}
	var stored map[string][]Item
	for _, it := range items {
		if !self.WantsNS(it.NS) || it.Expired(now) {
			continue
		}
		if it.Rev > now.Add(maxSkew).UnixNano() {
			c.log.Warn("item from the future ignored (check the clocks)", "ns", it.NS, "key", it.Key, "node", it.Node)
			continue
		}
		if slices.Contains(batched, it.NS) {
			if c.storeNewer(it) {
				if stored == nil {
					stored = map[string][]Item{}
				}
				stored[it.NS] = append(stored[it.NS], it)
			}
			continue
		}
		c.applyOne(it)
	}
	for _, ns := range batched {
		if len(stored[ns]) == 0 {
			continue
		}
		c.hmu.RLock()
		h := c.batches[ns]
		c.hmu.RUnlock()
		its := newestPerKey(stored[ns])
		safe.Run(c.log, "cluster batch handler "+ns, func() { h(its) })
	}
}

// applyOne stores an item from another node and applies it, under its
// namespace's lock.
func (c *Cluster) applyOne(it Item) {
	if mu := c.nsLock(it.NS, false); mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	if !c.storeNewer(it) {
		return
	}
	c.hmu.RLock()
	h := c.handlers[it.NS]
	c.hmu.RUnlock()
	if h != nil {
		safe.Run(c.log, "cluster item handler "+it.NS, func() { h(it) })
	}
}

// storeNewer stores an item from another node when it supersedes what is
// held.
func (c *Cluster) storeNewer(it Item) bool {
	if !c.st.setIfNewer(it) {
		return false
	}
	c.clk.observe(it.Rev)
	c.applied.Add(1)
	return true
}

// newestPerKey keeps the last of each key's items (stored in turn, so the
// newest), in order.
func newestPerKey(items []Item) []Item {
	last := make(map[string]int, len(items))
	for i, it := range items {
		last[it.Key] = i
	}
	out := make([]Item, 0, len(last))
	for i, it := range items {
		if last[it.Key] == i {
			out = append(out, it)
		}
	}
	return out
}

func (c *Cluster) repairMembers(l *link) (Member, Member) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var peer Member
	if m := c.members[l.name]; m != nil {
		peer = *m
	}
	return c.self, peer
}

func (c *Cluster) commonNS(l *link) []string {
	self, peer := c.repairMembers(l)
	var out []string
	for _, ns := range c.st.namespaces() {
		if self.WantsNS(ns) && peer.WantsNS(ns) {
			out = append(out, ns)
		}
	}
	// Namespaces the peer has and this node lacks surface through its digest.
	return out
}

func (c *Cluster) sendDigest(l *link) {
	now := time.Now()
	dg := map[string]string{}
	kind, digest := "digest", c.st.digest
	if l.selective {
		kind, digest = "root1", c.st.bucketRoot
	}
	for _, ns := range c.commonNS(l) {
		dg[ns] = digest(ns, now)
	}
	l.send(&Frame{T: kind, Digest: dg})
}

func (c *Cluster) onDigest(l *link, dg map[string]string) {
	now := time.Now()
	self, peer := c.repairMembers(l)
	vers := map[string][]Ver{}
	seen := map[string]bool{}
	for ns, d := range dg {
		seen[ns] = true
		if !self.WantsNS(ns) {
			continue
		}
		if c.st.digest(ns, now) != d {
			vers[ns] = c.st.versions(ns, now)
		}
	}
	// Namespaces only this node has.
	for _, ns := range c.st.namespaces() {
		if !seen[ns] && self.WantsNS(ns) && peer.WantsNS(ns) {
			if v := c.st.versions(ns, now); len(v) > 0 {
				vers[ns] = v
			}
		}
	}
	if len(vers) > 0 {
		l.send(&Frame{T: "vers", Vers: vers})
	}
}

// onVers compares the peer's versions with ours: it sends what the peer
// lacks and asks for what we lack.
func (c *Cluster) onVers(l *link, vers map[string][]Ver) {
	c.compareVersions(l, vers, nil)
}

func (c *Cluster) compareVersions(l *link, vers map[string][]Ver, leaves map[string][]byte) {
	now := time.Now()
	self, peer := c.repairMembers(l)
	want := map[string][]string{}
	var push []Item
	for ns, theirs := range vers {
		if !self.WantsNS(ns) {
			continue
		}
		indexes := leaves[ns]
		if leaves != nil && (!peer.WantsNS(ns) || !validLeaves(indexes, theirs)) {
			continue
		}
		have := make(map[string]Ver, len(theirs))
		for _, v := range theirs {
			have[v.Key] = v
		}
		for _, it := range c.st.itemsIn(ns, indexes) {
			if it.Expired(now) {
				continue
			}
			v := Ver{Key: it.Key, Rev: it.Rev, Node: it.Node, Del: it.Del}
			if t, ok := have[it.Key]; !ok || v.newer(t) {
				if peer.WantsNS(ns) {
					push = append(push, it)
				}
			} else if t.newer(v) {
				want[ns] = append(want[ns], it.Key)
			}
			delete(have, it.Key)
		}
		for k := range have {
			want[ns] = append(want[ns], k)
		}
	}
	c.sendItems(l, push)
	if len(want) > 0 {
		l.send(&Frame{T: "want", Want: want})
	}
}

func (c *Cluster) onWant(l *link, want map[string][]string) {
	var out []Item
	for ns, keys := range want {
		for _, k := range keys {
			if it, ok := c.st.get(ns, k); ok {
				out = append(out, it)
			}
		}
	}
	c.sendItems(l, out)
}

func (c *Cluster) sendItems(l *link, items []Item) {
	// The enqueue/repair slices are immutable after publication. Share
	// segments with the writer, and never combine a large value with its
	// neighbours at the cost of exceeding the receiver's frame limit.
	for len(items) > 0 {
		size, n := 0, 0
		for n < len(items) && n < repairBatch {
			it := items[n]
			add := len(it.Data) + 6*(len(it.NS)+len(it.Key)+len(it.Node)) + 128
			if n > 0 && size+add > 4<<20 {
				break
			}
			size += add
			n++
		}
		if !l.send(&Frame{T: "items", Items: items[:n:n]}) {
			return
		}
		items = items[n:]
	}
}

// Sync runs an anti-entropy pass with every linked node now.
func (c *Cluster) Sync() {
	c.mu.RLock()
	ls := make([]*link, 0, len(c.links))
	for _, l := range c.links {
		ls = append(ls, l)
	}
	c.mu.RUnlock()
	for _, l := range ls {
		c.sendDigest(l)
	}
}

// ---------------------------------------------------------------- RPC

func (c *Cluster) onRPC(l *link, f *Frame) {
	c.hmu.RLock()
	h := c.rpcs[f.Method]
	c.hmu.RUnlock()
	rep := &Frame{T: "rpcr", ID: f.ID}
	if h == nil {
		rep.Err = "unknown method " + f.Method
		l.send(rep)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := func() (res any, err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("panic: %v", p)
			}
		}()
		return h(ctx, l.name, f.Body)
	}()
	if err != nil {
		rep.Err = err.Error()
	} else if res != nil {
		b, err := json.Marshal(res)
		if err != nil {
			rep.Err = err.Error()
		} else {
			rep.Body = b
		}
	}
	l.send(rep)
}

// pendingCall is a call waiting for its answer, from the link it was sent
// on.
type pendingCall struct {
	ch chan *Frame
	l  *link
}

// Call runs a method on another node and decodes its answer into out.
func (c *Cluster) Call(ctx context.Context, node, method string, in, out any) error {
	c.mu.RLock()
	l := c.links[node]
	c.mu.RUnlock()
	if l == nil {
		return ErrUnreachable
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ch := make(chan *Frame, 1)
	c.pmu.Lock()
	if c.pending == nil {
		c.pending = map[uint64]pendingCall{}
	}
	// Unpredictable, so a call's answer cannot be guessed ahead.
	id := rand.Uint64()
	for {
		if _, taken := c.pending[id]; id != 0 && !taken {
			break
		}
		id = rand.Uint64()
	}
	c.pending[id] = pendingCall{ch: ch, l: l}
	c.pmu.Unlock()
	defer func() {
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
	}()
	if !l.send(&Frame{T: "rpc", ID: id, Method: method, Body: body}) {
		return ErrUnreachable
	}
	select {
	case f := <-ch:
		if f.Err != "" {
			return errors.New(f.Err)
		}
		if out != nil && len(f.Body) > 0 {
			return json.Unmarshal(f.Body, out)
		}
		return nil
	case <-l.quit:
		return ErrUnreachable
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ---------------------------------------------------------------- membership

// Members lists every known node, this one first.
func (c *Cluster) Members() []Member {
	self := c.selfCopy()
	c.mu.RLock()
	out := []Member{self}
	others := make([]Member, 0, len(c.members))
	for _, m := range c.members {
		others = append(others, *m)
	}
	c.mu.RUnlock()
	sort.Slice(others, func(i, j int) bool {
		if others[i].Site != others[j].Site {
			return others[i].Site < others[j].Site
		}
		return others[i].Name < others[j].Name
	})
	return append(out, others...)
}

// Member returns one node.
func (c *Cluster) Member(name string) (Member, bool) {
	if name == c.self.Name {
		return c.selfCopy(), true
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.members[name]
	if !ok {
		return Member{}, false
	}
	return *m, true
}

// Alive reports whether a node is this one or a live member.
func (c *Cluster) Alive(name string) bool {
	if name == c.self.Name {
		return true
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	m := c.members[name]
	return m != nil && m.State == "alive"
}

func rendezvous(key, name string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(name))
	return h.Sum64()
}

// Pool lists the live nodes running a function, best first: this node,
// then nodes at its site (spread by key), then other sites by round-trip
// time.
func (c *Cluster) Pool(role, key string) []Member {
	self := c.selfCopy()
	c.mu.RLock()
	var site, other []Member
	for _, m := range c.members {
		if m.State != "alive" || !m.Has(role) {
			continue
		}
		if m.Site == self.Site {
			site = append(site, *m)
		} else {
			other = append(other, *m)
		}
	}
	c.mu.RUnlock()
	sort.Slice(site, func(i, j int) bool { return rendezvous(key, site[i].Name) > rendezvous(key, site[j].Name) })
	sort.Slice(other, func(i, j int) bool {
		if other[i].RTT != other[j].RTT {
			return other[i].RTT < other[j].RTT
		}
		return rendezvous(key, other[i].Name) > rendezvous(key, other[j].Name)
	})
	var out []Member
	if self.Has(role) {
		out = append(out, self)
	}
	return append(append(out, site...), other...)
}

// Owner names the node that acts for a record last written by origin:
// origin while it is alive, otherwise the live node with the role that
// ranks highest for the key (every node computes the same answer).
func (c *Cluster) Owner(role, key, origin string) string {
	if origin != "" && c.Alive(origin) {
		return origin
	}
	best, bestH := "", uint64(0)
	c.mu.RLock()
	defer c.mu.RUnlock()
	self := c.self
	if self.Has(role) {
		best, bestH = self.Name, rendezvous(key, self.Name)
	}
	for _, m := range c.members {
		if m.State == "alive" && m.Has(role) {
			if h := rendezvous(key, m.Name); best == "" || h > bestH {
				best, bestH = m.Name, h
			}
		}
	}
	return best
}

// IsOwner reports whether this node acts for the record.
func (c *Cluster) IsOwner(role, key, origin string) bool {
	return c.Owner(role, key, origin) == c.self.Name
}

// ForgetNode removes a node that is gone for good from this node's list
// (it comes back if it reconnects). Revoke as well to refuse it.
func (c *Cluster) ForgetNode(name string) bool {
	c.mu.Lock()
	_, ok := c.members[name]
	l := c.links[name]
	if b := c.backlogs[name]; b != nil && b.frames.Load() == 0 {
		delete(c.backlogs, name)
	}
	if ok {
		delete(c.members, name)
		for a, n := range c.addrName {
			if n == name {
				delete(c.addrName, a)
			}
		}
	}
	c.mu.Unlock()
	if l != nil {
		l.close("forgotten")
	}
	if ok {
		c.savePeers()
	}
	return ok
}

const nsRevoked = "cluster.revoked"

// Revoke refuses a node's links from now on, on every node.
func (c *Cluster) Revoke(name string) error {
	if name == c.self.Name {
		return errors.New("a node cannot revoke itself")
	}
	if _, err := c.Put(nsRevoked, name, map[string]any{"by": c.self.Name, "at": time.Now().UTC()}, time.Time{}); err != nil {
		return err
	}
	c.ForgetNode(name)
	return nil
}

func (c *Cluster) revoked(name string) bool {
	it, ok := c.st.get(nsRevoked, name)
	return ok && !it.Del
}

// ---------------------------------------------------------------- joining

func (c *Cluster) serveJoin(nc *tls.Conn) {
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(joinRequestWait))
	f, _, err := readFrameLimit(nc, maxJoinFrame)
	if err != nil || f.T != "join" {
		return
	}
	_ = nc.SetDeadline(time.Now().Add(15 * time.Second))
	var req joinRequest
	reply := func(rep *joinReply, err error) {
		out := &Frame{T: "joined"}
		if err != nil {
			out.Err = err.Error()
			c.log.Warn("cluster join refused", "node", req.Node, "from", nc.RemoteAddr().String(), "err", err)
		} else {
			out.Body, _ = json.Marshal(rep)
			c.log.Info("cluster node admitted", "node", req.Node, "from", nc.RemoteAddr().String())
		}
		_ = writeFrame(nc, out)
	}
	if err := json.Unmarshal(f.Body, &req); err != nil {
		reply(nil, errors.New("bad request"))
		return
	}
	if c.ident().caKey == nil {
		reply(nil, errors.New("this node cannot admit nodes"))
		return
	}
	if !ValidName(req.Node) {
		reply(nil, fmt.Errorf("node name %q is not valid", req.Node))
		return
	}
	if req.Node == c.self.Name || c.Alive(req.Node) {
		reply(nil, fmt.Errorf("a node called %s is already in the cluster", req.Node))
		return
	}
	if c.revoked(req.Node) {
		reply(nil, fmt.Errorf("the name %s was revoked", req.Node))
		return
	}
	csr, err := x509.ParseCertificateRequest(req.CSR)
	if err != nil {
		reply(nil, errors.New("bad certificate request"))
		return
	}
	if err := useToken(c.opt.Dir, req.Secret, req.Node); err != nil {
		reply(nil, err)
		return
	}
	der, err := issue(c.ident().ca, c.ident().caKey, csr, req.Node)
	if err != nil {
		reply(nil, err)
		return
	}
	var peers []string
	for _, p := range c.peerList() {
		peers = append(peers, p.Addr)
	}
	sec, _ := ReadSecret(c.opt.Dir)
	reply(&joinReply{Cert: der, CA: c.ident().ca.Raw, Bundle: string(c.ident().caPEM), Cluster: c.info.Name, Peers: peers, Secret: sec}, nil)
}

// ---------------------------------------------------------------- status

// Status is a summary for the console.
type Status struct {
	Cluster    string    `json:"cluster"`
	Node       string    `json:"node"`
	Site       string    `json:"site"`
	Addr       string    `json:"addr"`
	CanAdmit   bool      `json:"can_admit"`
	CertExpiry time.Time `json:"cert_expiry"`
	// CertIssuer is the authority that issued this node's certificate;
	// Authorities those it trusts (two while the authority is rotated).
	CertIssuer  string         `json:"cert_issuer"`
	Authorities []string       `json:"authorities"`
	Members     []Member       `json:"members"`
	Items       map[string]int `json:"items"`
	Sent        int64          `json:"frames_sent"`
	Received    int64          `json:"frames_received"`
	Applied     int64          `json:"items_applied"`
	LastSync    time.Time      `json:"last_sync"`
	// JoinsRefused counts connections without a certificate closed
	// because too many were open at once, HandshakesRefused connections
	// closed before their handshake for the same reason.
	JoinsRefused      int64 `json:"joins_refused,omitempty"`
	HandshakesRefused int64 `json:"handshakes_refused,omitempty"`
	// ApplyDrops counts the frames of replicated items and repair from
	// other nodes left out because this node was behind applying those
	// before (fetched again by anti-entropy once it caught up).
	ApplyDrops int64 `json:"apply_drops,omitempty"`
	// What the last checkpoint of the replicated state wrote and took,
	// and how many large items are kept in files of their own.
	CheckpointBytes  int64 `json:"checkpoint_bytes,omitempty"`
	CheckpointMillis int64 `json:"checkpoint_ms,omitempty"`
	LargeItemFiles   int64 `json:"large_item_files,omitempty"`
}

// Status reports this node's view of the cluster.
func (c *Cluster) Status() Status {
	id := c.ident()
	st := Status{Cluster: c.info.Name, Node: c.self.Name, Site: c.self.Site, Addr: c.Addr(), CanAdmit: c.CanAdmit(),
		CertExpiry: id.expiry, CertIssuer: id.issuerFP, Authorities: id.caFPs(), Members: c.Members(), Items: c.st.counts(),
		Sent: c.sent.Load(), Received: c.recv.Load(), Applied: c.applied.Load(), JoinsRefused: c.joinsRefused.Load(),
		HandshakesRefused: c.handshakesRefused.Load(), ApplyDrops: c.applyDrops.Load(),
		CheckpointBytes: c.st.savedBytes.Load(), CheckpointMillis: c.st.savedMillis.Load(),
		LargeItemFiles: c.st.largeFiles.Load()}
	if t := c.lastAE.Load(); t > 0 {
		st.LastSync = time.Unix(0, t).UTC()
	}
	return st
}
