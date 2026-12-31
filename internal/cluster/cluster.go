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
	// A caller must opt in before a peer sends a reply in pieces.
	ReplyParts  bool                `json:"reply_parts,omitempty"`
	ReplyBinary bool                `json:"reply_binary,omitempty"` // permits binary pieces as well as JSON
	Part        *replyPart          `json:"part,omitempty"`
	splitReply  bool                // writer only, never set from the wire
	CompactLegs bool                `json:"compact_legs,omitempty"` // greeting supports compact final mobile call records
	Selective   bool                `json:"sync1,omitempty"`        // hello supports selective repair v1
	Buckets     map[string][]byte   `json:"leaves,omitempty"`
	T           string              `json:"t"`
	ID          uint64              `json:"id,omitempty"`
	Member      *Member             `json:"m,omitempty"`
	Members     []Peer              `json:"ms,omitempty"`
	Items       []Item              `json:"it,omitempty"`
	Digest      map[string]string   `json:"dg,omitempty"`
	Vers        map[string][]Ver    `json:"vs,omitempty"`
	Want        map[string][]string `json:"w,omitempty"`
	Sent        int64               `json:"ts,omitempty"`
	Method      string              `json:"mt,omitempty"`
	Body        json.RawMessage     `json:"b,omitempty"`
	Err         string              `json:"e,omitempty"`

	// written is no frame at all: the link's writer closes it when all that
	// was queued before it has been written (Flush).
	written chan struct{}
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
	if f.Part != nil && f.Part.binary {
		return writeBinaryReply(w, f)
	}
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
	return readMessage(r, limit, false)
}

// Only the established, authenticated link reader accepts binary pieces.
// Greetings, admissions and all original frame limits remain JSON only.
func readMessage(r io.Reader, limit uint32, peer bool) (*Frame, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if peer && n&binaryReplyFlag != 0 {
		return readBinaryReply(r, n&^binaryReplyFlag, limit)
	}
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

func (d *tlsDialer) dial(ctx context.Context, addr string, cfg *tls.Config) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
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
	// Exits: the node's S-CSCF places calls to carriers for other cores, from
	// a trunk's floating address that it holds. Nodes of earlier versions do
	// not say so.
	Exits bool `json:"exits,omitempty"`
	// SPIs is where the node's P-CSCF takes the SPIs of security associations
	// from ("4096-8192"), where its phones go with its address from node to
	// node.
	SPIs string `json:"spis,omitempty"`
	// PolicyName is the name that such a P-CSCF opens its sessions at a PCRF
	// under (its Diameter Origin-Host).
	PolicyName string `json:"policy_name,omitempty"`

	// Hears is whom the node takes for alive (standing.go). Nodes of
	// earlier versions do not send it.
	Hears map[string]Heard `json:"hears,omitempty"`
	// Said is when the node said this, by its own steady clock: what it said
	// before that counts no more. Only what came over one link is compared.
	Said int64 `json:"said,omitempty"`

	State string    `json:"state"` // alive, dead, left, joining
	Seen  time.Time `json:"seen"`
	RTT   int64     `json:"rtt_us"`
	Self  bool      `json:"self,omitempty"`

	// Filled in by Members (standing.go). Of a member this node has lost:
	// the live members that still hear it, and whether nothing says yet
	// that it has stopped. Of a live one: whether so long has passed since
	// it confirmed a heartbeat of this node that it may soon take this node
	// for dead.
	HeardBy []string `json:"heard_by,omitempty"`
	Unsure  bool     `json:"unsure,omitempty"`
	Quiet   bool     `json:"quiet,omitempty"`
	// Late says of a live member that it has not answered for half of
	// dead_after, or not yet since it was linked: its greeting may have been
	// held up on its way. That is enough to keep an address by, but not to take
	// one: whether another node still holds it, this member may know by now.
	Late bool `json:"-"`
	// DirectClaims is set only by Members. A recent reply on this very
	// link confirmed both the peer's mobile restart claims and its echo
	// of our current claims. Claims learnt via a third node never qualify.
	DirectClaims bool `json:"-"`
	// Leased says of a dead member whose connection has closed that it may
	// still be there, and cannot take this node for dead yet: a node that holds
	// an address goes on counting it, but takes none by it.
	Leased bool `json:"-"`
	// Lost is by when a member that is not alive had stopped, or fallen silent:
	// what comes from an address of its own after that comes from another node.
	Lost time.Time `json:"-"`
	// Stopped says of a dead member that its process has ended: its host says so.
	Stopped bool `json:"-"`

	joined   time.Time // when it came, or came back (Pool)
	told     time.Time // when its last heartbeat came
	proven   bool      // it has answered a heartbeat since it was linked (Late)
	gone     time.Time // when this node lost it
	lostAt   time.Time // when its link closed (zero: nothing came from it for dead_after)
	ended    bool      // its host has refused a connection since: its process has ended (probe)
	answered bool      // it took a connection after that (probe)
	spared   time.Time // when this node last came back from a pause of its own (checkDead)
	// Confirmed is when this node sent the last heartbeat that the member
	// has answered: the member has heard it since.
	Confirmed time.Time `json:"-"`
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
	// ShadowReplicas enables local, read-only registration placement estimates.
	ShadowReplicas int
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

	epoch       time.Time // when this node started, by its steady clock (stamp)
	mu          sync.RWMutex
	self        Member
	claimed     time.Time // when self's claims on floating addresses lapse (FloatingUntil)
	claimsSince int64     // last local change or lapse, by this node's steady clock
	met         bool      // see Met
	members     map[string]*Member
	heirs       map[string]*Member // Leave: the live members then
	links       map[string]*link
	// greeting counts, by peer, the connections on which the peer has
	// proved its identity and the greetings are being exchanged: each may
	// become the peer's link at any moment (dropLink).
	greeting map[string]int
	dialled  map[string]bool // the peers this node has a connection of its own to, or is making one
	dialing  map[string]bool
	addrName map[string]string // dialled address -> node name

	hmu       sync.RWMutex
	legacyLeg func(Item) (json.RawMessage, bool)
	handlers  map[string]func(Item)
	batches   map[string]func([]Item)
	rpcs      map[string]RPCHandler

	// An item from another node is stored and applied under its
	// namespace's lock, and local changes are made under it, so that a
	// slow namespace holds up only itself.
	nsMu    sync.Mutex
	nsLocks map[string]*sync.Mutex

	pmu     sync.Mutex
	pending map[uint64]*pendingCall

	// pkiMu serialises changes to the node's certificates and trust
	// bundle.
	pkiMu sync.Mutex

	peerSaveMu sync.Mutex
	flushMu    sync.Mutex
	qmu        sync.Mutex
	queue      []Item
	kick       chan struct{}

	shadow  *placementShadow
	statsFn atomic.Pointer[func() map[string]int64]
	// OnMember is called when a member's state changes.
	OnMember func(m Member, previous string)
	// OnChange is called when anything an election among the members rests
	// on may have changed: a member's state, its claims, or whom it hears.
	// It must not block.
	OnChange func()
	// beat has the next heartbeat go out at once (hurry).
	beat chan struct{}

	sent, recv, applied atomic.Int64
	replies             replyCounters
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
	c := &Cluster{opt: opt, epoch: time.Now(), log: opt.Log.With("component", "cluster"), st: newStore(),
		members: map[string]*Member{}, links: map[string]*link{}, greeting: map[string]int{}, dialled: map[string]bool{}, dialing: map[string]bool{}, addrName: map[string]string{},
		handlers: map[string]func(Item){}, batches: map[string]func([]Item){}, rpcs: map[string]RPCHandler{}, pending: map[uint64]*pendingCall{},
		kick: make(chan struct{}, 1), beat: make(chan struct{}, 1), stop: make(chan struct{}), renewKick: make(chan struct{}, 1),
		joinSlots: make(chan struct{}, maxJoining)}
	if opt.ShadowReplicas < 0 || opt.ShadowReplicas > maxShadowReplicas {
		return nil, fmt.Errorf("cluster: shadow replicas must be between 0 and %d", maxShadowReplicas)
	}
	if opt.ShadowReplicas != 0 {
		c.shadow = &placementShadow{stats: PlacementStats{Replicas: opt.ShadowReplicas}}
	}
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
	c.rpcs[partsRPC] = c.partsOf
	n, maxRev, err := c.st.load(c.replicaPath(), time.Now())
	c.clk.observe(maxRev)
	if err != nil {
		c.log.Warn("replicated state not all loaded: what is missing comes back from the other nodes", "items", n, "err", err)
	} else if n > 0 {
		c.log.Info("replicated state loaded", "items", n)
	}
	_, err = os.Stat(c.peersPath()) // written when a link has come up
	c.met = len(c.info.Peers) == 0 || !errors.Is(err, os.ErrNotExist)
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

// Leave is called when this node is about to stop. What its functions still
// send to a pool goes to the nodes that are there now, also once the links to
// them have closed, and to this node only when they do not answer.
func (c *Cluster) Leave() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.heirs = map[string]*Member{}
	for name, m := range c.members {
		if m.State == "alive" {
			cp := *m
			c.heirs[name] = &cp
		}
	}
}

// Stopping reports whether the node is leaving: what it writes from now on
// may not reach the others.
func (c *Cluster) Stopping() bool { return c.stopped.Load() }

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

// SetExits publishes that this node's S-CSCF places calls to carriers for other
// cores (Member.Exits). It is set before Start.
func (c *Cluster) SetExits(on bool) {
	c.mu.Lock()
	c.self.Exits = on
	c.mu.Unlock()
}

// SetSPIs publishes the range of the P-CSCF's SPIs (Member.SPIs). It is set
// before Start.
func (c *Cluster) SetSPIs(r string) {
	c.mu.Lock()
	c.self.SPIs = r
	c.mu.Unlock()
}

// SetPolicyName publishes the P-CSCF's name at a PCRF (Member.PolicyName).
func (c *Cluster) SetPolicyName(name string) {
	c.mu.Lock()
	c.self.PolicyName = name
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
// at once when they changed, and with every heartbeat).
func (c *Cluster) SetFloating(claims []failover.Claim) {
	c.mu.Lock()
	changed := !slices.Equal(c.self.Floating, claims)
	if changed {
		c.claimsSince = c.stamp(time.Now())
	}
	c.self.Floating = append([]failover.Claim(nil), claims...)
	c.mu.Unlock()
	if changed {
		c.hurry()
	}
}

// Met reports whether this node knows its cluster: it began it, or has been
// linked to another node of it, in this run or an earlier one. One that has just
// joined does not know before that who else there is, and what they hold.
func (c *Cluster) Met() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.met
}

// FloatingUntil has this node's claims on floating addresses lapse at t,
// unless it is called again before. A process that was frozen meanwhile, or
// whose elections have stopped, must not go on claiming an address that its
// interface has lost: the others would leave it there, or give way to it.
func (c *Cluster) FloatingUntil(t time.Time) {
	c.mu.Lock()
	again := !c.claimed.IsZero() && time.Now().After(c.claimed)
	if again {
		c.claimsSince = c.stamp(time.Now())
	}
	c.claimed = t
	c.mu.Unlock()
	if again {
		c.hurry()
	}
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
	// A last heartbeat, before anything else that waits: it says that this node
	// has given its addresses up. The others act on it at once, and on the
	// goodbye when they have applied what came before that.
	c.ping(time.Now())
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
	if c.Met() {
		c.savePeers()
	}
}

// ---------------------------------------------------------------- links

type link struct {
	c           *Cluster
	name        string
	nc          net.Conn
	outbound    bool
	selective   bool
	compactLegs bool // immutable after the greeting
	out         chan *Frame
	urgent      chan *Frame // heartbeats and their answers: they pass what is queued in out
	quit        chan struct{}
	once        sync.Once
	stepMu      sync.Mutex
	step        map[string]*progress // by namespace, how far this node is in step (InStep)
	// work holds the frames the link's worker applies in the order they
	// came (replicated items and repair): the reader goes on reading,
	// heartbeats included, while they are applied. backlog counts them,
	// with those of the other links to the same peer.
	work    chan queuedFrame
	backlog *backlog
	// heard is when the last bytes came from the peer (unix ns), or when
	// the peer's goodbye last waited for the frames before it (settle).
	heard atomic.Int64
	// Ping outstanding on this link and the last direct confirmation
	// of the present restart claims. The latter is guarded by c.mu.
	claimPing  atomic.Int64
	claimReply int64
	replyBytes int // incomplete replies on this link, under c.pmu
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
	return &link{c: c, name: name, nc: nc, outbound: outbound, selective: selective, out: make(chan *Frame, 4096), urgent: make(chan *Frame, 256),
		quit: make(chan struct{}), work: make(chan queuedFrame, maxQueued), backlog: c.backlogOf(name)}
}

func (l *link) send(f *Frame) bool {
	select {
	case <-l.quit:
		return false
	default:
	}
	out := l.out
	if f.T == "ping" || f.T == "pong" {
		out = l.urgent
	}
	select {
	case out <- f:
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
	var parts replyWriter
	for {
		f, soon := parts.next(l)
		if f == nil {
			return
		}
		if f.written != nil {
			if err := bw.Flush(); err != nil {
				l.close("write: " + err.Error())
				return
			}
			close(f.written)
			continue
		}
		if err := writeFrame(bw, f); err != nil {
			if errors.Is(err, errFrameTooBig) {
				l.c.log.Warn("frame too large, dropped", "peer", l.name, "type", f.T)
				continue
			}
			l.close("write: " + err.Error())
			return
		}
		l.c.sent.Add(1)
		if soon || len(l.out) == 0 {
			if err := bw.Flush(); err != nil {
				l.close("write: " + err.Error())
				return
			}
			if soon && parts.reply != nil {
				l.c.replies.priority.Add(1)
			}
		}
	}
}

// next waits for the next frame to write, heartbeats and their answers (soon)
// first: a node that holds an address counts the answers, and those must not
// wait for the seconds that a burst of replicated data takes on a slow link. It
// returns nil when the link has closed.
func (l *link) next() (f *Frame, soon bool) {
	select {
	case f = <-l.urgent:
		return f, true
	default:
	}
	select {
	case f = <-l.urgent:
		return f, true
	case f = <-l.out:
		return f, false
	case <-l.quit:
		return nil, false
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
		f, n, err := readMessage(br, maxFrame, true)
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

// addLink makes a connection the link to a member, whose greeting is m. begun is
// when the greetings began: the member was there then. Its greeting may have been
// held up on its way since.
func (c *Cluster) addLink(l *link, m *Member, begun time.Time) bool {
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
	var gone *Member
	cur := c.members[l.name]
	if cur != nil {
		prev = cur.State
		if prev == "alive" && !cur.Started.IsZero() && !m.Started.IsZero() && !cur.Started.Equal(m.Started) {
			// The peer started again before its loss was noticed. What
			// ran on it is gone all the same.
			cp := *cur
			cp.State, prev = "dead", "dead"
			gone = &cp
		}
	}
	nm := *m
	nm.State, nm.Seen, nm.Self = "alive", time.Now(), false
	nm.told, nm.Confirmed, nm.joined = begun, begun, nm.Seen
	if prev == "alive" {
		nm.joined = cur.joined
	} else if nm.Seen.Sub(c.self.Started) < newFor*c.opt.Heartbeat {
		nm.joined = nm.Started // this node is the new one, unless both are
	}
	if nm.Hears != nil {
		nm.Hears[c.self.Name] = Heard{} // it has just read this node's greeting
	}
	if cur != nil {
		nm.RTT = cur.RTT
	}
	c.members[l.name] = &nm
	c.met = true
	// The heartbeat and link reader can update the published member as
	// soon as we unlock. Notify with the state at the instant it joined.
	arrival := nm
	c.mu.Unlock()
	if gone != nil {
		c.memberChanged(*gone, "alive")
	}
	if prev != "alive" {
		c.memberChanged(arrival, prev)
	}
	c.savePeers()
	return true
}

// dropLink forgets a link that closed, and with it takes the peer for dead:
// a node whose process ends is noticed at once. Not so while another
// connection to the peer is being greeted. Two nodes that dial each other
// at the same time have two connections, and the one that settles on the
// second closes the first, which can be seen here before the greeting on
// the second has been read. The peer was never away then, and reporting it
// lost, if only for an instant, would drop its calls' state and could let
// another node take a floating address it holds. That connection decides:
// it becomes the link, or fails (greeted), or dead_after passes.
func (c *Cluster) dropLink(l *link, why string) {
	c.mu.Lock()
	if c.links[l.name] != l {
		c.mu.Unlock()
		return
	}
	delete(c.links, l.name)
	var changed *Member
	moving := c.greeting[l.name] > 0
	if !moving {
		changed = c.lostLocked(l.name)
	}
	c.mu.Unlock()
	c.log.Info("cluster link closed", "peer", l.name, "reason", why, "replaced", moving)
	if changed != nil {
		c.memberChanged(*changed, "alive")
	}
}

// lostLocked marks a live member whose connection closed dead, and returns
// it to be reported (nil when it was not alive). c.mu is held.
func (c *Cluster) lostLocked(name string) *Member {
	m := c.members[name]
	if m == nil || m.State != "alive" {
		return nil
	}
	m.State, m.lostAt, m.answered, m.ended = "dead", time.Now(), false, false
	m.gone = m.lostAt
	cp := *m
	return &cp
}

// greet notes a connection on which the peer has proved its identity.
func (c *Cluster) greet(name string) {
	c.mu.Lock()
	if c.greeting == nil {
		c.greeting = map[string]int{}
	}
	c.greeting[name]++
	c.mu.Unlock()
}

// greeted ends what greet began: the connection is the peer's link now, or
// it failed. A peer left with neither a link nor another connection being
// greeted is lost.
func (c *Cluster) greeted(name string) {
	c.mu.Lock()
	var changed *Member
	if c.greeting[name]--; c.greeting[name] <= 0 {
		delete(c.greeting, name)
		if c.links[name] == nil {
			changed = c.lostLocked(name)
		}
	}
	c.mu.Unlock()
	if changed != nil {
		c.log.Info("cluster peer lost: its other connection failed", "peer", name)
		c.memberChanged(*changed, "alive")
	}
}

func (c *Cluster) memberChanged(m Member, prev string) {
	c.log.Info("cluster member", "node", m.Name, "site", m.Site, "state", m.State, "was", prev)
	// The others wait for this node's word on whom it hears.
	c.hurry()
	c.changed()
	// Only lostLocked sets lostAt. Confirm a closed link while OnMember
	// clears the peer's calls, so that cleanup cannot delay the election.
	if m.State == "dead" && !m.lostAt.IsZero() {
		go c.probe(m)
	}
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
	l := c.exchangeGreetings(nc, name, outbound)
	if l == nil {
		nc.Close()
		return
	}
	go l.writer()
	go l.applier()
	safe.Run(c.log, "cluster link "+name, func() { c.linkUp(l) })
	l.reader()
}

// exchangeGreetings greets a peer that has proved to be name and makes the
// connection its link, or returns nil when it is not to be one.
func (c *Cluster) exchangeGreetings(nc *tls.Conn, name string, outbound bool) *link {
	// The peer closes its other connection to this node only after it has
	// read the greeting sent here, so this is noted before that goes out.
	begun := time.Now()
	c.greet(name)
	defer c.greeted(name)
	if c.stopped.Load() {
		// It has said goodbye. A greeting would bring it back to life at a
		// peer that dials again, and its end would then look like a failure.
		return nil
	}
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	self := c.selfNow()
	if err := writeFrame(nc, &Frame{T: "hello", Member: &self, Selective: true, CompactLegs: true}); err != nil {
		return nil
	}
	f, err := readFrame(nc)
	if err != nil || f.T != "hello" || f.Member == nil || f.Member.Name != name {
		return nil
	}
	_ = nc.SetDeadline(time.Time{})
	l := c.newLink(name, nc, outbound, f.Selective)
	l.compactLegs = f.CompactLegs
	if !c.addLink(l, f.Member, begun) {
		return nil
	}
	if c.revoked(name) { // during the greeting, when Revoke did not see this link
		c.ForgetNode(name)
	}
	return l
}

func (c *Cluster) linkUp(l *link) {
	l.send(&Frame{T: "members", Members: c.peerList()})
	c.hurry() // its answer counts for more than its greeting (Member.Late)
	if b := l.backlog; b != nil && b.dropped.Load() > 0 && b.bytes.Load() == 0 {
		// Frames that came over an earlier link were left out: this node
		// fetches them, whichever node starts repairs.
		c.repairAfterDrops(b, l.name)
		return
	}
	c.startRepair(l)
}

func (c *Cluster) localMember() Member {
	c.mu.RLock()
	m := c.self
	if !c.claimed.IsZero() && time.Now().After(c.claimed) {
		m.Floating = nil
	}
	c.mu.RUnlock()
	return m
}

func (c *Cluster) selfCopy() Member {
	m := c.localMember()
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
	// A host that is gone lets a dial wait for its timeout. Stop does not.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-c.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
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
		nc, err := d.dial(ctx, addr, c.clientTLS())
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
			// A peer known by two addresses (a host name, a second network)
			// has two of these loops. One connection of this node's own is
			// enough: of two dialled by the same node the ends could not
			// agree which to keep (keep), and each would close the other's.
			taken := c.dialled[name] || c.links[name] != nil && c.links[name].outbound
			if !taken {
				c.dialled[name] = true
			}
			c.mu.Unlock()
			if name == c.self.Name {
				nc.Close()
				return
			}
			if taken {
				nc.Close()
				if !c.sleep(c.opt.Heartbeat) {
					return
				}
				continue
			}
			c.runLink(nc, true)
			c.mu.Lock()
			delete(c.dialled, name)
			c.mu.Unlock()
		} else {
			nc.Close()
		}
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
	ok, news, pass := c.note(l, f)
	if news {
		c.changed()
	}
	if pass {
		c.hurry()
	}
	return ok
}

// note is received, without telling anyone: news reports that the peer
// claims or hears something else than before, and pass that the others may have
// to go by this node's word at once. One that cannot hear a node that has just
// taken an address would take it as well until this one's next heartbeat. So
// would one that goes by what this node said of a holder that has been silent
// for long, and is heard here again.
func (c *Cluster) note(l *link, f *Frame) (ok, news, pass bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.links[l.name] != l {
		return false, false, false
	}
	if m := c.members[l.name]; m != nil {
		pass = time.Since(m.Seen) > max(c.opt.DeadAfter-2*c.opt.Heartbeat, c.opt.Heartbeat*3/2)
		m.Seen = time.Now()
		// What it said later may come first: heartbeats and answers are written
		// side by side.
		if w := f.Member; w != nil && w.Name == l.name && (f.T == "ping" || f.T == "pong") && (w.Said == 0 || w.Said >= m.Said) {
			nm := *w
			if f.T == "pong" {
				nm = *m
				nm.Floating, nm.Hears, nm.Said = w.Floating, w.Hears, w.Said
			}
			nm.State, nm.Seen, nm.RTT, nm.Self = "alive", time.Now(), m.RTT, false
			nm.told, nm.Confirmed, nm.joined, nm.proven = nm.Seen, m.Confirmed, m.joined, m.proven
			news = !sameStanding(m, &nm)
			pass = pass || !slices.Equal(m.Floating, nm.Floating)
			c.noteClaimsLocked(l, f, m, &nm)
			*m = nm
		}
	}
	return true, news, pass && len(c.links) > 1
}

// handle acts on a frame.
func (c *Cluster) handle(l *link, f *Frame) {
	switch f.T {
	case "ping":
		w := c.word()
		l.send(&Frame{T: "pong", Sent: f.Sent, Member: &w})
	case "pong":
		if f.Sent > 0 {
			took := time.Duration(c.stamp(time.Now()) - f.Sent)
			rtt := took.Microseconds()
			first := false
			c.mu.Lock()
			if m := c.members[l.name]; m != nil {
				if at := time.Now().Add(-took); at.After(m.Confirmed) && took >= 0 {
					m.Confirmed = at
				}
				first = !m.proven
				m.proven = true
				if m.RTT == 0 {
					m.RTT = rtt
				} else {
					m.RTT = (m.RTT*7 + rtt) / 8
				}
			}
			c.mu.Unlock()
			if first {
				c.changed()
			}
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
	case "rpcr", "rpcr1":
		c.receiveReply(l, f)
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
	t := time.NewTicker(c.pingEvery())
	defer t.Stop()
	n := 0
	lastAE := time.Now()
	last := time.Now() // when this loop last got round
	for {
		select {
		case <-c.stop:
			return
		case <-c.beat:
			c.ping(time.Now())
		case now := <-t.C:
			n++
			ls := c.ping(time.Now()) // the ticker's time can be long past on a busy host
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
			c.checkDead(now, last)
			c.st.purge(now)
			last = time.Now()
		}
	}
}

// ping sends a heartbeat on every link, and returns the links.
func (c *Cluster) ping(now time.Time) []*link {
	self := c.selfNow()
	sent := c.stamp(now)
	c.mu.RLock()
	ls := make([]*link, 0, len(c.links))
	for _, l := range c.links {
		ls = append(ls, l)
	}
	c.mu.RUnlock()
	for _, l := range ls {
		if len(self.Floating) != 0 {
			l.claimPing.Store(sent)
		}
		l.send(&Frame{T: "ping", Member: &self, Sent: sent})
	}
	return ls
}

// checkDead takes the peers nothing has come from for dead_after for dead.
// last is when it could last have looked. A node that could not run in
// between, on a paused virtual machine or an overloaded host, finds their
// heartbeats waiting for it: it judges nobody by its own pause, and gives
// them dead_after to be heard.
func (c *Cluster) checkDead(now, last time.Time) {
	var dead []*link
	var changed []Member
	c.mu.Lock()
	// Taken with the lock held: waiting for it is part of the pause.
	if pause := time.Since(last); pause > c.opt.Heartbeat+c.opt.DeadAfter/2 {
		for _, m := range c.members {
			m.spared = time.Now() // not Seen: others go by whom this node really heard
		}
		c.mu.Unlock()
		c.log.Warn("this node could not run for a while: the other nodes are not judged by it", "pause", pause.Round(time.Millisecond).String())
		return
	}
	for name, m := range c.members {
		if m.State != "alive" {
			continue
		}
		m.Seen = c.lastHeardLocked(m)
		since := m.Seen
		if m.spared.After(since) {
			since = m.spared
		}
		if now.Sub(since) > c.opt.DeadAfter {
			m.State, m.lostAt, m.ended, m.gone = "dead", time.Time{}, false, time.Now()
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

// Count is how many items a namespace has (without deleted ones).
func (c *Cluster) Count(ns string) int { return c.st.count(ns) }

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

// Flush sends what this node has published in a namespace to the nodes that
// want it now, rather than with what else is published within the next few
// milliseconds, and returns when the kernel has it. It goes out then even if
// this process ends at that moment. A link that does not get to it within wait
// is not waited for.
func (c *Cluster) Flush(ns string, wait time.Duration) {
	c.flushQueue()
	written := map[*link]chan struct{}{}
	c.mu.RLock()
	for name, l := range c.links {
		if m := c.members[name]; m != nil && m.WantsNS(ns) {
			written[l] = make(chan struct{})
		}
	}
	c.mu.RUnlock()
	t := time.NewTimer(wait)
	defer t.Stop()
	for l, ch := range written {
		select {
		case l.out <- &Frame{written: ch}:
		default:
			delete(written, l) // its queue is full
		}
	}
	for l, ch := range written {
		select {
		case <-ch:
		case <-l.quit:
		case <-t.C:
			return
		}
	}
}

type publicationTarget struct {
	l *link
	m Member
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
	self := c.self
	ts := make([]publicationTarget, 0, len(c.links))
	for name, l := range c.links {
		if m := c.members[name]; m != nil {
			ts = append(ts, publicationTarget{l, *m})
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
	if c.shadow != nil {
		safe.Run(c.log, "cluster placement comparison", func() { c.shadow.observe(self, ts, q) })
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

// LegacyLegs installs the encoder for peers whose greeting did not
// advertise compact leg support. It must preserve the record's meaning.
func (c *Cluster) LegacyLegs(encode func(Item) (json.RawMessage, bool)) {
	c.hmu.Lock()
	c.legacyLeg = encode
	c.hmu.Unlock()
}

// A link can be new or returning long after a call ended. Convert only at
// send time, including anti-entropy repairs. Never change the stored item or
// a slice shared with another link. Version hashes cover item identity,
// revision and deletion state, which are the same for both encodings.
func (c *Cluster) olderLegs(items []Item) []Item {
	c.hmu.RLock()
	encode := c.legacyLeg
	c.hmu.RUnlock()
	if encode == nil {
		return items
	}
	var out []Item
	for i, it := range items {
		data, ok := encode(it)
		if !ok || data != nil {
			if out == nil {
				out = make([]Item, i, len(items))
				copy(out, items[:i])
			}
			if !ok {
				continue
			}
			it.Data = data
		}
		if out != nil {
			out = append(out, it)
		}
	}
	if out == nil {
		return items
	}
	return out
}

func (c *Cluster) sendItems(l *link, items []Item) {
	if !l.compactLegs && len(items) > 0 {
		items = c.olderLegs(items)
	}
	// The enqueue/repair slices are immutable after publication. Share
	// segments with the writer, and never combine a large value with its
	// neighbours at the cost of exceeding the receiver's frame limit.
	for len(items) > 0 {
		size, n := 0, 0
		for n < len(items) && n < repairBatch {
			it := items[n]
			add := len(it.Data) + 6*(len(it.NS)+len(it.Key)+len(it.Node)) + 128
			if n > 0 && size+add > 512<<10 { // no heartbeat passes a frame that is on its way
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
		} else if len(b) > maxReplyBody {
			rep.Err = errFrameTooBig.Error()
		} else {
			rep.Body = b
			rep.splitReply = f.ReplyParts && len(b) > replyPiece
			rep.ReplyBinary = rep.splitReply && f.ReplyBinary
		}
	}
	l.send(rep)
}

// pendingCall is a call waiting for its answer, from the link it was sent
// on.
type pendingCall struct {
	ch chan *Frame
	l  *link
	// Only the reader appends pieces. After the last one the caller
	// owns them and decodes the response off the link reader.
	segmented, binary bool
	total, received   int
	pieces            [][]byte
}

// Call runs a method on another node and decodes its answer into out.
func (c *Cluster) Call(ctx context.Context, node, method string, in, out any) error {
	c.mu.RLock()
	l := c.links[node]
	c.mu.RUnlock()
	if l == nil {
		c.replies.unavailable.Add(1)
		return ErrUnreachable
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ch := make(chan *Frame, 1)
	c.pmu.Lock()
	if c.pending == nil {
		c.pending = map[uint64]*pendingCall{}
	}
	// Unpredictable, so a call's answer cannot be guessed ahead.
	id := rand.Uint64()
	for {
		if _, taken := c.pending[id]; id != 0 && !taken {
			break
		}
		id = rand.Uint64()
	}
	p := &pendingCall{ch: ch, l: l}
	c.pending[id] = p
	c.pmu.Unlock()
	decoded := false
	defer func() {
		c.pmu.Lock()
		if c.pending[id] == p {
			c.finishReply(id, p)
		}
		if p.segmented {
			if decoded {
				c.replies.decoded.Add(1)
				if p.binary {
					c.replies.binary.Add(1)
				}
			} else {
				c.replies.discarded.Add(1)
			}
		}
		c.pmu.Unlock()
	}()
	if !l.send(&Frame{T: "rpc", ID: id, Method: method, Body: body, ReplyParts: true, ReplyBinary: true}) {
		c.replies.unavailable.Add(1)
		return ErrUnreachable
	}
	select {
	case f := <-ch:
		if f.Err != "" {
			return errors.New(f.Err)
		}
		if f.T == "rpcr1" {
			err := p.decode(out)
			decoded = err == nil
			return err
		}
		if out != nil && len(f.Body) > 0 {
			return json.Unmarshal(f.Body, out)
		}
		return nil
	case <-l.quit:
		c.replies.lost.Add(1)
		return ErrUnreachable
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ---------------------------------------------------------------- membership

// Members lists every known node, this one first.
func (c *Cluster) Members() []Member {
	self, now := c.selfNow(), time.Now()
	self.Said = 0
	c.mu.RLock()
	out := []Member{self}
	others := make([]Member, 0, len(c.members))
	for _, m := range c.members {
		cp := *m
		switch cp.State {
		case "dead", "joining": // or known by the others' word alone
			c.standingLocked(&cp, now)
			// A silent one is missed later than it fell silent, and an address of
			// its own is not taken over before dead_after has passed.
			if cp.Lost = m.gone; m.Seen.Add(c.opt.DeadAfter / 2).Before(m.gone) {
				cp.Lost = m.Seen.Add(c.opt.DeadAfter / 2)
			}
			cp.Stopped = m.ended
		case "left":
			cp.Lost = m.Seen
		case "alive":
			cp.Quiet = now.Sub(m.Confirmed) > c.leaseTime()
			cp.Late = now.Sub(m.Confirmed) > c.opt.DeadAfter/2 || !m.proven
		}
		if cp.State != "left" {
			c.latestLocked(&cp)
		}
		cp.DirectClaims = cp.Said == m.Said && c.directClaimsLocked(&cp, now)
		cp.Said = 0 // between the nodes only
		others = append(others, cp)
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

// newFor is how many heartbeats a node counts as new for the pools.
const newFor = 3

// Pool lists the live nodes running a function, best first: this node,
// then nodes at its site (spread by key), then other sites by round-trip
// time. A node that has only just come, or come back, is named last: it is
// still fetching what it missed, and knows neither the newest registrations
// nor the newest calls.
func (c *Cluster) Pool(role, key string) []Member {
	return c.rankedPool(role, key, c.selfCopy())
}

// SIPPool returns only the SIP endpoints in Pool order. Do not collect
// operational counters, which can walk every registered phone, just to
// select a target for a request. No route or membership is cached.
func (c *Cluster) SIPPool(role, key string) []string {
	var endpoints []string
	for _, m := range c.rankedPool(role, key, c.localMember()) {
		endpoints = append(endpoints, m.SIP[role]...)
	}
	return endpoints
}

func (c *Cluster) rankedPool(role, key string, self Member) []Member {
	c.mu.RLock()
	members, leaving := c.members, c.heirs != nil
	if leaving {
		members = c.heirs
	}
	// Keep pointers only under the read lock. Most pools fit on the
	// stack here, and even a sparse role gets an exact-sized result.
	var small [8]*Member
	peers := small[:0]
	for _, m := range members {
		if m.State == "alive" && m.Has(role) {
			peers = append(peers, m)
		}
	}
	n := len(peers)
	includeSelf := self.Has(role)
	if includeSelf {
		n++
	}
	if n == 0 {
		c.mu.RUnlock()
		return nil
	}
	out := make([]Member, n)
	ranked := out
	if includeSelf {
		if leaving {
			out[n-1] = self
			ranked = out[:n-1]
		} else {
			self.joined = self.Started
			out[0] = self
			ranked = out[1:]
		}
	}
	for i, m := range peers {
		ranked[i] = *m
	}
	c.mu.RUnlock()
	if len(ranked) > 1 {
		sort.Slice(ranked, func(i, j int) bool {
			a, b := &ranked[i], &ranked[j]
			local := a.Site == self.Site
			if local != (b.Site == self.Site) {
				return local
			}
			if !local && a.RTT != b.RTT {
				return a.RTT < b.RTT
			}
			return rendezvous(key, a.Name) > rendezvous(key, b.Name)
		})
	}
	if leaving {
		return out
	}
	return knownFirst(out, time.Now().Add(-newFor*c.opt.Heartbeat))
}

// knownFirst preserves the ranking within each age group. The usual
// all-established pool needs no second copy of the member list.
func knownFirst(out []Member, since time.Time) []Member {
	seenNew := false
	for i := range out {
		if out[i].joined.After(since) {
			seenNew = true
		} else if seenNew {
			known := slices.DeleteFunc(slices.Clone(out), func(m Member) bool { return m.joined.After(since) })
			return append(known, slices.DeleteFunc(out, func(m Member) bool { return !m.joined.After(since) })...)
		}
	}
	return out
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
	Replies    ReplyStatus `json:"replies"`
	Cluster    string      `json:"cluster"`
	Node       string      `json:"node"`
	Site       string      `json:"site"`
	Addr       string      `json:"addr"`
	CanAdmit   bool        `json:"can_admit"`
	CertExpiry time.Time   `json:"cert_expiry"`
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
	// ShadowPlacement is local only and omitted unless the comparison is enabled.
	ShadowPlacement *PlacementStats `json:"shadow_placement,omitempty"`
	// What the last checkpoint of the replicated state wrote and took,
	// and how many large items are kept in files of their own.
	CheckpointBytes  int64 `json:"checkpoint_bytes,omitempty"`
	CheckpointMillis int64 `json:"checkpoint_ms,omitempty"`
	LargeItemFiles   int64 `json:"large_item_files,omitempty"`
}

// Status reports this node's view of the cluster.
func (c *Cluster) Status() Status {
	id := c.ident()
	st := Status{Replies: c.replies.snapshot(), Cluster: c.info.Name, Node: c.self.Name, Site: c.self.Site, Addr: c.Addr(), CanAdmit: c.CanAdmit(),
		CertExpiry: id.expiry, CertIssuer: id.issuerFP, Authorities: id.caFPs(), Members: c.Members(), Items: c.st.counts(),
		Sent: c.sent.Load(), Received: c.recv.Load(), Applied: c.applied.Load(), JoinsRefused: c.joinsRefused.Load(),
		HandshakesRefused: c.handshakesRefused.Load(), ApplyDrops: c.applyDrops.Load(),
		ShadowPlacement: c.shadow.snapshot(),
		CheckpointBytes: c.st.savedBytes.Load(), CheckpointMillis: c.st.savedMillis.Load(),
		LargeItemFiles: c.st.largeFiles.Load()}
	if t := c.lastAE.Load(); t > 0 {
		st.LastSync = time.Unix(0, t).UTC()
	}
	return st
}
