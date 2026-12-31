// Package pcscf is the Proxy-CSCF (TS 24.229 §5.2): the UE's first hop.
// It runs IMS security agreement with IPsec (TS 33.203), adds Path and
// enforces the Service-Route, asserts identities, requests QoS for the
// signalling bearer and each call over Rx, handles emergency calls, and
// delivers terminating requests to the address and protected port the UE
// registered from (NAT safe).
package pcscf

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/metrics"
	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/reginfo"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// UE is one registered UE contact as the P-CSCF knows it.
type UE struct {
	Contact      string         `json:"contact"`
	ContactKey   string         `json:"-"`
	Src          netip.AddrPort `json:"source"`
	Proto        string         `json:"proto"`
	IMPI         string         `json:"impi"`
	IMPUs        []string       `json:"impus"`
	ServiceRoute []string       `json:"service_route"`
	Expires      time.Time      `json:"expires"`
	Registered   time.Time      `json:"registered"`
	// Refreshed is when the UE last registered (the first time or again).
	Refreshed    time.Time `json:"refreshed"`
	UserAgent    string    `json:"user_agent"`
	SA           *ipsec.SA `json:"ipsec,omitempty"`
	RxSession    string    `json:"rx_session,omitempty"`
	PolicyAccess string    `json:"policy_access,omitempty"`
	Subscribed   bool      `json:"reg_subscription"`
	conn         *transport.Conn
	rxPending    bool // guarded by the registration table lock; never persisted
	// NextSA has completed AKA. Downlink keeps using SA until the UE
	// takes the new association into use (TS 24.229 section 5.2.2.2).
	NextSA *ipsec.SA `json:"next_ipsec,omitempty"`
	// RetiringSA still carries transactions started before the handover.
	RetiringSA *ipsec.SA `json:"retiring_ipsec,omitempty"`
	RetireAt   time.Time `json:"retire_at,omitzero"`
	// AssociationUntil is the SIP-level lifetime shared by the old and
	// newly authenticated associations until the latter is taken into use.
	AssociationUntil time.Time `json:"association_until,omitzero"`
	// RegDialog is the P-CSCF's own reg event subscription for this
	// registration (subscribeReg): only NOTIFYs inside it are believed.
	RegDialog *regDialog    `json:"reg_dialog,omitempty"`
	serving   *servingProof // authenticated REGISTER, never checkpointed
	// regRetry is the next attempt at the subscription after one failed,
	// and regBackoff the wait before the one after it (retryRegLocked).
	// Guarded by the registration table lock; never persisted.
	regRetry   *time.Timer
	regBackoff time.Duration
	// sub is the subscriber's record that other nodes have, and grant the
	// policy session as the last node had it, until it is taken on here
	// (handover.go). Guarded by the registration table lock.
	sub   *subscriber
	grant *policyGrant
}

// associations are those of a registration in the order they were agreed in.
func (u *UE) associations() (list []*ipsec.SA) {
	for _, sa := range []*ipsec.SA{u.RetiringSA, u.SA, u.NextSA} {
		if sa != nil {
			list = append(list, sa)
		}
	}
	return list
}

// ownAssociations gives a copy of a registration associations of its own, to be
// read without the table's lock.
func (u *UE) ownAssociations() {
	for _, at := range []**ipsec.SA{&u.RetiringSA, &u.SA, &u.NextSA} {
		if *at != nil {
			sa := **at
			*at = &sa
		}
	}
}

// regDialog identifies a reg event subscription of the P-CSCF's by what
// the S-CSCF's NOTIFYs carry: the Call-ID and the P-CSCF's own tag.
type regDialog struct {
	CallID string `json:"call_id"`
	Tag    string `json:"tag"`
}

// Default returns the identity asserted for this UE.
func (u *UE) Default() string {
	for _, i := range u.IMPUs {
		if strings.HasPrefix(i, "sip:") {
			return i
		}
	}
	if len(u.IMPUs) > 0 {
		return u.IMPUs[0]
	}
	return ""
}

// lastRegistered is when the UE last registered, the first time or again.
func (u *UE) lastRegistered() time.Time {
	if u.Refreshed.After(u.Registered) {
		return u.Refreshed
	}
	return u.Registered
}

// publicAORs resolves phone markers before AOR drops the parameters.
// Older registrations may contain both a number and its bare SIP alias.
func publicAORs(identities []string) []string {
	canonical := sip.PlusIdentities(identities)
	ids := canonical[:0]
	for _, uri := range canonical {
		if key := sip.IdentityKey(uri); !slices.Contains(ids, key) {
			ids = append(ids, key)
		}
	}
	return ids
}

// assertedIdentity selects an owned identity, using the registered
// spelling of the number even when the phone omits the leading +.
func (u *UE) assertedIdentity(preferred string) string {
	if preferred == "" {
		return u.Default()
	}
	a, err := sip.ParseAddr(preferred)
	if err != nil {
		return u.Default()
	}
	if key := sip.IdentityKey(a.URI.String()); slices.Contains(u.IMPUs, key) {
		return key
	}
	// A bare SIP username can mean a number only if the UE owns both
	// the matching tel: and the canonical SIP identity at this domain.
	if a.URI.IsSIP() && !a.URI.HasParam("user") && !a.URI.HasParam("phone-context") {
		n := sip.UKNumber(a.URI.User)
		if n != a.URI.User && slices.Contains(u.IMPUs, "tel:"+n) {
			a.URI.User = n
			if id := a.URI.AOR(); slices.Contains(u.IMPUs, id) {
				return id
			}
		}
	}
	return u.Default()
}

// registrationChallenge binds temporary security associations to the AKA
// exchange until an authenticated REGISTER succeeds or the nonce expires.
type registrationChallenge struct {
	*ipsec.SA
	impi     string
	client   []string
	server   string
	previous *ipsec.SA
	expires  time.Time
}

// table indexes registered UEs.
type table struct {
	mu        sync.RWMutex
	byIP      map[netip.Addr][]*UE
	byContact map[string]*UE
	pending   map[netip.Addr]*registrationChallenge // one in-progress AKA negotiation per UE address
	// regDialogs finds a registration by the Call-ID of the P-CSCF's reg
	// event subscription for it (UE.RegDialog).
	regDialogs map[string]*UE
	// Where another node can take the phones over (handover.go; else nil): the
	// subscribers by the names of their records, and those whose record is to
	// be shared again.
	hand *handover
	subs map[string]*subscriber
	due  []*subscriber
}

func newTable() *table {
	return &table{byIP: map[netip.Addr][]*UE{}, byContact: map[string]*UE{}, pending: map[netip.Addr]*registrationChallenge{},
		regDialogs: map[string]*UE{}}
}

// detachLocked takes a registration out of the indexes (the table is
// locked).
func (t *table) detachLocked(u *UE) {
	if t.byContact[u.ContactKey] == u {
		delete(t.byContact, u.ContactKey)
	}
	t.unlistLocked(u)
	t.goneLocked(u)
}

// dropLocked is detachLocked for one that the caller takes off the list of its
// address itself.
func (t *table) dropLocked(u *UE) {
	delete(t.byContact, u.ContactKey)
	t.goneLocked(u)
}

// unlistLocked removes a registration from the list of its address.
func (t *table) unlistLocked(u *UE) {
	ip := u.Src.Addr()
	list := t.byIP[ip]
	keep := make([]*UE, 0, len(list))
	for _, o := range list {
		if o != u {
			keep = append(keep, o)
		}
	}
	if len(keep) == 0 {
		delete(t.byIP, ip)
	} else {
		t.byIP[ip] = keep
	}
}

// moveLocked lists a registration under a new address (the table is
// locked; the caller then sets its Src).
func (t *table) moveLocked(u *UE, ip netip.Addr) {
	t.unlistLocked(u)
	t.byIP[ip] = append(t.byIP[ip], u)
}

// contactKey normalises a contact URI to user@ip:port.
func contactKey(uri string) string {
	u, err := sip.ParseURI(sip.StripAngle(uri))
	if err != nil {
		return strings.ToLower(uri)
	}
	return strings.ToLower(u.User + "@" + sip.HostPort(u.HostAddr(), u.PortOrDefault()))
}

// PCSCF is the proxy CSCF.
type PCSCF struct {
	// Serialize periodic and shutdown snapshots through the final rename.
	snapshotMu sync.Mutex
	*core.Env
	Node *proxy.Node
	Dia  *d.Node
	// In mixed mode Rx stays on Diameter and N5 serves the NR pool.
	mixed bool
	pools config.AccessPools
	Rx    rx.Policy
	N5    *n5.Client
	rxc   *rx.Client
	IPsec *ipsec.Manager
	// saMu orders what is done to the kernel's associations with what the table
	// says of them. It comes before the table's lock.
	saMu  sync.Mutex
	ues   *table
	hand  *handover // nil unless another node can take the phones over (ShareWith)
	rxMap sync.Map  // Rx session id -> registration owner (*UE), call key or "test:"+contact
	// supersedeGrace is how long a subscriber's earlier registration
	// outlives a new one, so that what is under way on it finishes: 128 s
	// when unset, the 64*T1 a P-CSCF keeps old security associations for
	// after new ones are in use (TS 24.229 §5.2.2, T1 of 2 s towards
	// handsets).
	supersedeGrace atomic.Int64
	// asking counts what the policy server is being asked for (asks).
	asking atomic.Int64
	// Protected by ues.mu. Only withdrawn contacts waiting for the
	// protected reply's grace period belong here.
	withdrawn  map[*UE]struct{}
	drainUntil time.Time
	// bearerTests are the bearer checks in progress: "test:"+contact -> a
	// channel told when the network ends the session.
	bearerTests sync.Map

	protMu sync.RWMutex
	protS  map[string][]*transport.Listener // proto -> protected server port listeners (one per UE-facing address)
	protC  map[string][]*transport.Listener // proto -> protected client port listeners
	stop   chan struct{}
	// routeKey signs the Record-Route entries handsets get for their
	// dialogs (dialog_route.go).
	routeKey atomic.Pointer[[32]byte]
	earlier  earlierKeys
	// legacy lets handsets' dialogs begun before route signing carry on
	// for a while after the first start with it (legacy_route.go); nil
	// when there is no such window.
	legacy atomic.Pointer[legacyWindow]
	// unsignedRoutes counts what the legacy window lets through, by
	// method; protectedDrops what the protected ports drop (AcceptProtected),
	// by reason and kind. Both are nil in a P-CSCF built without New.
	unsignedRoutes *metrics.Vec
	protectedDrops *metrics.Vec
}

// New creates the P-CSCF.
func New(env *core.Env, dia *d.Node, sec *ipsec.Manager) *PCSCF {
	c := env.Cfg()
	p := &PCSCF{Env: env, Dia: dia, IPsec: sec, ues: newTable(), protS: map[string][]*transport.Listener{},
		protC: map[string][]*transport.Listener{}, stop: make(chan struct{})}
	p.rxc = &rx.Client{Node: dia, DestRealm: c.PCSCF.Rx.PCRFRealm, DestHost: c.PCSCF.Rx.PCRFHost}
	p.Rx = p.rxc
	p.mixed = c.PCSCF.Rx.Mixed()
	if p.mixed || strings.EqualFold(c.PCSCF.Rx.Interface, "n5") {
		p.pools, _ = c.PCSCF.Rx.AccessPools()
		p.N5 = n5.New(n5Config(c), env.Log)
		h := p.callbacks("n5")
		p.N5.OnAbort, p.N5.OnReAuth, p.N5.Late = h.OnAbort, h.OnReAuth, p.justTaken
		if !p.mixed {
			p.Rx = p.N5
		}
	}
	if env.M != nil && env.M.Reg != nil {
		p.unsignedRoutes = env.M.Reg.Vec("ims_pcscf_unsigned_routes_accepted_total",
			"Handsets' requests in dialogs begun before route signing, let through after the first start with it, by method", "method")
		p.protectedDrops = env.M.Reg.Vec("ims_pcscf_protected_dropped_total",
			"Messages dropped on the protected ports outside every security association, by reason (no_association, port_mismatch) and kind (request, response)",
			"reason", "kind")
	}
	if p.N5 != nil && env.M != nil && env.M.Reg != nil {
		if c.PCSCF.Rx.N5Recovery {
			env.M.Reg.Gauge("ims_n5_recovery_tracked", "Tracked N5 resources including pending releases", func() float64 { return float64(p.N5.Sessions()) })
			env.M.Reg.Gauge("ims_n5_recovery_loaded", "N5 records read at this startup before checkpoint matching", func() float64 { return float64(p.N5.RecoveryStats().Loaded) })
			env.M.Reg.Gauge("ims_n5_recovery_claimed", "Recovered N5 signalling grants matched to registration checkpoints", func() float64 { return float64(p.N5.RecoveryStats().Claimed) })
			env.M.Reg.Gauge("ims_n5_recovery_errors", "N5 persistence or unsafe resource failures since startup", func() float64 { return float64(p.N5.RecoveryStats().Errors) })
			env.M.Reg.Gauge("ims_n5_recovery_full", "N5 admissions refused at recovery capacity since startup", func() float64 { return float64(p.N5.RecoveryStats().Full) })
		}
		env.M.Reg.Gauge("ims_n5_pending_deletes", "PCF resources awaiting release acknowledgement", func() float64 { return float64(p.N5.PendingDeletes()) })
		env.M.Reg.Gauge("ims_n5_pending_creates", "PCF creation requests waiting for a reply", func() float64 { return float64(p.N5.PendingCreates()) })
	}
	p.ServeDiameter(dia)
	return p
}

func n5Config(c *config.Config) n5.Config {
	pcf, bsf, notify, app, dnn := c.PCSCF.Rx.N5Config()
	cfg := n5.Config{PCF: pcf, BSF: bsf, NotifyURI: notify, AFAppID: app, DNN: dnn}
	if c.PCSCF.Rx.N5Recovery {
		cfg.RecoveryDir = filepath.Join(c.Data.Dir, "n5-reservations")
		cfg.RecoveryLimit = c.PCSCF.Rx.N5RecoveryLimit
	}
	return cfg
}

// SetDiameter moves the P-CSCF to a rebuilt Diameter node.
func (p *PCSCF) SetDiameter(n *d.Node) {
	p.Dia, p.rxc.Node = n, n
}

// ServeDiameter installs the Rx handlers (ASR, RAR) on a node.
func (p *PCSCF) ServeDiameter(n *d.Node) {
	if !p.mixed && p.N5 != nil {
		return
	}
	rx.Serve(n, p.callbacks("rx"))
}

// Name implements proxy.Function.
func (p *PCSCF) Name() string { return "pcscf" }

// NodeConfig derives proxy settings.
func NodeConfig(c *config.Config) proxy.NodeConfig {
	return proxy.NodeConfig{NoResponse: c.Timers.NoResponse.Duration, Ringing: c.Timers.Ringing.Duration, Aliases: c.PCSCF.Aliases, Send100: true}
}

// Reconfigure applies new settings.
func (p *PCSCF) Reconfigure(c *config.Config) {
	p.rxc.DestRealm, p.rxc.DestHost = c.PCSCF.Rx.PCRFRealm, c.PCSCF.Rx.PCRFHost
	if p.N5 != nil {
		p.N5.Configure(n5Config(c))
	}
	if n := p.dropSuperseded(c); n > 0 {
		p.Log.Info("P-CSCF registrations replaced by later ones removed (an address given to another handset, or a handset that registered anew)", "ues", n)
	}
}

// SetProtected installs the IPsec protected listeners (by protocol; one
// per UE-facing address).
func (p *PCSCF) SetProtected(server, client map[string][]*transport.Listener) {
	p.protMu.Lock()
	p.protS, p.protC = server, client
	p.protMu.Unlock()
}

// matchesAssociation checks both addresses and the corresponding negotiated ports.
func matchesAssociation(sa *ipsec.SA, local, peer netip.AddrPort) bool {
	if sa == nil || sa.PCSCF.Unmap() != local.Addr().Unmap() || sa.UE.Unmap() != peer.Addr().Unmap() {
		return false
	}
	return int(local.Port()) == sa.PortPS && int(peer.Port()) == sa.PortUC ||
		int(local.Port()) == sa.PortPC && int(peer.Port()) == sa.PortUS
}

// ObserveProtected receives messages on the Gm IPsec sockets, including
// responses and end-to-end ACKs that do not enter OnRequest.
func (p *PCSCF) ObserveProtected(m *sip.Message) {
	if m.Recv == nil {
		return
	}
	begins := p.hand != nil && m.IsRequest() && m.ToTag() == "" && m.Method != sip.MethodRegister && m.Method != sip.MethodCancel && m.Method != sip.MethodAck
	p.ues.mu.Lock()
	defer p.unlockUEsSoon() // this is where the socket is read
	for _, u := range p.ues.byIP[m.Recv.Src.Addr().Unmap()] {
		if begins && u.sub != nil && slices.ContainsFunc(u.associations(), func(sa *ipsec.SA) bool { return matchesAssociation(sa, m.Recv.Local, m.Recv.Src) }) {
			p.beganLocked(u.sub)
		}
		if matchesAssociation(u.NextSA, m.Recv.Local, m.Recv.Src) {
			if unused := u.takeNewAssociation(time.Now(), p.associationGrace()); len(unused) > 0 {
				safe.Go(p.Log, "security associations replaced", func() { p.removeAssociations(unused) })
			}
			p.ues.toldLocked(u)
		}
	}
}

// SetSupersedeGrace overrides the grace interval for subsequent replacements.
func (p *PCSCF) SetSupersedeGrace(d time.Duration) {
	p.supersedeGrace.Store(int64(d))
}

func (p *PCSCF) associationGrace() time.Duration {
	if grace := time.Duration(p.supersedeGrace.Load()); grace > 0 {
		return grace
	}
	return 128 * time.Second
}

// retire keeps the association in use until a time, for the transactions begun
// on it, as another one takes its place. There is room for one: the one that was
// retiring before it is returned. Nobody else knows of that one, and a handset
// that attached again and again would leave one behind each time, until there
// were no SPIs for anybody.
func (u *UE) retire(until time.Time) (replaced []*ipsec.SA) {
	if u.RetiringSA != nil {
		replaced = []*ipsec.SA{u.RetiringSA}
	}
	u.RetiringSA, u.RetireAt = u.SA, until
	return replaced
}

// takeNewAssociation switches new downlink transactions and preserves the
// previous SA only to its earlier lifetime or 64*T1, whichever is shorter. It
// returns what is not used any more.
func (u *UE) takeNewAssociation(now time.Time, grace time.Duration) (unused []*ipsec.SA) {
	until := now.Add(grace)
	if u.AssociationUntil.Before(until) {
		until = u.AssociationUntil
	}
	unused = u.retire(until)
	u.SA, u.NextSA = u.NextSA, nil
	return unused
}

// advanceAssociations drives the time-based alternative and retirement even
// when the UE sends no further SIP traffic, including across service restarts.
// It returns the associations that are not used any more.
func (u *UE) advanceAssociations(now time.Time, grace time.Duration) (unused []*ipsec.SA) {
	if u.NextSA != nil && !now.Add(grace).Before(u.AssociationUntil) {
		unused = u.takeNewAssociation(now, grace)
	}
	if u.RetiringSA != nil && !now.Before(u.RetireAt) {
		unused = append(unused, u.RetiringSA)
		u.RetiringSA = nil
		u.RetireAt = time.Time{}
	}
	return unused
}

// MatchesSecurityAssociation checks the address and both ports of a protected
// flow, including the transition from a challenged registration to its new SA.
func (p *PCSCF) MatchesSecurityAssociation(local, peer netip.AddrPort) bool {
	matches := func(sa *ipsec.SA) bool { return matchesAssociation(sa, local, peer) }
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	if ch := p.ues.pending[peer.Addr().Unmap()]; ch != nil && matches(ch.SA) {
		return true
	}
	for _, u := range p.ues.byIP[peer.Addr().Unmap()] {
		if matches(u.SA) || matches(u.NextSA) || matches(u.RetiringSA) {
			return true
		}
	}
	return false
}

// protListener is the protected server or client listener for a protocol
// on our UE-facing address local (any address when local is not valid).
func (p *PCSCF) protListener(server bool, proto string, local netip.Addr, ports ...int) *transport.Listener {
	p.protMu.RLock()
	defer p.protMu.RUnlock()
	ls := p.protC[proto]
	if server {
		ls = p.protS[proto]
	}
	for _, l := range ls {
		if len(ports) > 0 && int(l.Cfg.Addr.Port()) != ports[0] {
			continue
		}
		if !local.IsValid() || l.Cfg.Addr.Addr().Unmap() == local.Unmap() {
			return l
		}
	}
	return nil
}

func (p *PCSCF) isProtected(l *transport.Listener) bool {
	p.protMu.RLock()
	defer p.protMu.RUnlock()
	for _, m := range []map[string][]*transport.Listener{p.protS, p.protC} {
		for _, ls := range m {
			for _, x := range ls {
				if x == l {
					return true
				}
			}
		}
	}
	return false
}

// Start restores the UE table saved at the last stop and runs housekeeping.
func (p *PCSCF) Start(path string) {
	// Publish restored policy owners before listening for callbacks.
	p.restore(path)
	if p.N5 != nil {
		if addr := p.Cfg().PCSCF.Rx.NotifyListen; addr != "" {
			if bound, err := p.N5.Listen(addr); err != nil {
				p.Log.Error("N5 notification listener", "address", addr, "err", err)
			} else {
				p.Log.Info("N5 notifications", "listen", bound.String())
			}
		}
	}
	if n := p.dropSuperseded(p.Cfg()); n > 0 {
		p.Log.Info("P-CSCF registrations replaced by later ones removed (an address given to another handset, or a handset that registered anew)", "ues", n)
	}
	if p.hand != nil {
		// A node that stood by left those of every phone behind. Nobody has to
		// wait for them to go but the records of phones.
		safe.Go(p.Log, "security associations left behind", p.sweepAssociations)
	} else {
		p.sweepAssociations()
	}
	if p.Cfg().PCSCF.Subscribe {
		go p.resubscribe()
	}
	go p.housekeeping(path)
}

// restore reads the dialog route key and the registrations saved at the
// last stop. The first start with route signing (no key yet) opens the
// window for the dialogs the restored registrations began without it
// (legacy_route.go).
func (p *PCSCF) restore(path string) {
	created := false
	if path != "" {
		file := filepath.Join(filepath.Dir(path), routeKeyFile)
		if p.hand != nil {
			created = p.shareRouteKey(file, p.hand.RouteKey)
		} else {
			created = p.loadRouteKey(file)
		}
	}
	restored, err := p.loadFile(path)
	if err != nil {
		p.Log.Warn("P-CSCF snapshot not loaded", "err", err)
	} else if len(restored) > 0 {
		p.Log.Info("P-CSCF registrations restored", "ues", len(restored))
	}
	if created {
		p.openLegacyWindow(restored, time.Now(), time.Duration(p.Cfg().SCSCF.Registration.Max)*time.Second)
	}
}

// resubscribe sets up the reg event subscription of every registration
// restored without one: saved by an earlier version, which kept no dialog
// to know the old subscription's NOTIFYs by (ownNotify refuses them), or
// whose subscription had failed or ended (the attempts retryRegLocked
// sets up do not outlive a restart).
func (p *PCSCF) resubscribe() {
	var owners, infos []*UE
	p.ues.mu.RLock()
	for _, u := range p.ues.byContact {
		if u.RegDialog == nil && len(u.ServiceRoute) > 0 && time.Now().Before(u.Expires) {
			owners, infos = append(owners, u), append(infos, copyUE(u))
		}
	}
	p.ues.mu.RUnlock()
	for i := range owners {
		select {
		case <-p.stop:
			return
		default:
		}
		p.subscribeReg(owners[i], infos[i])
	}
}

// sweepAssociations removes from the kernel what earlier runs left of
// this P-CSCF's security associations and no restored registration holds
// (ipsec.Manager.Sweep).
func (p *PCSCF) sweepAssociations() {
	cfg := p.Cfg()
	if !cfg.PCSCF.IPsec.Enabled || p.IPsec == nil {
		return
	}
	var local []netip.Addr
	var ranges [][2]uint32
	for _, side := range cfg.PCSCF.IPsec.Sides() {
		if a, err := netip.ParseAddr(side.Address); err == nil && !a.IsUnspecified() {
			local = append(local, a.Unmap())
			ranges = append(ranges, [2]uint32{side.SPIMin, side.SPIMax})
		}
	}
	p.saMu.Lock()
	defer p.saMu.Unlock()
	var held []*ipsec.SA
	p.ues.mu.RLock()
	for _, list := range p.phonesLocked().byIP {
		for _, u := range list {
			held = append(held, u.associations()...)
		}
	}
	p.ues.mu.RUnlock()
	if n := p.IPsec.Sweep(local, ranges, held); n > 0 {
		p.Log.Info("security associations and policies no registration holds removed from the kernel", "removed", n)
	}
}

// dropSuperseded removes, with pcscf.own_addresses, what a subscriber
// registered from an address another subscriber registered from later,
// and what a subscriber registered before its latest registration:
// entries from before the setting was on (restored at start, or there
// when it is turned on). Registrations made since are handled as they
// arrive (evictOthers, supersede).
func (p *PCSCF) dropSuperseded(cfg *config.Config) int {
	if !cfg.PCSCF.OwnAddresses || cfg.PCSCF.NAT {
		return 0
	}
	var gone []*UE
	p.ues.mu.Lock()
	for ip, list := range p.ues.byIP {
		var latest *UE
		for _, u := range list {
			if u.IMPI != "" && (latest == nil || u.lastRegistered().After(latest.lastRegistered())) {
				latest = u
			}
		}
		if latest == nil {
			continue
		}
		keep := make([]*UE, 0, len(list))
		for _, u := range list {
			if u.IMPI != "" && u.IMPI != latest.IMPI {
				gone = append(gone, u)
				p.ues.dropLocked(u)
				continue
			}
			keep = append(keep, u)
		}
		p.ues.byIP[ip] = keep
	}
	// Each subscriber's latest registration, and how many it has.
	type latest struct {
		ue *UE
		n  int
	}
	newest := map[string]*latest{}
	for _, list := range p.ues.byIP {
		for _, u := range list {
			if u.IMPI == "" {
				continue
			}
			l := newest[u.IMPI]
			if l == nil {
				l = &latest{}
				newest[u.IMPI] = l
			}
			l.n++
			if l.ue == nil || u.lastRegistered().After(l.ue.lastRegistered()) {
				l.ue = u
			}
		}
	}
	type earlier struct {
		impi, key string
		since     time.Time
	}
	var again []earlier
	for impi, l := range newest {
		if l.n > 1 {
			again = append(again, earlier{impi, l.ue.ContactKey, l.ue.lastRegistered()})
		}
	}
	p.unlockUEs()
	for _, u := range gone {
		p.release(u, "address given to another handset")
	}
	n := len(gone)
	for _, e := range again {
		n += p.dropEarlier(e.impi, e.key, e.since)
	}
	return n
}

// Stop saves the UE table. Kernel security associations are kept so a
// restart does not break protected signalling.
func (p *PCSCF) Stop(path string) {
	close(p.stop)
	for until := p.FlushDeregistered(); p.PolicyPending(); time.Sleep(time.Millisecond) {
		if !time.Now().Before(until) {
			p.Log.Warn("P-CSCF stopping with policy requests still outstanding")
			break
		}
	}
	if p.N5 != nil {
		p.N5.Close()
	}
	if err := p.saveFile(path, true); err != nil {
		p.Log.Warn("P-CSCF snapshot failed", "err", err)
	}
}

// SaveFile writes the UE table atomically (security keys stay in the kernel).
func (p *PCSCF) SaveFile(path string) error {
	return p.saveFile(path, false)
}

func (p *PCSCF) saveFile(path string, final bool) error {
	p.snapshotMu.Lock()
	defer p.snapshotMu.Unlock()
	if !final && p.hand != nil && p.hand.OnFinalSave != nil {
		// A housekeeping tick already in flight must not overwrite the
		// final snapshot after its exact bytes have been recorded.
		select {
		case <-p.stop:
			return nil
		default:
		}
	}
	p.ues.mu.RLock()
	from := p.ues
	if h := p.hand; h != nil && h.away {
		// The copies are never written, except what this node had until it
		// stopped. What it had kept before counts until another node has the
		// address, or this one.
		if h.saved {
			p.ues.mu.RUnlock()
			return nil
		}
		if h.parting {
			from = h.copies
		}
	}
	var list []savedUE
	for _, l := range from.byIP {
		for _, u := range l {
			list = append(list, p.checkpoint(*u))
		}
	}
	p.ues.mu.RUnlock()
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := statefile.Replace(path, b); err != nil {
		return err
	}
	if final && p.hand != nil && p.hand.OnFinalSave != nil {
		if p.RestartPending() {
			p.Log.Warn("registration overlapped shutdown, skipped coordinated phone restart")
			return nil
		}
		p.hand.OnFinalSave(b)
	}
	return nil
}

// LoadFile restores UEs whose registration has not expired and whose
// security associations still exist in the kernel.
func (p *PCSCF) LoadFile(path string) (int, error) {
	restored, err := p.loadFile(path)
	return len(restored), err
}

// loadFile is LoadFile returning copies of the registrations restored.
func (p *PCSCF) loadFile(path string) ([]UE, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if h := p.hand; h != nil && h.AcceptSaved != nil && !h.AcceptSaved(b) {
		return nil, errors.New("mobile recovery rejected the registration snapshot")
	}
	var list []savedUE
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	restored := p.installRestored(list)
	if p.hand == nil {
		p.recheckRestoredPolicy(restored)
	}
	return restored, nil
}

func (p *PCSCF) installRestored(list []savedUE) []UE {
	now := time.Now()
	exists := p.IPsec.Exists
	strict := p.hand != nil && p.hand.AcceptSaved != nil
	if p.hand != nil {
		exists = p.IPsec.Recall // the next node needs the keys as well
	}
	var restored []UE
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	for i := range list {
		if p.mixed && list[i].RxSession == "" {
			list[i].RxSession = list[i].MixedSession
		}
		u := list[i].UE
		if !u.Expires.After(now) {
			continue
		}
		if strict && (u.SA != nil || u.NextSA != nil || u.RetiringSA != nil) {
			// An authenticated file does not prove that the protected flows
			// survived. Never turn a protected contact into a plain one.
			u.advanceAssociations(now, p.associationGrace())
			if u.SA == nil || slices.ContainsFunc(u.associations(), func(sa *ipsec.SA) bool {
				return sa.UE.Unmap() != u.Src.Addr().Unmap() || !p.servesAssociation(sa) || !p.IPsec.RecallForRestart(sa)
			}) {
				continue
			}
		} else {
			if u.NextSA != nil && !exists(u.NextSA) {
				u.NextSA = nil
			}
			if u.RetiringSA != nil && !exists(u.RetiringSA) {
				u.RetiringSA = nil
			}
			if u.SA != nil && !exists(u.SA) {
				if u.NextSA == nil {
					continue
				} // a host reboot loses the kernel keys
				u.SA, u.NextSA = u.NextSA, nil
			}
			u.advanceAssociations(now, p.associationGrace())
		}
		for _, sa := range []*ipsec.SA{u.SA, u.NextSA, u.RetiringSA} {
			if sa != nil {
				p.IPsec.Reserve(sa.SPIPC, sa.SPIPS)
			}
		}
		u.ContactKey = contactKey(u.Contact)
		u.IMPUs = publicAORs(u.IMPUs)
		u.grant = &policyGrant{list[i].Backend, list[i].Resource, list[i].Peer, false}
		cp := u
		if p.hand != nil {
			p.hand.keepSavedLocked(&cp)
			restored = append(restored, cp)
			continue
		}
		p.claimPolicyLocked(&cp)
		p.ues.byContact[cp.ContactKey] = &cp
		p.ues.byIP[cp.Src.Addr()] = append(p.ues.byIP[cp.Src.Addr()], &cp)
		if cp.RegDialog != nil {
			p.ues.regDialogs[cp.RegDialog.CallID] = &cp
		}
		restored = append(restored, cp)
	}
	return restored
}

func (p *PCSCF) housekeeping(path string) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	lastSave, lastSweep := time.Now(), time.Now()
	for {
		select {
		case <-p.stop:
			return
		case now := <-t.C:
			if p.hand != nil && now.Sub(lastSweep) >= time.Minute {
				lastSweep = now
				p.sweepShared(now)
			}
			if !p.sure() {
				continue // another node may have the phones by now
			}
			if p.N5 != nil && p.N5.PendingDeletes() > 0 {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				p.N5.RetryPending(ctx, 8)
				cancel()
			}
			if every := p.Cfg().Data.SnapshotEvery.Duration; every > 0 && now.Sub(lastSave) >= every {
				lastSave = now
				if err := p.SaveFile(path); err != nil {
					p.Log.Warn("P-CSCF snapshot failed", "err", err)
				}
			}
			p.expire(now)
			if p.hand != nil {
				// Beside the rest: a policy server may be slow to answer.
				safe.Go(p.Log, "calls that had ended", func() { p.settleEnded(now) })
			}
		}
	}
}

// expire removes the registrations and challenges whose time is over, and the
// associations that later ones have replaced.
func (p *PCSCF) expire(now time.Time) {
	var stale []*registrationChallenge
	var retired []*ipsec.SA
	var gone []*UE
	p.ues.mu.Lock()
	for _, ch := range p.ues.pending {
		if !now.Before(ch.expires) {
			stale = append(stale, ch)
		}
	}
	for id, u := range p.ues.regDialogs {
		if p.ues.byContact[u.ContactKey] != u || u.RegDialog == nil || u.RegDialog.CallID != id {
			delete(p.ues.regDialogs, id)
		}
	}
	for ip, list := range p.ues.byIP {
		keep := list[:0]
		for _, u := range list {
			if now.After(u.Expires.Add(30 * time.Second)) {
				gone = append(gone, u)
				delete(p.ues.byContact, u.ContactKey)
				p.ues.unfileLocked(u) // it runs out at the other nodes too
				continue
			}
			inUse := u.SA
			unused := u.advanceAssociations(now, p.associationGrace())
			retired = append(retired, unused...)
			if len(unused) > 0 || u.SA != inUse {
				p.ues.changedLocked(u)
			}
			keep = append(keep, u)
		}
		if len(keep) == 0 {
			delete(p.ues.byIP, ip)
		} else {
			p.ues.byIP[ip] = keep
		}
	}
	p.unlockUEs()
	p.removeAssociations(retired)
	for _, ch := range stale {
		p.dropChallenge(ch.UE, ch)
	}
	for _, u := range gone {
		p.releaseExpired(u)
	}
}

// releaseExpired releases a registration that has run out here. Two nodes that have
// lost each other may both have the address (MayEnd). A phone that has not registered
// here since then may go on at the other one, and has its policy session there: this
// node has nothing more to do with that, and can take it on again if the phone comes
// back with the other's word.
func (p *PCSCF) releaseExpired(u *UE) {
	p.ues.mu.RLock()
	last := u.lastRegistered()
	p.ues.mu.RUnlock()
	if h := p.hand; h == nil || p.sure() && (h.MayHave == nil || !h.MayHave(last)) {
		p.release(u, "expired")
		return
	}
	p.ues.mu.Lock()
	if u.grant == nil && u.RxSession != "" {
		p.leavePolicyLocked(u, u.RxSession)
	}
	u.RxSession, u.grant = "", nil
	p.ues.mu.Unlock()
	p.release(u, "expired here, and another node may have the phone")
}

// release frees what a UE registration holds (the registration has left
// the table already). Its security associations go from the kernel but
// for what an association of another registration at the same handset
// address also uses: the handset's own new registration, or the next
// handset's on that address, which may have come with the same SPIs and
// ports.
func (p *PCSCF) release(u *UE, why string) {
	for _, sa := range u.associations() {
		p.removeAssociation(sa, u)
	}
	p.ues.mu.Lock()
	p.releaseSignallingLocked(u)
	p.ues.mu.Unlock()
	p.Emit("reg.release", "pcscf", u.Default(), "UE registration released ("+why+")", map[string]any{"contact": u.Contact})
}

// releaseSignallingLocked retires only this registration's policy grant.
// Mark the request pending before unlocking, even when the normal timer
// races shutdown. Never wait for a server with the phone table locked.
func (p *PCSCF) releaseSignallingLocked(u *UE) {
	delete(p.withdrawn, u)
	p.claimPolicyLocked(u)
	sid := u.RxSession
	u.RxSession = ""
	if sid == "" || !p.rxMap.CompareAndDelete(sid, u) {
		return
	}
	done := p.asks()
	safe.Go(p.Log, "signalling release", func() {
		defer done()
		if p.sure() {
			p.terminateSignalling(sid)
		}
	})
}

// FlushDeregistered starts the outstanding policy releases before leaving
// the cluster. Stop shares this deadline and also covers standalone nodes.
// The original timers still retire the security associations after the
// protected deregistration response has had time to leave.
func (p *PCSCF) FlushDeregistered() time.Time {
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	if p.drainUntil.IsZero() {
		p.drainUntil = time.Now().Add(5 * time.Second)
	}
	for u := range p.withdrawn {
		p.releaseSignallingLocked(u)
	}
	return p.drainUntil
}

func (p *PCSCF) terminateSignalling(sid string) {
	ctx, cancel := p.Ctx(context.Background())
	defer cancel()
	if err := p.releasePolicy(ctx, sid); err != nil {
		p.M.Rx.With("STR-reg", "error").Inc()
	}
}

// removeAssociation takes an association that is not used any more out of the
// kernel, but for what another one at the handset's address also uses, other than
// those of one registration.
func (p *PCSCF) removeAssociation(sa *ipsec.SA, but *UE) {
	p.saMu.Lock()
	defer p.saMu.Unlock()
	p.IPsec.RemoveExcept(sa, p.associationsAt(sa.UE, but)...)
}

// removeAssociations takes out associations that no registration has any more.
func (p *PCSCF) removeAssociations(list []*ipsec.SA) {
	for _, sa := range list {
		p.removeAssociation(sa, nil)
	}
}

// associationsAt are the security associations in use or being set up
// with a handset address, other than those of one registration.
func (p *PCSCF) associationsAt(ue netip.Addr, but *UE) []*ipsec.SA {
	var out []*ipsec.SA
	add := func(sa *ipsec.SA) {
		if sa != nil && sa.UE.Unmap() == ue.Unmap() {
			out = append(out, sa)
		}
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, list := range p.phonesLocked().byIP {
		for _, u := range list {
			if u == but {
				continue
			}
			add(u.SA)
			add(u.NextSA)
			add(u.RetiringSA)
		}
	}
	for _, ch := range p.ues.pending {
		add(ch.SA)
	}
	return out
}

// UEs lists registrations for the console.
func (p *PCSCF) UEs(filter string) []UE {
	filter = strings.ToLower(filter)
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	var out []UE
	for _, list := range p.ues.byIP {
		for _, u := range list {
			if filter != "" && !strings.Contains(strings.ToLower(u.Contact+" "+strings.Join(u.IMPUs, " ")+" "+u.IMPI), filter) {
				continue
			}
			cp := *u
			cp.ownAssociations()
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Registered.After(out[j].Registered) })
	return out
}

// Count returns registered UEs and IPsec protected UEs.
func (p *PCSCF) Count() (ues, protected int) {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, list := range p.ues.byIP {
		for _, u := range list {
			ues++
			if u.SA != nil {
				protected++
			}
		}
	}
	return
}

// Identities counts the public identities registered through this
// P-CSCF, each once however many registrations carry it.
func (p *PCSCF) Identities() int {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	seen := map[string]struct{}{}
	for _, list := range p.ues.byIP {
		for _, u := range list {
			for _, i := range u.IMPUs {
				seen[i] = struct{}{}
			}
		}
	}
	return len(seen)
}

// ueFrom finds the registration a request came from.
func (p *PCSCF) ueFrom(m *sip.Message) *UE {
	if m.Recv == nil {
		return nil
	}
	src := m.Recv.Src
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	list := p.ues.byIP[src.Addr()]
	for _, u := range list {
		if u.SA != nil && (int(src.Port()) == u.SA.PortUC || int(src.Port()) == u.SA.PortUS) {
			return copyUE(u)
		}
	}
	for _, u := range list {
		if u.Src == src {
			return copyUE(u)
		}
	}
	if len(list) == 1 && m.Recv.Proto != "UDP" {
		return copyUE(list[0])
	}
	if len(list) > 0 && p.Cfg().PCSCF.NAT == false {
		return copyUE(list[0])
	}
	return nil
}

// ueByContact finds the registration for a terminating Request-URI. The only one
// at its address will do, once it is certain that no other is to come (awaitUE).
func (p *PCSCF) ueByContact(uri string) *UE {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return copyUE(p.ues.byDialogContact(uri, !p.hand.justTakenLocked()))
}

// byDialogContact is called with the table locked. An IMS phone may use a
// telephone identity instead of its opaque REGISTER user in a dialog Contact.
func (t *table) byDialogContact(uri string, allowAddressOnly bool) *UE {
	if u := t.byContact[contactKey(uri)]; u != nil {
		return u
	}
	address, err := sip.ParseURI(sip.StripAngle(uri))
	if err != nil {
		return nil
	}
	ip, ok := address.IP()
	if !ok {
		return nil
	}
	candidates := t.byIP[ip.Unmap()]
	if allowAddressOnly && len(candidates) == 1 {
		return candidates[0]
	}
	var match *UE
	for _, u := range candidates {
		port := int(u.Src.Port())
		if u.SA != nil {
			port = u.SA.PortUS
		}
		if port == address.PortOrDefault() {
			if match != nil {
				return nil
			}
			match = u
		}
	}
	return match
}

// Calls use a stable snapshot while a new REGISTER may update the table.
// The association object and registration identity slices are replaced on refresh.
func copyUE(u *UE) *UE {
	if u == nil {
		return nil
	}
	cp := *u
	return &cp
}

// coreListener is where the P-CSCF talks to the I/S-CSCFs.
func (p *PCSCF) coreListener(proto string, dst netip.Addr) *transport.Listener {
	name := p.Cfg().PCSCF.CoreListener
	for _, l := range p.Node.Listeners() {
		if name != "" && l.Cfg.Name == name {
			return l
		}
	}
	for _, l := range p.Node.Listeners() {
		if !p.isProtected(l) && (proto == "" || l.Cfg.Proto == proto) {
			return l
		}
	}
	return p.Node.DefaultListener()
}

// pathURI is the Path we insert: the S-CSCF sends terminating requests here.
func (p *PCSCF) pathURI() string {
	l := p.coreListener("", netip.Addr{})
	if l == nil {
		return ""
	}
	return l.URI("term", true)
}

// OnRequest implements proxy.Function.
func (p *PCSCF) OnRequest(r *proxy.Request) {
	p.M.Requests.With("pcscf", r.In.Method).Inc()
	m := r.In
	switch {
	case m.Method == sip.MethodRegister:
		p.register(r)
	case m.Method == sip.MethodNotify && p.forUs(r):
		p.ownNotify(r)
	case m.Method == sip.MethodOptions && p.forUs(r):
		r.Reply(200, "OK", []sip.Header{{Name: sip.HdrAllow, Value: "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PRACK, UPDATE, MESSAGE, INFO, REFER"}})
	case r.IsInDialog():
		p.inDialog(r)
	case p.isTerminating(r):
		p.terminating(r)
	default:
		p.originating(r)
	}
}

func (p *PCSCF) forUs(r *proxy.Request) bool {
	if r.Out.Has(sip.HdrRoute) {
		return false
	}
	u, err := sip.ParseURI(r.Out.RequestURI)
	return err == nil && p.Node.IsLocal(&u)
}

// isTerminating: the request came back through our Path (user "term")
// from the core. Anyone can write the marker, so a request from anywhere
// else, a handset above all, takes the originating path, where it is held
// to its own registration and identity (TS 24.229 §5.2.6.3).
func (p *PCSCF) isTerminating(r *proxy.Request) bool {
	if !p.fromNetwork(r.In) {
		return false
	}
	for _, a := range r.PoppedRoutes {
		if a.URI.User == "term" || a.URI.HasParam("term") {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- REGISTER

// trackRestartRegister serialises admission with LeavePhones. OnDone runs
// after reply handling for all outcomes, even when forwarding fails.
func (p *PCSCF) trackRestartRegister(r *proxy.Request) bool {
	h := p.hand
	if h == nil || h.OnFinalSave == nil {
		return true
	}
	p.ues.mu.Lock()
	if h.parting {
		p.ues.mu.Unlock()
		return false
	}
	h.registering++
	p.ues.mu.Unlock()
	next := r.OnDone
	r.OnDone = func(final *sip.Message) {
		p.ues.mu.Lock()
		h.registering--
		p.ues.mu.Unlock()
		if next != nil {
			next(final)
		}
	}
	return true
}

// RestartPending reports whether a REGISTER is still being handled on
// an edge that participates in coordinated restart.
func (p *PCSCF) RestartPending() bool {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return p.hand != nil && (p.hand.registering != 0 || p.hand.restartBlocked)
}

func (p *PCSCF) register(r *proxy.Request) {
	cfg := p.Cfg()
	m := r.In
	out := r.Out
	if !p.allowed(m) {
		p.M.Registrations.With("pcscf", "not_allowed").Inc()
		r.Reply(403, "Forbidden (not allowed on this IMS)", nil)
		return
	}
	// A REGISTER on a protected port is protected only through a security
	// association, and only for the private identity bound to it.
	protected := false
	boundIMPI, overPending := "", false
	if m.Recv != nil && p.isProtected(sockOf(m)) {
		impi, pending, ok := p.associationOf(m.Recv.Local, m.Recv.Src)
		if !ok {
			// Nothing reaches a protected port but through a security
			// association (AcceptProtected): drop it unanswered.
			r.Discard()
			return
		}
		protected, boundIMPI, overPending = true, impi, pending
	}
	cred, credErr := sip.ParseAuth(out.Get(sip.HdrAuthorization))
	if protected && credErr == nil && boundIMPI != "" && cred.Get("username") != boundIMPI {
		// TS 24.229 §5.2.2.4: the private identity in a REGISTER that came
		// through a security association is the one challenged or
		// authenticated over it, or the request is refused.
		p.M.Registrations.With("pcscf", "impi_mismatch").Inc()
		r.Reply(403, "Forbidden (another private identity's security association)", nil)
		return
	}
	if credErr == nil && p.contactTaken(m, cred.Get("username")) {
		p.M.Registrations.With("pcscf", "contact_taken").Inc()
		r.Reply(403, "Forbidden (contact registered by another subscriber)", nil)
		return
	}
	var offer ipsec.Mechanism
	secAgree := false
	var current *ipsec.SA
	var challenge *registrationChallenge
	secureSide := config.IPsecAddress{}
	if m.Recv != nil {
		_, secureSide = p.ipsecSide(m.Recv.Src.Addr(), m.Recv.Local.Addr())
	}
	strict := protected && secureSide.PortCAlt != 0
	if strict {
		var ok bool
		current, challenge, ok = p.registrationSecurity(m)
		if !ok {
			r.Reply(403, "Forbidden (registration security agreement)", nil)
			return
		}
	}
	if (!protected || strict && current != nil) && cfg.PCSCF.IPsec.Enabled {
		if offers := ipsec.ParseMechanisms(m.GetAll(sip.HdrSecurityClient)); len(offers) > 0 {
			offer, secAgree = ipsec.Choose(ipsec.SortedOffers(offers), cfg.PCSCF.IPsec.Integrity, cfg.PCSCF.IPsec.Encryption)
			if !secAgree && m.HasOption(sip.HdrRequire, "sec-agree") {
				r.Reply(494, "Security Agreement Required", []sip.Header{{Name: sip.HdrSecurityServer,
					Value: "ipsec-3gpp;alg=" + cfg.PCSCF.IPsec.Integrity[0] + ";ealg=" + cfg.PCSCF.IPsec.Encryption[0]}})
				return
			}
		}
	}
	if strict && current != nil && !secAgree {
		r.Reply(494, "Security Agreement Required", nil)
		return
	}
	for _, h := range cfg.PCSCF.Headers.StripFromUE {
		out.Del(sip.CanonicalName(h))
	}
	dropSecAgree(out)
	if !out.HasOption(sip.HdrSupported, "path") {
		out.Add(sip.HdrSupported, "path")
	}
	// TS 24.229 §5.2.2.1: the P-CSCF requires the registrar to keep its
	// Path (RFC 3327), and names the network the handset is in for the
	// home network (the I-CSCF passes it to the HSS in the UAR). A UE has
	// no say in either: what it put in P-Visited-Network-ID is replaced.
	if !out.HasOption(sip.HdrRequire, "path") {
		out.Add(sip.HdrRequire, "path")
	}
	out.Del(sip.HdrPVisitedNetworkID)
	if v := sip.VisitedNetworkValue(cfg.PCSCF.VisitedNetworkID); v != "" {
		out.Set(sip.HdrPVisitedNetworkID, v)
	}
	if path := p.pathURI(); path != "" {
		out.Prepend(sip.HdrPath, "<"+path+">")
	}
	// What the S-CSCF is told about the REGISTER's protection is the
	// P-CSCF's to say (TS 24.229 §5.2.2), never the handset's: whatever
	// the handset wrote is replaced. "yes" only over a security
	// association bound to the private identity the REGISTER names (for a
	// registration in progress, the one challenged, answering the
	// challenge); "tls-yes" only over a TLS connection that identity
	// registered on; any other REGISTER over TLS is "tls-pending".
	ip := "no"
	switch {
	case protected:
		if boundIMPI != "" && (!overPending || cred.Get("nonce") != "" && cred.Get("response") != "") {
			ip = "yes"
		}
	case !cfg.PCSCF.IPsec.Enabled && m.Recv != nil && m.Recv.Secure:
		ip = "tls-pending"
		if credErr == nil && p.tlsBound(m, cred.Get("username")) {
			ip = "tls-yes"
		}
	}
	if out.Has(sip.HdrAuthorization) {
		if credErr != nil {
			// Unreadable here is unreadable at the S-CSCF too, but a claim
			// of protection must not get through in any form.
			out.Del(sip.HdrAuthorization)
		} else {
			cred.Del("integrity-protected")
			cred.Set("integrity-protected", ip, true)
			out.Set(sip.HdrAuthorization, cred.String())
		}
	}
	out.Set(sip.HdrPChargingVector, p.chargingVector(m))
	ueAddr, arrived := netip.Addr{}, netip.Addr{}
	if m.Recv != nil {
		ueAddr = m.Recv.Src.Addr()
		arrived = m.Recv.Local.Addr()
		if l := sockOf(m); l != nil && !l.Cfg.Addr.Addr().IsUnspecified() {
			arrived = l.Cfg.Addr.Addr()
		}
	}
	next := cfg.PCSCF.ICSCF
	if next == "" {
		next = "sip:" + cfg.IMS.Domain
	}
	core := p.coreListener("", netip.Addr{})
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		switch {
		case resp.StatusCode == 401:
			if !p.on401(r, resp, ueAddr, arrived, offer, secAgree, current) {
				r.Reply(503, "Service Unavailable (could not establish security association)", nil)
				return false
			}
		case resp.StatusCode/100 == 2:
			p.on200(r, resp, protected, challenge, strict)
		case resp.StatusCode >= 300:
			if challenge != nil {
				p.dropChallenge(ueAddr, challenge)
			}
		}
		return true
	}
	toHandsetReplies(r)
	if !p.trackRestartRegister(r) {
		r.Reply(503, "Service Unavailable", nil)
		return
	}
	// The I-CSCF (or the IMS domain's) is a server this node is
	// configured to use, wherever it listens (proxy.Target.Vetted).
	if !r.ForwardOrFail(proxy.Target{NextHop: next, Listener: core, Vetted: true}) {
		return
	}
}

func sockOf(m *sip.Message) *transport.Listener {
	l, _ := m.Recv.Socket.(*transport.Listener)
	return l
}

// dropSecAgree removes the security agreement a UE puts in every request
// it sends over its security associations (RFC 3329): the sec-agree option
// tag in Require and Proxy-Require, and the Security-Client and
// Security-Verify headers. It concerns only the UE and this P-CSCF, which
// removes it before forwarding (TS 24.229 §5.2.6.3.2 and §5.2.7.2); a next
// hop that saw it would answer 420 (Bad Extension).
func dropSecAgree(m *sip.Message) {
	m.Del(sip.HdrSecurityClient)
	m.Del(sip.HdrSecurityVerify)
	sip.DropOption(m, sip.HdrRequire, "sec-agree")
	sip.DropOption(m, sip.HdrProxyRequire, "sec-agree")
}

// chargingVector builds P-Charging-Vector (TS 24.229 §7.2A.5).
func (p *PCSCF) chargingVector(m *sip.Message) string {
	icid := sip.NewTag() + sip.NewTag()
	at := ""
	if l := p.coreListener("", netip.Addr{}); l != nil {
		at = l.Host()
	}
	return "icid-value=" + icid + ";icid-generated-at=" + at + ";orig-ioi=" + p.Cfg().IMS.Domain
}

// on401 takes CK/IK out of the challenge and sets up the security
// associations offered in Security-Server.
func (p *PCSCF) on401(r *proxy.Request, resp *sip.Message, ue, arrived netip.Addr, offer ipsec.Mechanism, secAgree bool, current *ipsec.SA) bool {
	v := resp.Get(sip.HdrWWWAuthenticate)
	ch, err := sip.ParseAuth(v)
	if err != nil {
		return false
	}
	ck, _ := hex.DecodeString(ch.Get("ck"))
	ik, _ := hex.DecodeString(ch.Get("ik"))
	ch.Del("ck")
	ch.Del("ik")
	resp.Set(sip.HdrWWWAuthenticate, ch.String())
	if !secAgree {
		return true
	}
	if len(ik) != 16 || !ue.IsValid() {
		return false
	}
	local, side := p.ipsecSide(ue, arrived)
	if !local.IsValid() {
		p.Log.Warn("no IPsec address for the handset's address family", "ue", ue.String())
		return false
	}
	portC := side.PortC
	if current != nil {
		// Only disjoint selectors may coexist. An authenticated retry over
		// the existing flow receives its 401 on that original flow.
		if side.PortCAlt == 0 || offer.PortS != current.PortUS || offer.PortC == current.PortUC ||
			offer.SPIC == offer.SPIS || offer.SPIC == current.SPIUC || offer.SPIC == current.SPIUS ||
			offer.SPIS == current.SPIUC || offer.SPIS == current.SPIUS {
			return false
		}
		if current.PortPC == portC {
			portC = side.PortCAlt
		}
	}
	// Serialize selector planning and installation with registration updates.
	// A third challenge during overlap must never replace a live kernel policy.
	p.saMu.Lock()
	defer p.saMu.Unlock()
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	if p.hand != nil && p.hand.away {
		// As in on200. The handset offers the same SPIs and ports when it asks
		// again: what the node there agrees on with it is ready here for the
		// next move, and must not make way for this.
		return false
	}
	if side.PortCAlt != 0 {
		for _, u := range p.ues.byIP[ue] {
			for _, held := range []*ipsec.SA{u.SA, u.NextSA, u.RetiringSA} {
				if held == nil || held.PCSCF != local {
					continue
				}
				if held.PortUS == offer.PortS && held.PortPC == portC && current == nil {
					if portC == side.PortC {
						portC = side.PortCAlt
					}
				}
			}
		}
		for _, u := range p.ues.byIP[ue] {
			for _, held := range []*ipsec.SA{u.SA, u.NextSA, u.RetiringSA} {
				if held == nil || held.PCSCF != local {
					continue
				}
				if (held.PortPC == portC && held.PortUS == offer.PortS) || held.PortUC == offer.PortC ||
					held.SPIUC == offer.SPIC || held.SPIUC == offer.SPIS || held.SPIUS == offer.SPIC || held.SPIUS == offer.SPIS {
					return false
				}
			}
		}
	}
	spc, sps, err := p.IPsec.AllocSPIsIn(side.SPIMin, side.SPIMax)
	if err != nil {
		p.Log.Warn("no IPsec SPIs", "err", err)
		return false
	}
	sa := &ipsec.SA{UE: ue, PCSCF: local, PortUC: offer.PortC, PortUS: offer.PortS, SPIUC: offer.SPIC, SPIUS: offer.SPIS,
		PortPC: portC, PortPS: side.PortS, SPIPC: spc, SPIPS: sps, Alg: offer.Alg, EAlg: offer.EAlg, IK: ik, CK: ck}
	if err := p.IPsec.Install(sa); err != nil {
		p.Log.Warn("IPsec SA setup failed", "ue", ue.String(), "err", err)
		p.IPsec.ReleaseSPIs(spc, sps)
		return false
	}
	if side.PortCAlt != 0 && !sa.Kernel {
		p.IPsec.ReleaseSPIs(spc, sps)
		return false
	}
	srv := ipsec.Mechanism{Q: "0.1", Alg: sa.Alg, EAlg: sa.EAlg, SPIC: sa.SPIPC, SPIS: sa.SPIPS, PortC: sa.PortPC, PortS: sa.PortPS}
	cred, _ := sip.ParseAuth(r.In.Get(sip.HdrAuthorization))
	challenge := &registrationChallenge{SA: sa, impi: cred.Get("username"), client: r.In.GetAll(sip.HdrSecurityClient), server: srv.String(), previous: current, expires: time.Now().Add(p.Cfg().SCSCF.Auth.NonceTTL.Duration)}
	if old := p.ues.pending[ue]; old != nil {
		// A handset that sends its REGISTER again offers the same SPIs
		// and ports: what the new association took over stays.
		p.IPsec.RemoveExcept(old.SA, sa)
	}
	p.ues.pending[ue] = challenge
	resp.Add(sip.HdrSecurityServer, challenge.server)
	return true
}

// ipsecSide is our address on the UE side and the IPsec endpoint serving
// it: with several (an IPv4 and an IPv6 P-CSCF), the one the REGISTER
// arrived on (arrived, when known), else the first of the handset's
// address family.
func (p *PCSCF) ipsecSide(ue netip.Addr, arrived netip.Addr) (netip.Addr, config.IPsecAddress) {
	ipc := p.Cfg().PCSCF.IPsec
	sides := ipc.Sides()
	if len(ipc.Addresses) > 0 {
		ue, arrived = ue.Unmap(), arrived.Unmap()
		pick := -1
		for i, sd := range sides {
			a, err := netip.ParseAddr(sd.Address)
			if err != nil {
				continue
			}
			a = a.Unmap()
			if arrived.IsValid() && a == arrived {
				pick = i
				break
			}
			if pick < 0 && a.Is4() == ue.Is4() {
				pick = i
			}
		}
		if pick < 0 {
			return netip.Addr{}, config.IPsecAddress{}
		}
		a, _ := netip.ParseAddr(sides[pick].Address)
		return a.Unmap(), sides[pick]
	}
	side := sides[0]
	if a, err := netip.ParseAddr(side.Address); err == nil {
		return a, side
	}
	if l := p.protListener(true, "UDP", netip.Addr{}); l != nil {
		return l.Cfg.Addr.Addr().Unmap(), side
	}
	for _, l := range p.Node.Listeners() {
		if a := l.Cfg.Addr.Addr().Unmap(); a.Is4() == ue.Is4() && !a.IsUnspecified() {
			return a, side
		}
	}
	return netip.Addr{}, side
}

// registrationSecurity binds a protected REGISTER to the private identity and
// to the exact negotiated local server and peer client socket tuples. During
// a challenge both echoed security agreements refer to that transaction.
func (p *PCSCF) registrationSecurity(m *sip.Message) (*ipsec.SA, *registrationChallenge, bool) {
	cred, err := sip.ParseAuth(m.Get(sip.HdrAuthorization))
	if err != nil || cred.Get("username") == "" {
		return nil, nil, false
	}
	local, peer := m.Recv.Local, m.Recv.Src
	matches := func(sa *ipsec.SA) bool {
		return sa != nil && local.Addr().Unmap() == sa.PCSCF.Unmap() && local.Port() == uint16(sa.PortPS) &&
			peer.Addr().Unmap() == sa.UE.Unmap() && peer.Port() == uint16(sa.PortUC)
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	if ch := p.ues.pending[peer.Addr().Unmap()]; ch != nil && matches(ch.SA) {
		valid := time.Now().Before(ch.expires) && ch.impi == cred.Get("username") && cred.Get("response") != "" &&
			sameSecurityValues(ch.client, m.GetAll(sip.HdrSecurityClient)) && sameSecurityValues([]string{ch.server}, m.GetAll(sip.HdrSecurityVerify))
		return nil, ch, valid
	}
	for _, u := range p.ues.byIP[peer.Addr().Unmap()] {
		if matches(u.SA) && u.IMPI == cred.Get("username") {
			return u.SA, nil, true
		}
	}
	return nil, nil, false
}

// sameSecurityValues retains the mechanism preference order, while treating
// extension parameters as a set. Unknown parameters are preserved.
func sameSecurityValues(a, b []string) bool {
	form := func(values []string) []string {
		var offers []string
		for _, v := range values {
			offers = sip.SplitList(v, offers)
		}
		for i, offer := range offers {
			parts := sip.SplitParameters(offer)
			for j, p := range parts {
				name, value, hasValue := strings.Cut(p, "=")
				parts[j] = strings.ToLower(strings.TrimSpace(name))
				if hasValue {
					parts[j] += "=" + strings.TrimSpace(value)
				}
			}
			sort.Strings(parts[1:])
			offers[i] = strings.Join(parts, ";")
		}
		return offers
	}
	return len(a) > 0 && slices.Equal(form(a), form(b))
}

func (p *PCSCF) dropChallenge(ue netip.Addr, ch *registrationChallenge) {
	p.ues.mu.Lock()
	current := p.ues.pending[ue]
	if current == ch {
		delete(p.ues.pending, ue)
	}
	p.ues.mu.Unlock()
	if current == ch {
		p.removeAssociation(ch.SA, nil)
	}
}

// grantProtection describes the received request, independent of the
// device name, claimed security and a possibly older cached association.
func grantProtection(m *sip.Message, protected, hasSA bool) string {
	switch {
	case protected && hasSA:
		return "ipsec"
	case protected:
		return "protected_port_without_sa"
	case m.Recv != nil && m.Recv.Secure:
		return "tls"
	case m.Has(sip.HdrSecurityClient):
		return "unprotected_with_offer"
	default:
		return "unprotected_no_offer"
	}
}

// on200 records the registration (or removes it on deregistration).
func (p *PCSCF) on200(r *proxy.Request, resp *sip.Message, protected bool, challenge *registrationChallenge, strict bool) {
	m := r.In
	if m.Recv == nil {
		return
	}
	src := m.Recv.Src
	identities := resp.Values(sip.HdrPAssociatedURI)
	for i, v := range identities {
		if a, err := sip.ParseAddr(v); err == nil && !a.Wildcard {
			identities[i] = a.URI.String()
		}
	}
	if to, err := resp.ToAddr(); err == nil && len(identities) == 0 {
		identities = []string{to.URI.String()}
	}
	impus := publicAORs(identities)
	serviceRoute := resp.Values(sip.HdrServiceRoute)
	// The UE's own bindings from our REGISTER, with the expiry granted.
	granted := map[string]int{}
	for _, c := range resp.Values(sip.HdrContact) {
		if a, err := sip.ParseAddr(c); err == nil {
			e := -1
			if v, ok := a.Param("expires"); ok {
				e, _ = strconv.Atoi(v)
			}
			granted[contactKey(a.URI.String())] = e
		}
	}
	impi, access := "", ""
	if a, err := sip.ParseAuth(m.Get(sip.HdrAuthorization)); err == nil {
		impi = a.Get("username")
		if p.mixed && impi != "" && len(impus) > 0 && (protected || a.Get("response") != "") {
			access = p.pools.Backend(src.Addr())
		}
	}
	conn, _ := m.Recv.Conn.(*transport.Conn)
	for _, c := range m.Values(sip.HdrContact) {
		a, err := sip.ParseAddr(c)
		if err != nil || a.Wildcard {
			if a.Wildcard {
				p.removeUEsOf(src.Addr(), "", impi)
			}
			continue
		}
		key := contactKey(a.URI.String())
		exp, ok := granted[key]
		if !ok || exp == 0 {
			p.removeUEsOf(src.Addr(), key, impi)
			continue
		}
		if exp < 0 {
			exp = resp.Expires()
		}
		if exp < 0 {
			exp = 3600
		}
		p.ues.mu.Lock()
		if p.hand != nil && p.hand.away {
			// The address has gone meanwhile, and the answer will not reach
			// the handset: it asks again, and the node there answers.
			p.ues.mu.Unlock()
			return
		}
		u := p.ues.byContact[key]
		var displaced *UE
		var replaced []*ipsec.SA
		moved := p.mixed && u != nil && (u.Src.Addr() != src.Addr() || u.PolicyAccess != access)
		if u != nil && (moved || u.IMPI != "" && impi != "" && u.IMPI != impi) {
			// A change of access must also retire a pending authorisation.
			// Another subscriber's registration of the contact, which
			// register() let through only from the same flow (the address
			// went to another handset): it goes whole, associations and
			// sessions included, and nothing of it passes to this one.
			p.ues.detachLocked(u)
			displaced, u = u, nil
		}
		first := u == nil
		if first {
			u = &UE{Contact: a.URI.String(), ContactKey: key, Registered: time.Now()}
			p.ues.byContact[key] = u
			p.ues.byIP[src.Addr()] = append(p.ues.byIP[src.Addr()], u)
		}
		p.claimPolicyLocked(u)
		u.IMPUs, u.ServiceRoute, u.IMPI = impus, serviceRoute, impi
		u.PolicyAccess = access
		u.Refreshed = time.Now()
		u.serving = p.servingProof(m, resp)
		if oldLife := u.Expires.Add(30 * time.Second); oldLife.After(u.AssociationUntil) {
			u.AssociationUntil = oldLife
		}
		u.Expires = u.Refreshed.Add(time.Duration(exp) * time.Second)
		if life := u.Expires.Add(30 * time.Second); life.After(u.AssociationUntil) {
			u.AssociationUntil = life
		}
		u.UserAgent = m.Get(sip.HdrUserAgent)
		u.Proto = m.Recv.Proto
		if !protected || !u.Src.IsValid() {
			if u.Src.IsValid() && u.Src.Addr() != src.Addr() {
				// The handset registers from a new address: it is found
				// there from now on (ueFrom), not at the old one.
				p.ues.moveLocked(u, src.Addr())
			}
			u.Src, u.conn = src, conn
		}
		if protected {
			if pending := p.ues.pending[src.Addr()]; pending != nil && (!strict || challenge == pending) {
				if strict && pending.previous != nil && pending.previous == u.SA {
					u.NextSA = pending.SA
				} else {
					// Initial authentication takes the new association into use
					// immediately. Preserve an existing flow through its grace.
					if u.SA != nil && u.SA != pending.SA {
						replaced = u.retire(time.Now().Add(p.associationGrace()))
					}
					u.SA = pending.SA
				}
				delete(p.ues.pending, src.Addr())
			}
		}
		cfg := p.Cfg().PCSCF
		// An authenticated protected refresh can restore a missing signalling
		// subscription while keeping the SIP contact and its security context.
		renew := protected || p.mixed && access != ""
		wantRx := cfg.Rx.Enabled && cfg.Rx.SignallingAAR && (first || renew && !cfg.Rx.DeregOnBearerLoss) && u.RxSession == "" && !u.rxPending
		if wantRx {
			u.rxPending = true
		}
		wantReg := first && cfg.Subscribe && len(serviceRoute) > 0
		var info *UE
		if first || wantRx {
			info = copyUE(u)
		}
		hasSA := u.SA != nil || u.NextSA != nil
		p.ues.toldLocked(u)
		p.unlockUEs()
		if displaced != nil {
			p.release(displaced, "contact moved or reassigned")
		}
		p.removeAssociations(replaced)
		p.M.AccessSecurity.With(grantProtection(m, protected, hasSA)).Inc()
		p.evictOthers(src.Addr(), u)
		if first {
			p.supersede(u)
			p.M.Registrations.With("pcscf", "registered").Inc()
			p.Emit("reg.register", "pcscf", info.Default(), "UE registered through this P-CSCF", map[string]any{"contact": info.Contact,
				"source": src.String(), "ipsec": info.SA != nil})
		}
		if wantRx || wantReg {
			safe.Go(p.Log, "post-registration", func() { p.afterRegistration(u, info, wantRx, wantReg) })
		}
	}
}

// supersede removes, two minutes after a subscriber registers with a new
// contact (pcscf.own_addresses), what the same subscriber registered
// before. A handset that attaches again starts over, from a new address
// or with new ports and security associations, and never removes its
// earlier registration: left in place it keeps its associations and SPIs
// until it expires, a week later for most handsets, and enough of them
// use up the SPI range.
func (p *PCSCF) supersede(keep *UE) {
	if cfg := p.Cfg(); !cfg.PCSCF.OwnAddresses || cfg.PCSCF.NAT {
		return
	}
	p.ues.mu.RLock()
	impi, key, since := keep.IMPI, keep.ContactKey, keep.lastRegistered()
	p.ues.mu.RUnlock()
	if impi == "" {
		return
	}
	grace := p.associationGrace()
	time.AfterFunc(grace, func() {
		select {
		case <-p.stop:
			return
		default:
		}
		p.dropEarlier(impi, key, since)
	})
}

// dropEarlier removes a subscriber's registrations made before the one
// with the given contact, if that one is still there.
func (p *PCSCF) dropEarlier(impi, key string, since time.Time) int {
	var gone []*UE
	p.ues.mu.Lock()
	cur := p.ues.byContact[key]
	if cur == nil || cur.IMPI != impi {
		p.ues.mu.Unlock()
		return 0
	}
	for ip, list := range p.ues.byIP {
		kept := make([]*UE, 0, len(list))
		for _, u := range list {
			if u != cur && u.IMPI == impi && !u.lastRegistered().After(since) {
				gone = append(gone, u)
				p.ues.dropLocked(u)
				continue
			}
			kept = append(kept, u)
		}
		switch {
		case len(kept) == 0:
			delete(p.ues.byIP, ip)
		case len(kept) != len(list):
			p.ues.byIP[ip] = kept
		}
	}
	p.unlockUEs()
	for _, u := range gone {
		p.release(u, "the handset registered anew")
	}
	return len(gone)
}

// evictOthers drops what other subscribers registered from an address
// once a subscriber registers from it (pcscf.own_addresses): the gateway
// has given the address to this handset, and the earlier one is gone
// without deregistering. Left in place, their entries and security
// associations would be taken for this handset's.
func (p *PCSCF) evictOthers(ip netip.Addr, keep *UE) {
	if cfg := p.Cfg(); !cfg.PCSCF.OwnAddresses || cfg.PCSCF.NAT || keep.IMPI == "" {
		return
	}
	var gone []*UE
	p.ues.mu.Lock()
	list := p.ues.byIP[ip]
	kept := make([]*UE, 0, len(list))
	for _, u := range list {
		if u != keep && u.IMPI != "" && u.IMPI != keep.IMPI {
			gone = append(gone, u)
			p.ues.dropLocked(u)
			continue
		}
		kept = append(kept, u)
	}
	if len(gone) > 0 {
		p.ues.byIP[ip] = kept
	}
	p.unlockUEs()
	for _, u := range gone {
		p.release(u, "address given to another handset")
	}
}

// removeUEs removes a contact whose registration has ended without a word from
// the handset.
func (p *PCSCF) removeUEs(ip netip.Addr, key string) {
	p.ues.mu.Lock()
	gone := p.detachUEsLocked(ip, key)
	p.unlockUEs()
	p.releaseAfterGrace(gone)
}

// removeUEsOf removes the contacts a deregistration names (key, or all of
// them when key is empty) at the address it came from, of the private
// identity that deregistered when it is known: another subscriber's
// registration from the same address (behind the same NAT) stays.
func (p *PCSCF) removeUEsOf(ip netip.Addr, key, impi string) {
	p.ues.mu.Lock()
	if h := p.hand; h != nil && h.parting && h.OnFinalSave != nil {
		h.restartBlocked = true
	}
	gone := p.detachUEsOfLocked(ip, key, impi, true)
	if len(gone) == 0 && p.hand != nil && !p.hand.away {
		p.ues.endedLocked(impi, key, time.Duration(p.Cfg().SCSCF.Registration.Max)*time.Second)
	}
	p.unlockUEs()
	p.releaseAfterGrace(gone)
}

// detachUEsLocked removes the selected contacts while the caller holds the write lock.
func (p *PCSCF) detachUEsLocked(ip netip.Addr, key string) []*UE {
	return p.detachUEsOfLocked(ip, key, "", false)
}

// detachUEsOfLocked is detachUEsLocked for one private identity's
// contacts (any when impi is empty). told says that the handset has
// deregistered them.
func (p *PCSCF) detachUEsOfLocked(ip netip.Addr, key, impi string, told bool) []*UE {
	var gone []*UE
	list := p.ues.byIP[ip]
	keep := list[:0]
	for _, u := range list {
		if (key == "" || u.ContactKey == key) && (impi == "" || u.IMPI == "" || u.IMPI == impi) {
			gone = append(gone, u)
			if told && u.sub != nil {
				p.hand.heardLocked(u.sub)
			}
			p.ues.dropLocked(u)
			if u.RxSession != "" || u.grant != nil {
				if !p.drainUntil.IsZero() {
					p.releaseSignallingLocked(u)
				} else {
					if p.withdrawn == nil {
						p.withdrawn = make(map[*UE]struct{})
					}
					p.withdrawn[u] = struct{}{}
				}
			}
			continue
		}
		keep = append(keep, u)
	}
	if len(keep) == 0 {
		delete(p.ues.byIP, ip)
	} else {
		p.ues.byIP[ip] = keep
	}
	return gone
}

func (p *PCSCF) releaseAfterGrace(gone []*UE) {
	for _, u := range gone {
		p.M.Registrations.With("pcscf", "deregistered").Inc()
		// Keep the SAs a moment so the 200 OK still reaches the UE protected.
		uu := u
		time.AfterFunc(5*time.Second, func() { p.release(uu, "deregistered") })
	}
}

// afterRegistration runs the signalling Rx session and the P-CSCF's own
// reg event subscription.
func (p *PCSCF) afterRegistration(owner, info *UE, wantRx, wantReg bool) {
	if wantRx {
		done := p.asks()
		ctx, cancel := p.Ctx(context.Background())
		start := time.Now()
		sid, res, err := p.authorise(ctx, info, &rx.AAR{UE: info.Src.Addr(), Subscriber: info.Default(), Signalling: true,
			Actions: []uint32{rx.ActionLossOfBearer, rx.ActionReleaseOfBearer}})
		cancel()
		p.ues.mu.Lock()
		owner.rxPending = false
		accepted := err == nil && res.Success()
		attach := accepted && p.ues.byContact[owner.ContactKey] == owner && owner.RxSession == ""
		if attach {
			owner.RxSession = sid
			p.rxMap.Store(sid, owner)
			p.ues.changedLocked(owner)
		}
		p.unlockUEs()
		if attach {
			p.checkAllocation(sid)
		}
		if accepted && !attach {
			// The original contact was withdrawn while the PCRF was answering.
			safe.Go(p.Log, "signalling release", func() { defer done(); p.terminateSignalling(sid) })
		} else {
			done()
		}
		switch {
		case err != nil:
			p.DiameterDone("Rx", "AAR", start, "error")
			p.M.Rx.With("AAR-reg", "error").Inc()
		case res.Success():
			p.DiameterDone("Rx", "AAR", start, res.String())
			p.M.Rx.With("AAR-reg", "ok").Inc()
		default:
			p.DiameterDone("Rx", "AAR", start, res.String())
			p.M.Rx.With("AAR-reg", "rejected").Inc()
		}
	}
	if wantReg {
		p.subscribeReg(owner, info)
	}
}

// subscribeReg subscribes to the UE's registration state at its S-CSCF
// (TS 24.229 §5.2.3).
func (p *PCSCF) subscribeReg(owner, u *UE) {
	impu := u.Default()
	core := p.coreListener("", netip.Addr{})
	if impu == "" || core == nil {
		return
	}
	sr, err := sip.ParseAddr(u.ServiceRoute[0])
	if err != nil {
		return
	}
	scscf := sr.URI
	scscf.User = ""
	scscf.Params = sip.DelParam(scscf.Params, "orig")
	tag, callID := sip.NewTag(), sip.NewCallID(core.Host())
	from := "<" + core.URI("", false) + ">;tag=" + tag
	req := proxy.NewRequest(sip.MethodSubscribe, impu, from, "<"+impu+">", callID, 1)
	req.Headers = append(req.Headers,
		sip.Header{Name: sip.HdrEvent, Value: "reg"},
		sip.Header{Name: sip.HdrExpires, Value: strconv.Itoa(int(time.Until(u.Expires).Seconds()) + 30)},
		sip.Header{Name: sip.HdrContact, Value: "<" + core.URI("", false) + ">"},
		sip.Header{Name: sip.HdrPAssertedIdentity, Value: "<" + core.URI("", false) + ">"},
		sip.Header{Name: sip.HdrAccept, Value: reginfo.ContentType})
	// The dialog is known before the SUBSCRIBE leaves: its first NOTIFY
	// may come before the 2xx (RFC 6665 §4.1.2.4).
	p.ues.mu.Lock()
	if p.ues.byContact[owner.ContactKey] != owner {
		p.ues.mu.Unlock()
		return
	}
	if old := owner.RegDialog; old != nil {
		delete(p.ues.regDialogs, old.CallID)
	}
	owner.RegDialog = &regDialog{CallID: callID, Tag: tag}
	p.ues.regDialogs[callID] = owner
	p.ues.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The S-CSCF of the Service-Route the core gave the registration.
	res, err := p.Node.SendRequestVetted(ctx, req, scscf.String(), 10*time.Second)
	p.ues.mu.Lock()
	defer p.unlockUEs()
	if err == nil && res.StatusCode/100 == 2 {
		if p.ues.byContact[owner.ContactKey] == owner {
			owner.Subscribed = true
			p.ues.changedLocked(owner)
		}
		return
	}
	p.endRegDialogLocked(owner, callID)
	if err != nil || regRetryable(res.StatusCode) {
		p.retryRegLocked(owner)
	}
}

// RegRetryMin and RegRetryMax bound the wait before the P-CSCF subscribes
// to a registration's state again after an attempt failed: it starts at
// the first and doubles up to the second. Tests shorten them.
var RegRetryMin, RegRetryMax = 30 * time.Second, 10 * time.Minute

// regRetryable reports whether a failed reg event SUBSCRIBE is worth
// sending again later: not when the S-CSCF takes neither the event
// package (489, RFC 6665) nor the method (405 and 501, RFC 3261 §21.4.6
// and §21.5.2).
func regRetryable(code int) bool {
	switch code {
	case 405, 489, 501:
		return false
	}
	return true
}

// retryRegLocked has the P-CSCF subscribe to a registration's state again
// later, when its subscription failed or the S-CSCF ended it, rather than
// never: until it does, the P-CSCF does not learn that the network ended
// the registration (TS 24.229 §5.2.3). A refusal is often passing, such
// as a core node this node does not count as core yet after a restart.
// The table is locked.
func (p *PCSCF) retryRegLocked(owner *UE) {
	if owner.regRetry != nil || owner.RegDialog != nil || p.Node == nil || p.ues.byContact[owner.ContactKey] != owner {
		return
	}
	wait := max(owner.regBackoff, RegRetryMin)
	owner.regBackoff = min(2*wait, RegRetryMax)
	wait += rand.N(wait/4 + 1) // spread out the attempts of many registrations
	owner.regRetry = time.AfterFunc(wait, func() {
		defer safe.Recover(p.Log, "pcscf reg event retry")
		p.retryReg(owner)
	})
}

// retryReg is the attempt retryRegLocked set up, made if the registration
// still needs it.
func (p *PCSCF) retryReg(owner *UE) {
	select {
	case <-p.stop:
		return
	default:
	}
	p.ues.mu.Lock()
	owner.regRetry = nil
	due := p.Cfg().PCSCF.Subscribe && p.ues.byContact[owner.ContactKey] == owner && owner.RegDialog == nil &&
		len(owner.ServiceRoute) > 0 && time.Now().Before(owner.Expires)
	info := copyUE(owner)
	p.ues.mu.Unlock()
	if due {
		p.subscribeReg(owner, info)
	}
}

// lostRegDialog follows a NOTIFY in one of the P-CSCF's own reg event
// subscriptions that ownNotify refused (it came from outside the core,
// such as from a core node this node does not count as core yet): a
// notifier removes a subscription whose NOTIFY is answered 481 (RFC 6665
// §4.2.2), so the P-CSCF forgets it too and subscribes again later.
func (p *PCSCF) lostRegDialog(m *sip.Message) {
	p.ues.mu.Lock()
	defer p.unlockUEs()
	u := p.ues.regDialogs[m.CallID()]
	if u == nil || u.RegDialog == nil || u.RegDialog.Tag != m.ToTag() || p.ues.byContact[u.ContactKey] != u {
		return
	}
	p.endRegDialogLocked(u, m.CallID())
	p.retryRegLocked(u)
}

// endRegDialogLocked forgets a reg event subscription (the table is
// locked).
func (p *PCSCF) endRegDialogLocked(owner *UE, callID string) {
	if owner.RegDialog != nil && owner.RegDialog.CallID == callID {
		owner.RegDialog = nil
		if p.ues.byContact[owner.ContactKey] == owner {
			p.ues.changedLocked(owner)
		}
	}
	if p.ues.regDialogs[callID] == owner {
		delete(p.ues.regDialogs, callID)
	}
}

// regSubscriber is the registration a NOTIFY to the P-CSCF itself reports
// on: one of its own reg event subscriptions, which the S-CSCF serves from
// the core. Nothing else may tell the P-CSCF a registration has ended.
func (p *PCSCF) regSubscriber(m *sip.Message) (owner *UE, impus []string) {
	if !p.fromNetwork(m) {
		return nil, nil
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	u := p.ues.regDialogs[m.CallID()]
	if u == nil || u.RegDialog == nil || u.RegDialog.Tag != m.ToTag() || p.ues.byContact[u.ContactKey] != u {
		return nil, nil
	}
	return u, slices.Clone(u.IMPUs)
}

// ownNotify handles reg event NOTIFYs for our own subscriptions (TS 24.229
// §5.2.3): a terminated registration removes the UE here too. A NOTIFY in
// no subscription of ours gets 481 (RFC 6665 §4.1.3), and a contact is
// removed only when the registration it is reported under is one of the
// subscription's own identities and of the contact's.
func (p *PCSCF) ownNotify(r *proxy.Request) {
	m := r.In
	owner, impus := p.regSubscriber(m)
	if owner == nil {
		p.M.Registrations.With("pcscf", "notify_refused").Inc()
		r.Reply(481, "Subscription Does Not Exist", nil)
		p.lostRegDialog(m)
		return
	}
	r.Reply(200, "OK", nil)
	p.ues.mu.Lock()
	owner.regBackoff = 0 // the subscription works
	if state := strings.ToLower(strings.TrimSpace(m.Get(sip.HdrSubscriptionState))); strings.HasPrefix(state, "terminated") {
		p.endRegDialogLocked(owner, m.CallID())
		owner.Subscribed = false
	}
	p.unlockUEs()
	doc, err := reginfo.Parse(m.Body)
	if err != nil {
		return
	}
	owns := func(have, ids []string) bool {
		for _, id := range ids {
			if slices.Contains(have, id) {
				return true
			}
		}
		return false
	}
	for _, reg := range doc.Registrations {
		ids := publicAORs([]string{reg.AOR})
		if !owns(impus, ids) {
			continue
		}
		for _, c := range reg.Contacts {
			if c.State != "terminated" {
				continue
			}
			key := contactKey(c.URI)
			p.ues.mu.RLock()
			u := p.ues.byContact[key]
			var src netip.Addr
			mine := u != nil && owns(u.IMPUs, ids)
			if mine {
				src = u.Src.Addr()
			}
			p.ues.mu.RUnlock()
			if mine {
				p.removeUEs(src, key)
				p.Emit("reg.terminated", "pcscf", reg.AOR, "S-CSCF reported the registration ended ("+c.Event+")", nil)
			}
		}
	}
}

// ---------------------------------------------------------------- Rx callbacks

func (p *PCSCF) onAbort(sid string, cause uint32) {
	v, ok := p.awaitBearer(sid)
	if !ok {
		p.passOn(sid, cause)
		return
	}
	if owner, registration := v.(*UE); registration {
		var gone []*UE
		p.ues.mu.Lock()
		if owner.RxSession != sid || !p.rxMap.CompareAndDelete(sid, owner) {
			p.ues.mu.Unlock()
			return
		}
		owner.RxSession = ""
		current := p.ues.byContact[owner.ContactKey] == owner
		identity := owner.Default()
		if current {
			p.ues.changedLocked(owner)
			if p.Cfg().PCSCF.Rx.DeregOnBearerLoss {
				gone = p.detachUEsLocked(owner.Src.Addr(), owner.ContactKey)
			}
		}
		p.unlockUEs()
		p.releaseAfterGrace(gone)
		if current {
			p.Emit("rx.abort", "pcscf", identity, "PCRF ended the signalling session (IMS bearer released)", nil)
		}
		return
	}
	if !p.rxMap.CompareAndDelete(sid, v) {
		return
	}
	key := v.(string)
	if strings.HasPrefix(key, "test:") {
		if ch, ok := p.bearerTests.Load(key); ok {
			select {
			case ch.(chan uint32) <- cause:
			default:
			}
		}
		return
	}
	if p.Calls.Value(key, "rx") != sid {
		return
	}
	p.Calls.Update(key, func(c *calls.Call) {
		if c.Data["rx"] == sid {
			c.Rx = false
			delete(c.Data, "rx")
			delete(c.Data, "rx_owner")
			c.RxUpdate = "released"
		}
	})
	p.shareLeg(key)
	p.Emit("rx.abort", "pcscf", key, "Policy server released the media bearer", map[string]any{"cause": cause})
	if p.Cfg().PCSCF.Rx.ReleaseOnAbort {
		safe.Go(p.Log, "release call on policy loss", func() {
			if p.awaitSure(key) {
				p.releaseCall(key, "Media bearer released by policy server")
			}
		})
	}
}

func (p *PCSCF) onReAuth(sid string, actions []uint32) {
	for _, a := range actions {
		if a == rx.ActionLossOfBearer || a == rx.ActionReleaseOfBearer {
			p.onAbort(sid, 0)
			return
		}
	}
}

// allowed applies ims.allowed_subscribers to a REGISTER: the private
// identity the UE gives in Authorization, and its public identity.
func (p *PCSCF) allowed(m *sip.Message) bool {
	cfg := p.Cfg()
	if len(cfg.IMS.AllowedSubscribers) == 0 {
		return true
	}
	var ids []string
	if v := m.Get(sip.HdrAuthorization); v != "" {
		if a, err := sip.ParseAuth(v); err == nil {
			ids = append(ids, a.Get("username"))
		}
	}
	if to, err := m.ToAddr(); err == nil {
		ids = append(ids, to.URI.AOR())
	}
	if cfg.SubscriberAllowed(ids...) {
		return true
	}
	who := ""
	if len(ids) > 0 {
		who = ids[len(ids)-1]
	}
	p.Emit("reg.refused", "pcscf", who, "Registration refused: not in the allowed subscribers", nil)
	return false
}
