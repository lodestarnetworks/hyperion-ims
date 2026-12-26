package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// NSMedia holds the media sessions on floating addresses, so the node
// standing by for an address can carry their calls on.
const NSMedia = "media"

// floating runs this node's floating addresses (package failover).
type floating struct {
	mu     sync.Mutex
	addrs  []failover.Address
	held   map[netip.Addr]bool
	quorum string
	// For each address this node holds: whether another node claimed it
	// too at the last election, and when it was last announced. For one
	// whose announcements failed: how many in a row, and when it is
	// announced again.
	contested map[netip.Addr]bool
	announced map[netip.Addr]time.Time
	annFails  map[netip.Addr]int
	retryAt   map[netip.Addr]time.Time
	// For an address this node could not take or keep: until when it does
	// not claim it, so that another node is elected for it, and how many
	// times in a row that happened.
	withdrawn map[netip.Addr]time.Time
	lost      map[netip.Addr]int
	acquire   func(failover.Address) error // failover.Acquire (tests replace them)
	release   func(failover.Address) error
	refresh   func(failover.Address) error         // announces a held address again
	present   func(failover.Address) (bool, error) // whether the interface has it
	started   bool
	stop      chan struct{}
	done      chan struct{}
}

// floatActions move the addresses (tests replace them before starting
// nodes).
var floatActions = struct {
	acquire, release, refresh func(failover.Address) error
	present                   func(failover.Address) (bool, error)
}{failover.Acquire, failover.Release, failover.Acquire, failover.Present}

// floatRefresh is how often a holder announces its addresses again, as
// switches and routers may have forgotten them (or learnt another node's
// hardware address for them). A failed announcement is tried again sooner
// (announceRetry).
const floatRefresh = 30 * time.Second

// announceRetry is how long after the n-th failed announcement in a row
// the address is announced again: a second, doubling up to floatRefresh.
func announceRetry(n int) time.Duration {
	d := time.Second
	for i := 1; i < n && d < floatRefresh; i++ {
		d *= 2
	}
	return min(d, floatRefresh)
}

// withdrawFor is how long a node does not claim an address after it could
// not take or keep it for the n-th time in a row: floatRefresh, doubling
// up to sixteen times that.
func withdrawFor(n int) time.Duration {
	return floatRefresh << min(max(n-1, 0), 4)
}

// newFloating reads the configuration and registers the addresses (so
// sockets on them bind before this node holds them).
func newFloating(cfg *config.Config) *floating {
	f := &floating{held: map[netip.Addr]bool{}, quorum: cfg.Cluster.Quorum,
		contested: map[netip.Addr]bool{}, announced: map[netip.Addr]time.Time{}, annFails: map[netip.Addr]int{}, retryAt: map[netip.Addr]time.Time{},
		withdrawn: map[netip.Addr]time.Time{}, lost: map[netip.Addr]int{},
		acquire: floatActions.acquire, release: floatActions.release, refresh: floatActions.refresh, present: floatActions.present,
		stop: make(chan struct{}), done: make(chan struct{})}
	var addrs []netip.Addr
	for _, c := range cfg.Cluster.Floating {
		p, err := netip.ParsePrefix(c.Address)
		if err != nil {
			continue
		}
		f.addrs = append(f.addrs, failover.Address{Prefix: p, Interface: c.Interface, Priority: c.Priority, Preempt: c.Preempt})
		addrs = append(addrs, p.Addr())
	}
	failover.SetFloating(addrs)
	return f
}

// claims are this node's claims, leaving out the addresses it withdrew.
func (f *floating) claims() []failover.Claim {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	out := make([]failover.Claim, 0, len(f.addrs))
	for _, a := range f.addrs {
		if until, ok := f.withdrawn[a.Prefix.Addr()]; ok && now.Before(until) {
			continue
		}
		out = append(out, failover.Claim{Address: a.Prefix.Addr().String(), Priority: a.Priority, Preempt: a.Preempt, Held: f.held[a.Prefix.Addr()]})
	}
	return out
}

// holds reports whether this node holds a floating address.
func (f *floating) holds(addr netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held[addr.Unmap()]
}

// candidate reports whether this node stands by for an address.
func (f *floating) candidate(addr netip.Addr) bool {
	for _, a := range f.addrs {
		if a.Prefix.Addr() == addr.Unmap() {
			return true
		}
	}
	return false
}

// startFailover runs the floating addresses: copies of the media sessions
// on them go to the other nodes, and an election every heartbeat decides
// who holds each.
func (a *App) startFailover(cl *cluster.Cluster, cfg *config.Config) {
	f := a.float
	if f == nil || len(f.addrs) == 0 {
		return
	}
	// An address on the interface before this node took it was left there
	// by an earlier run that ended without giving it up (a crash): another
	// node may hold it by now, and this one has none of its calls. It is
	// given up, and the election decides afresh.
	for _, addr := range f.addrs {
		if ok, _ := f.present(addr); !ok {
			continue
		}
		a.Log.Warn("floating address left on the interface by an earlier run: removed until this node is elected",
			"address", addr.Prefix, "interface", addr.Interface)
		if err := f.release(addr); err != nil {
			a.Log.Error("floating address not released", "address", addr.Prefix, "interface", addr.Interface, "err", err)
		}
	}
	cl.SetFloating(f.claims())
	cl.Handle(NSMedia, func(it cluster.Item) {
		r := a.relay.Load()
		if r == nil {
			return
		}
		if it.Del {
			r.DropStandby(it.Key)
			return
		}
		var snap media.Snapshot
		if json.Unmarshal(it.Data, &snap) != nil || !f.candidate(snap.Addr) || f.holds(snap.Addr) {
			return
		}
		if err := r.Restore(snap); err != nil && err != media.ErrLive {
			a.Log.Warn("standby copy of a media session not kept", "key", snap.Key, "err", err)
		}
	})
	// Copies already replicated (a node starting while calls run).
	go func() {
		<-time.After(2 * cfg.Cluster.Heartbeat.Duration)
		if r := a.relay.Load(); r != nil {
			for _, it := range cl.Items(NSMedia) {
				var snap media.Snapshot
				if !it.Del && json.Unmarshal(it.Data, &snap) == nil && f.candidate(snap.Addr) && !f.holds(snap.Addr) {
					_ = r.Restore(snap)
				}
			}
		}
	}()
	f.started = true
	go a.floatLoop(cl, cfg.Cluster.Heartbeat.Duration, cfg.Cluster.DeadAfter.Duration)
}

// mediaChanged copies a session on a floating address this node holds to
// the cluster (Relay.OnChange).
func (a *App) mediaChanged(key string, deleted bool) {
	cl, f, r := a.Cluster, a.float, a.relay.Load()
	if cl == nil || f == nil || r == nil {
		return
	}
	if deleted {
		if it, ok := cl.Get(NSMedia, key); ok && !it.Del && it.Node == cl.Name() {
			cl.Delete(NSMedia, key)
		}
		return
	}
	snap, ok := r.Snapshot(key)
	if !ok || !f.holds(snap.Addr) {
		return
	}
	_, _ = cl.Put(NSMedia, key, snap, time.Now().Add(24*time.Hour))
}

// floatLoop holds the election every heartbeat, and refreshes the copies
// of SRTP sessions (their rollover counters) every ten seconds. The first
// election waits until the other nodes had time to be heard (dead_after):
// a node starting must not take an address another one holds.
func (a *App) floatLoop(cl *cluster.Cluster, every, settle time.Duration) {
	f := a.float
	defer close(f.done)
	select {
	case <-f.stop:
		return
	case <-time.After(settle):
	}
	t := time.NewTicker(every)
	defer t.Stop()
	lastRefresh := time.Now()
	for {
		select {
		case <-f.stop:
			return
		case <-t.C:
		}
		a.elect(cl)
		if time.Since(lastRefresh) >= 10*time.Second {
			lastRefresh = time.Now()
			if r := a.relay.Load(); r != nil {
				for _, addr := range a.heldAddrs() {
					for _, key := range r.FloatingSessions(addr) {
						if snap, ok := r.Snapshot(key); ok && hasSRTP(snap) {
							_, _ = cl.Put(NSMedia, key, snap, time.Now().Add(24*time.Hour))
						}
					}
				}
			}
		}
	}
}

func hasSRTP(s media.Snapshot) bool {
	for _, st := range s.Streams {
		if st.SRTP[0] != nil || st.SRTP[1] != nil {
			return true
		}
	}
	return false
}

func (a *App) heldAddrs() []netip.Addr {
	f := a.float
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []netip.Addr
	for addr, h := range f.held {
		if h {
			out = append(out, addr)
		}
	}
	return out
}

// elect decides, for each floating address, whether this node holds it,
// and acts on a change.
func (a *App) elect(cl *cluster.Cluster) {
	if a.electAmong(cl.Name(), cl.Members()) {
		cl.SetFloating(a.float.claims())
	}
}

// electAmong holds the election among members (this node, self, among
// them) and reports whether this node's claims changed.
func (a *App) electAmong(self string, members []cluster.Member) bool {
	f := a.float
	total, alive := 0, 0
	for _, m := range members {
		if m.State == "left" {
			continue
		}
		total++
		if m.Self || m.State == "alive" {
			alive++
		}
	}
	quorum := f.quorum == "on" || f.quorum == "auto" && total >= 3
	changed := false
	now := time.Now()
	for _, addr := range f.addrs {
		ip := addr.Prefix.Addr()
		var others []failover.NodeClaim
		rival := false // another live node stands by for the address
		for _, m := range members {
			if m.Self {
				continue
			}
			for _, c := range m.Floating {
				if c.Address == ip.String() {
					others = append(others, failover.NodeClaim{Node: m.Name, Alive: m.State == "alive", Claim: c})
					rival = rival || m.State == "alive"
				}
			}
		}
		f.mu.Lock()
		until, out := f.withdrawn[ip]
		if out && (!rival || !now.Before(until)) {
			// Claimed again: its time is up, or no other node stands by.
			delete(f.withdrawn, ip)
			out, changed = false, true
		}
		f.mu.Unlock()
		if out {
			continue
		}
		mine := failover.Claim{Address: ip.String(), Priority: addr.Priority, Preempt: addr.Preempt, Held: f.holds(ip)}
		want := failover.Decide(self, mine, others, total, alive, quorum)
		if want && mine.Held {
			if a.keepFloating(addr, others, rival) {
				changed = true
			}
			continue
		}
		if want == mine.Held {
			continue
		}
		if want {
			err := f.acquire(addr)
			if err != nil && !errors.Is(err, failover.ErrNotAnnounced) {
				a.Log.Error("floating address not taken", "address", addr.Prefix, "interface", addr.Interface, "err", err)
				if rival {
					a.withdrawFloating(addr, err)
					changed = true
				}
				continue
			}
			f.mu.Lock()
			f.held[ip] = true
			f.contested[ip] = false
			delete(f.lost, ip)
			f.mu.Unlock()
			a.announcedFloating(addr, err)
			changed = true
			n := 0
			if r := a.relay.Load(); r != nil {
				n = len(r.Activate(ip))
			}
			a.Env.Emit("cluster.floating", "cluster", ip.String(),
				fmt.Sprintf("This node took floating address %s on %s, carrying on %d calls' media", addr.Prefix, addr.Interface, n), nil)
		} else {
			a.dropFloating(addr)
			changed = true
		}
	}
	return changed
}

// keepFloating looks after an address this node keeps holding. When
// another live node claims it too (both took it while they could not see
// each other), that node gives way; the network may have learnt that
// node's hardware address for it meanwhile, so the address is announced
// again when the other claim appears and when it goes. It is announced
// again every floatRefresh besides (and put back on the interface if
// something removed it), and sooner after an announcement failed. When it
// is gone from the interface and cannot be put back (the interface down or
// gone), this node gives it up, and stops claiming it for a while if
// another node can take it (rival). It reports whether this node's claims
// changed.
func (a *App) keepFloating(addr failover.Address, others []failover.NodeClaim, rival bool) bool {
	f := a.float
	ip := addr.Prefix.Addr()
	contested := false
	for _, o := range others {
		if o.Alive && o.Held {
			contested = true
		}
	}
	f.mu.Lock()
	was := f.contested[ip]
	f.contested[ip] = contested
	next := f.announced[ip].Add(floatRefresh)
	if f.annFails[ip] > 0 {
		next = f.retryAt[ip]
	}
	due := !time.Now().Before(next)
	f.mu.Unlock()
	if contested && !was {
		a.Log.Warn("floating address held by another node too: that node gives way to this one", "address", addr.Prefix)
	}
	if contested == was && !due {
		return false
	}
	err := f.refresh(addr)
	if err == nil || errors.Is(err, failover.ErrNotAnnounced) {
		a.announcedFloating(addr, err)
		return false
	}
	// Not put back on the interface: kept while it is still there (or
	// that cannot be told), and tried again.
	if ok, perr := f.present(addr); ok || perr != nil {
		a.announcedFloating(addr, err)
		return false
	}
	a.Log.Error("floating address gone from its interface and not put back: given up, so that the election can move it",
		"address", addr.Prefix, "interface", addr.Interface, "err", err)
	a.letGoFloating(addr, fmt.Sprintf("it went from %s and could not be put back (%v)", addr.Interface, err))
	if rival {
		a.withdrawFloating(addr, err)
	}
	return true
}

// announcedFloating records an announcement of an address this node holds,
// and reports a failure (an event when the last one went through). A
// failed announcement is tried again after announceRetry.
func (a *App) announcedFloating(addr failover.Address, err error) {
	f := a.float
	ip := addr.Prefix.Addr()
	f.mu.Lock()
	failing := f.annFails[ip] > 0
	if err == nil {
		f.announced[ip] = time.Now()
		delete(f.annFails, ip)
		delete(f.retryAt, ip)
	} else {
		f.annFails[ip]++
		f.retryAt[ip] = time.Now().Add(announceRetry(f.annFails[ip]))
	}
	f.mu.Unlock()
	if err == nil {
		return
	}
	a.Log.Warn("floating address not announced: the network may still send its packets elsewhere",
		"address", addr.Prefix, "interface", addr.Interface, "err", err)
	if !failing {
		a.Env.Emit("cluster.floating", "cluster", ip.String(),
			fmt.Sprintf("Floating address %s could not be announced on %s: %v", addr.Prefix, addr.Interface, err), nil)
	}
}

// withdrawFloating stops claiming an address this node could not take or
// keep, for withdrawFor: the election, which would keep choosing this node
// while it claims the address, chooses another one meanwhile.
func (a *App) withdrawFloating(addr failover.Address, err error) {
	f := a.float
	ip := addr.Prefix.Addr()
	f.mu.Lock()
	f.lost[ip]++
	d := withdrawFor(f.lost[ip])
	f.withdrawn[ip] = time.Now().Add(d)
	f.mu.Unlock()
	a.Log.Warn("floating address not claimed for a while: another node is elected for it", "address", addr.Prefix, "for", d.String())
	a.Env.Emit("cluster.floating", "cluster", ip.String(),
		fmt.Sprintf("This node could not hold floating address %s on %s (%v): another node is elected for it for %s", addr.Prefix, addr.Interface, err, d), nil)
}

// dropFloating gives up an address: its sessions become standby copies.
func (a *App) dropFloating(addr failover.Address) {
	if err := a.float.release(addr); err != nil {
		a.Log.Error("floating address not released", "address", addr.Prefix, "err", err)
	}
	a.letGoFloating(addr, "")
}

// letGoFloating marks an address no longer held by this node (released,
// or gone from its interface), saying why when given.
func (a *App) letGoFloating(addr failover.Address, why string) {
	f := a.float
	ip := addr.Prefix.Addr()
	f.mu.Lock()
	f.held[ip] = false
	delete(f.contested, ip)
	delete(f.annFails, ip)
	delete(f.retryAt, ip)
	f.mu.Unlock()
	if r := a.relay.Load(); r != nil {
		r.Standby(ip)
	}
	msg := fmt.Sprintf("This node gave up floating address %s", addr.Prefix)
	if why != "" {
		msg += ": " + why
	}
	a.Env.Emit("cluster.floating", "cluster", ip.String(), msg, nil)
}

// stopFailover gives every held address up (another node takes them at
// once when this one leaves the cluster).
func (a *App) stopFailover() {
	f := a.float
	if f == nil || len(f.addrs) == 0 {
		return
	}
	select {
	case <-f.stop:
		return
	default:
		close(f.stop)
	}
	if f.started {
		<-f.done
	}
	for _, addr := range f.addrs {
		if f.holds(addr.Prefix.Addr()) {
			a.dropFloating(addr)
		}
	}
	if a.Cluster != nil {
		a.Cluster.SetFloating(f.claims())
	}
}
