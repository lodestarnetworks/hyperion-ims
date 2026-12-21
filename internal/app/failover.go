package app

import (
	"encoding/json"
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
	mu      sync.Mutex
	addrs   []failover.Address
	held    map[netip.Addr]bool
	quorum  string
	acquire func(failover.Address) error // failover.Acquire (tests replace them)
	release func(failover.Address) error
	started bool
	stop    chan struct{}
	done    chan struct{}
}

// floatActions move the addresses (tests replace them before starting
// nodes).
var floatActions = struct{ acquire, release func(failover.Address) error }{failover.Acquire, failover.Release}

// newFloating reads the configuration and registers the addresses (so
// sockets on them bind before this node holds them).
func newFloating(cfg *config.Config) *floating {
	f := &floating{held: map[netip.Addr]bool{}, quorum: cfg.Cluster.Quorum, acquire: floatActions.acquire, release: floatActions.release,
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

func (f *floating) claims() []failover.Claim {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]failover.Claim, 0, len(f.addrs))
	for _, a := range f.addrs {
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
	f := a.float
	members := cl.Members()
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
	for _, addr := range f.addrs {
		ip := addr.Prefix.Addr()
		mine := failover.Claim{Address: ip.String(), Priority: addr.Priority, Preempt: addr.Preempt, Held: f.holds(ip)}
		var others []failover.NodeClaim
		for _, m := range members {
			if m.Self {
				continue
			}
			for _, c := range m.Floating {
				if c.Address == ip.String() {
					others = append(others, failover.NodeClaim{Node: m.Name, Alive: m.State == "alive", Claim: c})
				}
			}
		}
		want := failover.Decide(cl.Name(), mine, others, total, alive, quorum)
		if want == mine.Held {
			continue
		}
		if want {
			if err := f.acquire(addr); err != nil {
				a.Log.Error("floating address not taken", "address", addr.Prefix, "interface", addr.Interface, "err", err)
				continue
			}
			f.mu.Lock()
			f.held[ip] = true
			f.mu.Unlock()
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
	if changed {
		cl.SetFloating(f.claims())
	}
}

// dropFloating gives up an address: its sessions become standby copies.
func (a *App) dropFloating(addr failover.Address) {
	f := a.float
	ip := addr.Prefix.Addr()
	if err := f.release(addr); err != nil {
		a.Log.Error("floating address not released", "address", addr.Prefix, "err", err)
	}
	f.mu.Lock()
	f.held[ip] = false
	f.mu.Unlock()
	if r := a.relay.Load(); r != nil {
		r.Standby(ip)
	}
	a.Env.Emit("cluster.floating", "cluster", ip.String(), fmt.Sprintf("This node gave up floating address %s", addr.Prefix), nil)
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
