package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// NSMedia holds the media sessions on floating addresses, so the node
// standing by for an address can carry their calls on.
const NSMedia = "media"

// floating runs this node's floating addresses (package failover).
type floating struct {
	permit  *floatingPermit
	restart *mobileRestart
	mu      sync.Mutex
	addrs   []failover.Address
	pair    edgePair // set once before the first election
	held    map[netip.Addr]bool
	since   map[netip.Addr]int64 // when this node took an address last (failover.Claim.Since)
	quorum  string
	// For each address this node holds: whether another node claimed it
	// too at the last election, and when it was last announced. For one
	// whose announcements failed: how many in a row, and when it is
	// announced again. For each address: what the other nodes last claimed, and
	// when this one last had it beside another (failover.Claim.Gave). For each
	// that this node leaves to the others while it is drained (electAmong): whether
	// one of them can take it now.
	// Evidence is local to one uninterrupted, uncontested tenure.
	predecessor map[netip.Addr]failedHolder
	contested   map[netip.Addr]bool
	announced   map[netip.Addr]time.Time
	annFails    map[netip.Addr]int
	retryAt     map[netip.Addr]time.Time
	others      map[netip.Addr][]failover.NodeClaim
	gave        map[netip.Addr]int64
	left        map[netip.Addr]bool
	// For an address this node could not take or keep: until when it does
	// not claim it, so that another node is elected for it, and how many
	// times in a row that happened.
	withdrawn map[netip.Addr]time.Time
	lost      map[netip.Addr]int
	// copies has what this node knows of its copies of the phones and calls that
	// go with an address, if any do. restate has the next election tell the others,
	// and news has this node look at once who has the address now (edgePhones.catchUp).
	copies map[netip.Addr]*copies
	// A store revision alone is not evidence that the standby opened the
	// sockets. Retain only failed paired copies, without their payloads.
	checkingPair bool
	missedMedia  map[string]cluster.Item
	restate      bool
	news         chan struct{}
	acquire      func(failover.Address) error // failover.Acquire (tests replace them)
	release      func(failover.Address) error
	refresh      func(failover.Address) error         // announces a held address again
	renew        func(failover.Address) error         // has the interface keep it a little longer
	present      func(failover.Address) (bool, error) // whether the interface has it
	usable       func(failover.Address) bool          // whether the interface can carry traffic
	watch        func(stop <-chan struct{}, lost func(netip.Addr)) error
	missing      atomic.Bool // an interface has just lost an address held here (watchFloating)
	// These are for the elections alone. Before until no other node can take
	// over what this one holds, as far as its last election knew. When the
	// next one comes later than that (overdue), away is set to its time until
	// the others have answered again. renewed is when the interfaces were last
	// told to keep the addresses, and loan when each has lost its address for
	// certain if it is not told again.
	// elected is the time of the last election, and resumed when the process
	// last held one after it had not run for a while.
	heartbeat time.Duration
	deadAfter time.Duration
	elected   time.Time
	resumed   time.Time
	until     time.Time
	lapse     func(time.Time) // tells the cluster of until (cluster.FloatingUntil)
	away      time.Time
	renewed   time.Time
	loan      map[netip.Addr]time.Time
	started   bool
	// ready is when the first election was due. Until then, while this node is
	// cut off from the majority, and while it waits to hear from the others
	// (away), its claims say that it cannot take an address. seen are the
	// addresses that some node has held since. regained is when it came to have
	// a majority again, or went on after a pause in which another node may have
	// been about to take over.
	ready    time.Time
	settle   time.Duration
	cutOff   bool
	regained time.Time
	seen     map[netip.Addr]bool
	parting  map[netip.Addr]parting // the addresses that a preferred node waits for (partsLater)
	kick     chan struct{}          // an election is due now (poke)
	stop     chan struct{}
	done     chan struct{}
}

// poke has an election held at once.
func (f *floating) poke() {
	select {
	case f.kick <- struct{}{}:
	default:
	}
}

// floatActions move the addresses (tests replace them before starting
// nodes).
var floatActions = struct {
	acquire, release, refresh, renew func(failover.Address) error
	present                          func(failover.Address) (bool, error)
	usable                           func(failover.Address) bool
	watch                            func(<-chan struct{}, func(netip.Addr)) error
}{failover.Acquire, failover.Release, failover.Acquire, failover.Renew, failover.Present, failover.Usable, failover.Watch}

// floatRefresh is how often a holder announces its addresses again, as
// switches and routers may have forgotten them (or learnt another node's
// hardware address for them). A failed announcement is tried again sooner
// (announceRetry).
const floatRefresh = 30 * time.Second

// renewEvery spaces the renewals of the addresses held where heartbeats are
// very short: whoever follows the host's addresses is told of each.
const renewEvery = 200 * time.Millisecond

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
	f := &floating{held: map[netip.Addr]bool{}, since: map[netip.Addr]int64{}, gave: map[netip.Addr]int64{}, left: map[netip.Addr]bool{}, others: map[netip.Addr][]failover.NodeClaim{}, quorum: cfg.Cluster.Quorum, heartbeat: cfg.Cluster.Heartbeat.Duration, deadAfter: cfg.Cluster.DeadAfter.Duration,
		contested: map[netip.Addr]bool{}, announced: map[netip.Addr]time.Time{}, annFails: map[netip.Addr]int{}, retryAt: map[netip.Addr]time.Time{},
		withdrawn: map[netip.Addr]time.Time{}, lost: map[netip.Addr]int{}, loan: map[netip.Addr]time.Time{}, seen: map[netip.Addr]bool{}, parting: map[netip.Addr]parting{},
		copies: map[netip.Addr]*copies{}, news: make(chan struct{}, 1),
		acquire: floatActions.acquire, release: floatActions.release, refresh: floatActions.refresh, renew: floatActions.renew,
		present: floatActions.present, usable: floatActions.usable, watch: floatActions.watch,
		kick: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	var addrs []netip.Addr
	for _, c := range cfg.Cluster.Floating {
		p, err := netip.ParsePrefix(c.Address)
		if err != nil {
			continue
		}
		f.addrs = append(f.addrs, failover.Address{Prefix: p, Interface: c.Interface, Priority: c.Priority, Preempt: c.Preempt})
		addrs = append(addrs, p.Addr())
	}
	if cfg.Cluster.RecoverMobileCalls {
		if primary, companion, _ := cfg.EdgeAddresses(); companion.IsValid() {
			for _, addr := range f.addrs {
				if addr.Prefix.Addr() == companion {
					f.pair = edgePair{primary, addr}
				}
			}
		}
	}
	if dir := cfg.Cluster.FloatingPermit; dir != "" {
		f.permit = &floatingPermit{path: dir, node: cfg.Node.Name}
	}
	failover.SetFloating(addrs)
	return f
}

// claims are this node's claims, leaving out the addresses it withdrew.
func (f *floating) claims() []failover.Claim {
	// A node that stops takes nothing any more. The others need not wait for
	// its goodbye, which comes behind all that it has shared before.
	ending := false
	select {
	case <-f.stop:
		ending = true
	default:
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	out := make([]failover.Claim, 0, len(f.addrs))
	for _, a := range f.addrs {
		ip := a.Prefix.Addr()
		actual, together := ip, ""
		if f.pair.primary.IsValid() {
			switch ip {
			case f.pair.primary:
				together = f.pair.companion.Prefix.Addr().String()
			case f.pair.companion.Prefix.Addr():
				ip = f.pair.primary
				together = ip.String()
			}
		}
		if until, ok := f.withdrawn[ip]; ok && now.Before(until) {
			continue
		}
		held, behind := f.held[ip], 0
		if c := f.copies[ip]; c != nil {
			behind = c.behind
			a.Preempt = a.Preempt && (held || c.asks && c.known == 0)
		}
		_, leaves := f.left[ip]
		if leaves {
			a.Preempt = false
		}
		out = append(out, failover.Claim{Address: actual.String(), Together: together, Priority: f.rankLocked(a, leaves, held, behind), Behind: behind, Preempt: a.Preempt, Held: held,
			Waiting: !held && (ending || f.ready.IsZero() || f.cutOff || !f.away.IsZero()), Gave: f.gave[ip], Since: f.since[ip]})
		f.restart.claim(ip, &out[len(out)-1])
		if p := f.permit; p != nil {
			c := &out[len(out)-1]
			c.Permit = permitGranted
			if !p.active.Load() {
				c.Permit, c.Preempt = permitWaiting, false
				if !held {
					c.Waiting, c.Priority = true, failover.LastRank
				}
			}
		}
	}
	return out
}

// rankLocked is the priority of this node for an address, when it holds that or is so
// far behind the holder. Every other node comes before one that leaves the address.
func (f *floating) rankLocked(a failover.Address, leaves, held bool, behind int) int {
	switch {
	case leaves && f.copies[a.Prefix.Addr()] != nil:
		return failover.LastRank
	case leaves:
		return 0
	case held:
		return a.Priority
	}
	return failover.Rank(a.Priority, behind)
}

// publish tells the other nodes this one's claims.
func (f *floating) publish(cl *cluster.Cluster) {
	claims := f.claims()
	cl.SetFloating(claims)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range claims {
		ip, _ := netip.ParseAddr(x.Address)
		if c := f.copies[ip]; c != nil && c.said != x.Behind {
			c.said, c.since = x.Behind, time.Now()
		}
	}
}

// copies is what a node knows of its copies of the phones and calls that go with an
// address (cluster.recover_mobile_calls, edgePhones.catchUp).
//
// When the address is free, a node that has all of them comes before one that lacks
// some (failover.Rank). One that has caught up tells the others so. Before they know,
// one of them could still come first by what it knows, and take the address in the same
// moment as this node. So this one goes on ranking as before until they have heard.
type copies struct {
	behind int  // as failover.Claim.Behind has it
	asks   bool // it has all: where it is preferred it asks the holder for the address
	// These are for the elections. said is how far behind the others were last told
	// that this node is, since when, and known how far they all know that it is at most.
	said, known int
	since       time.Time
}

// carries notes that phones and calls go with an address. Until this node knows of
// another one that has any, it is not behind.
func (f *floating) carries(ip netip.Addr) { f.copies[ip] = &copies{} }

// knownBehind brings known up to date for an address, and returns it. It reports
// whether that has changed.
func (f *floating) knownBehind(ip netip.Addr, members []cluster.Member, now time.Time) (behind int, changed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.copies[ip]
	if c == nil {
		return 0, false
	}
	was := c.known
	unaware := func(m cluster.Member) bool {
		return !m.Self && standing(m) && !m.Confirmed.After(c.since) &&
			slices.ContainsFunc(m.Floating, func(x failover.Claim) bool { return x.Address == ip.String() })
	}
	if told := now.Sub(c.since); c.said < c.known && told >= f.heartbeat/2 && (told >= f.deadAfter || !slices.ContainsFunc(members, unaware)) {
		c.known = c.said
	}
	c.known = max(c.known, c.behind) // what makes it worse counts at once
	return c.known, c.known != was
}

// caughtUp notes how far behind this node is with the copies for an address, and
// whether it has all.
func (f *floating) caughtUp(ip netip.Addr, behind int, asks bool) {
	f.mu.Lock()
	c := f.copies[ip]
	if f.pairBlockedLocked(ip) {
		behind, asks = failover.LacksMany, false
	}
	changed := c.behind != behind || c.asks != asks
	c.behind, c.asks, f.restate = behind, asks, f.restate || changed
	f.mu.Unlock()
	if changed {
		f.poke()
	}
}

// holds reports whether this node holds a floating address.
func (f *floating) holds(addr netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held[addr.Unmap()]
}

// moving reports whether an address held here, or any at all (the zero address), is
// about to go to another node, because this one is drained.
func (f *floating) moving(addr netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ip, taker := range f.left {
		if taker && f.held[ip] && (!addr.IsValid() || ip == addr.Unmap()) {
			return true
		}
	}
	return false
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
// on them go to the other nodes, and elections (floatLoop) decide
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
	if f.permit != nil {
		a.requestPermit()
	}
	a.placeListeners()
	if a.edge != nil {
		f.carries(a.edge.at)
		if a.edge.other.IsValid() {
			f.copies[a.edge.other] = f.copies[a.edge.at]
			f.checkingPair = true
			f.copies[a.edge.at].behind = failover.LacksMany
		}
	}
	f.publish(cl)
	cl.Handle(NSMedia, func(it cluster.Item) {
		r := a.relay.Load()
		if it.Del {
			f.pairedCopy(it, true)
			if r == nil {
				return
			}
			// A serving leg ends separately through its shared dialog.
			// Keep any recording on its anchor even if that end races us.
			if strings.HasPrefix(it.Key, "scscf|") && it.Node != cl.Name() {
				a.Env.EndServingStandby(r, it.Key)
				return
			}
			if st, ok := r.EndStandby(it.Key); ok && it.Node != cl.Name() {
				safe.Go(a.Log, "call whose media moved", func() { a.endMovedCall(it.Key, st) })
			}
			return
		}
		a.restoreMediaItem(r, it)
	})
	// Copies already replicated (a node starting while calls run).
	go func() {
		<-time.After(2 * cfg.Cluster.Heartbeat.Duration)
		if a.relay.Load() != nil || f.pair.primary.IsValid() {
			for _, it := range cl.Items(NSMedia) {
				cl.WithCurrent(it, func(it cluster.Item) {
					a.restoreMediaItem(a.relay.Load(), it)
				})
			}
		}
		if f.pair.primary.IsValid() {
			f.mu.Lock()
			f.checkingPair = false
			f.mu.Unlock()
		}
	}()
	cl.OnChange = f.poke
	f.lapse = cl.FloatingUntil
	f.started = true
	go a.floatLoop(cl, cfg.Cluster.Heartbeat.Duration, cfg.Cluster.DeadAfter.Duration)
}

// placeListeners tells the transport which floating addresses are elsewhere
// now: this node's listeners on them are for when it holds them.
func (a *App) placeListeners() {
	if a.TM == nil {
		return
	}
	f := a.float
	f.mu.Lock()
	defer f.mu.Unlock()
	var away []netip.Addr
	for _, x := range f.addrs {
		if ip := x.Prefix.Addr(); !f.held[ip] {
			away = append(away, ip.Unmap())
		}
	}
	a.TM.SetAway(away)
}

// keepCopy keeps another node's copy of a session on a floating address,
// standing by for it. Where this node holds the address already:
//
//   - the session is live here, and another node carried it as well while
//     the two could not see each other: it goes on from where that one was. So
//     does its recording, if this node had not heard of that;
//   - it is not known here: the copy was still on its way when its node
//     failed and the address came here. The call is taken on now.
func (a *App) keepCopy(r *media.Relay, snap media.Snapshot) bool {
	if a.float.holds(snap.Addr) && r.Learn(snap) {
		a.goOnRecording(r, []string{snap.Key})
		return true
	}
	if err := r.Restore(snap); err != nil {
		if err != media.ErrLive {
			a.Log.Warn("standby copy of a media session not kept", "key", snap.Key, "err", err)
		}
		return err == media.ErrLive && a.float.holds(snap.Addr)
	}
	// Asked again: the address may have come while the copy was made.
	if a.float.holds(snap.Addr) {
		keys := r.Activate(snap.Addr)
		if a.carrierReleases != nil {
			for _, key := range keys {
				if token, active := r.ActiveToken(key); active {
					a.legs.recount(calls.Key("scscf", token.CallID, "orig"))
				}
			}
		}
		a.goOnRecording(r, keys)
		if a.edgeAt(snap.Addr) {
			a.P.MediaCame(keys)
		}
	}
	return true
}

// goOnRecording records those of the calls whose audio has just come here that
// were being recorded: the copies say so, and why. Those of a node of an earlier
// version do not, and the configuration has to do. A recording cannot be handed
// on: what the other node has ends there, and this one starts a file of its own.
func (a *App) goOnRecording(r *media.Relay, keys []string) {
	if len(keys) == 0 {
		return
	}
	rec := a.Env.Cfg().Media.Recording
	safe.Go(a.Log, "recordings of calls taken over", func() {
		for _, key := range keys {
			on, known := r.Recorded(key)
			why := "" // as at the other node
			if !known {
				if why = media.RecordAll; a.ruleRecords(key) {
					why = media.RecordRule
				}
				on = rec.Enabled && (rec.All || why == media.RecordRule)
			}
			if on {
				_ = r.Record(key, why) // or see callNotRecorded
			}
		}
	})
}

// callNotRecorded says that a call is not recorded here as it is to be: as it was
// at the node before, or as the configuration has it (Relay.OnUnrecorded).
func (a *App) callNotRecorded(key string, err error) {
	a.Log.Warn("recording of a call has failed", "call", key, "err", err)
	function, _, _ := strings.Cut(key, "|")
	a.Env.Emit("call.recording", function, key, "Recording of this call has failed: "+err.Error(), nil)
}

// ruleRecords reports whether the routing rule of a call to a carrier asks for
// a recording, as the leg's record in the cluster says.
func (a *App) ruleRecords(key string) bool {
	it, _ := a.Cluster.Get(NSDlg, key)
	leg, ok := readLeg(it)
	return ok && leg.Trunk != nil && leg.Trunk.Record
}

// mediaChanged copies a session on a floating address this node holds to
// the cluster (Relay.OnChange).
func (a *App) mediaChanged(key string, deleted bool) {
	cl, f, r := a.Cluster, a.float, a.relay.Load()
	if cl == nil || f == nil || r == nil {
		return
	}
	if deleted {
		// What the others keep may still be the word of the holder before this
		// one. Left there it would hold the session's ports at every node that
		// stands by, for a day.
		if it, ok := cl.Get(NSMedia, key); ok && !it.Del && (it.Node == cl.Name() || a.mediaHere(it)) {
			cl.DeleteCurrent(it)
		}
		return
	}
	a.publishMedia(cl, r, key, false)
}

// mediaHere reports whether a copy is of a session on an address that this node
// holds.
func (a *App) mediaHere(it cluster.Item) bool {
	var snap media.Snapshot
	return json.Unmarshal(it.Data, &snap) == nil && a.float.holds(snap.Addr)
}

// mediaAgreed is mediaChanged for a change that the parties of a call have agreed on
// (Relay.OnAgreed). Where the phones and their calls go with the address, the phone
// that asked for it hears so when the copy is on its way: should this node fail at
// that moment, the next one must not take a call that is on hold for a silent one, or
// send the audio where nobody waits for it any more.
func (a *App) mediaAgreed(key string) bool {
	cl, r := a.Cluster, a.relay.Load()
	if a.edge == nil || cl == nil || r == nil || !a.publishMedia(cl, r, key, false) {
		return false
	}
	cl.Flush(NSMedia, tellLegWait)
	return true
}

// Export under the writer lock so a late refresh cannot recreate a closed leg.
func (a *App) publishMedia(cl *cluster.Cluster, r *media.Relay, key string, protectedOnly bool) bool {
	return cl.Publish(NSMedia, key, func() (any, time.Time, bool) {
		snap, ok := r.Snapshot(key)
		if !ok || a.relay.Load() != r || !a.float.holds(snap.Addr) || protectedOnly && !hasSRTP(snap) {
			return nil, time.Time{}, false
		}
		return snap, time.Now().Add(24 * time.Hour), true
	})
}

// floatLoop holds the election whenever something it rests on changes and
// often enough to let an address go in time (cluster.LeaseCheck). A holder
// that fails is replaced when the others learn of it, not at their next
// heartbeat. The first election waits until the other nodes had time to be
// heard (dead_after): a node starting must not take an address another one
// holds. One that has joined and not reached anybody yet waits for that first.
func (a *App) floatLoop(cl *cluster.Cluster, every, settle time.Duration) {
	f := a.float
	defer close(f.done)
	// Beside the elections, which some of this would hold up for seconds with
	// very many calls: the interfaces do not keep the addresses for longer.
	var beside sync.WaitGroup
	defer beside.Wait()
	if f.permit != nil {
		defer a.watchPermit(&beside)()
	}
	if a.edge != nil {
		beside.Go(func() { a.edge.catchUp(cl, every) })
	}
	began, told := time.Now(), false
	for wait := settle; wait > 0; {
		if !cl.Met() {
			if wait = settle; !told && time.Since(began) > settle {
				told = true
				a.Log.Warn("this node has joined the cluster and does not reach any other node: until it does, it takes no floating address")
			}
		}
		step := min(wait, cluster.LeaseCheck(every))
		select {
		case <-f.stop:
			return
		case <-time.After(step):
		}
		if wait -= step; f.restated() {
			f.publish(cl)
		}
	}
	f.mu.Lock()
	f.ready, f.settle = time.Now(), settle
	f.mu.Unlock()
	beside.Go(func() { a.refreshCopies(cl) })
	beside.Go(a.watchFloating)
	a.elect(cl)
	f.publish(cl)
	t := time.NewTicker(cluster.LeaseCheck(every))
	defer t.Stop()
	for {
		select {
		case <-f.stop:
			return
		case <-f.kick:
		case <-t.C:
		}
		a.elect(cl)
	}
}

// refreshCopies brings the copies of the SRTP sessions on the addresses held
// here up to date (their rollover counters) every ten seconds.
func (a *App) refreshCopies(cl *cluster.Cluster) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-a.float.stop:
			return
		case <-t.C:
		}
		r := a.relay.Load()
		if r == nil {
			continue
		}
		for _, addr := range a.heldAddrs() {
			for _, key := range r.FloatingSessions(addr) {
				select {
				case <-a.float.stop:
					return
				default:
				}
				a.publishMedia(cl, r, key, true)
			}
		}
	}
}

// watchFloating has an election held when an interface loses an address held
// here, so that it is put back at once and not when the next one is due.
func (a *App) watchFloating() {
	f := a.float
	for {
		err := f.watch(f.stop, func(ip netip.Addr) {
			if f.holds(ip) {
				f.missing.Store(true)
				f.poke()
			}
		})
		select {
		case <-f.stop:
			return
		case <-time.After(time.Second):
			a.Log.Debug("not told of addresses that interfaces lose: asking again", "err", err)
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
	changed := a.electAmong(cl.Name(), cl.Members())
	if a.float.restated() || changed {
		a.float.publish(cl)
		a.lookGone() // what waits for the next holder of an address (acksAgain)
	}
	cl.FloatingUntil(a.float.until)
}

// restated reports whether this node's claims have changed beside the elections
// since it was last asked.
func (f *floating) restated() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.restate
	f.restate = false
	return was
}

// votes counts the members of the cluster and those that confirm that they
// hear this node, self, itself among them (cluster.Member.Quiet, HearsNode).
// Whom this node hears is not enough for a majority: a holder whose own words
// no longer reach the others would keep an address that they are about to take
// over.
func votes(self string, members []cluster.Member) (total, alive int) {
	total, alive, _ = ballot(self, members)
	return total, alive
}

// ballot is votes, with those that count for keeping an address: also members
// whose connection has closed but which cannot have given this node up yet
// (cluster.Member.Leased). Every connection of a healthy holder can be reset at
// once, by a firewall that starts again for example, and is back a moment later.
func ballot(self string, members []cluster.Member) (total, alive, keep int) {
	for _, m := range members {
		if m.State == "left" {
			continue
		}
		total++
		if m.Self || answers(self, m) {
			if keep++; m.Self || m.State == "alive" && !m.Late {
				alive++
			}
		}
	}
	return total, alive, keep
}

// electAmong holds the election among members (this node, self, among
// them) and reports whether this node's claims changed.
func (a *App) electAmong(self string, members []cluster.Member) bool {
	f := a.float
	permitChanged := false
	if f.permit != nil {
		permitChanged = a.checkPermit(members)
	}
	total, alive, keep := ballot(self, members)
	quorum := f.quorum == "on" || f.quorum == "auto" && total >= 3
	now := time.Now()
	// A process that has not run for a while finds the others' answers old. New
	// ones come within moments. Until then it does not say that it is cut off, or
	// another node would take what this one lets go of for that long.
	paused := !f.elected.IsZero() && now.Sub(f.elected) > f.deadAfter/2
	if paused {
		f.resumed = now
	}
	f.elected = now
	f.mu.Lock()
	cutOff := quorum && 2*alive <= total && now.Sub(f.resumed) >= f.heartbeat
	changed := cutOff != f.cutOff || permitChanged
	if f.cutOff && !cutOff {
		f.regained = now
	}
	f.cutOff = cutOff
	// When the whole cluster starts, the preferred node may be ready last.
	settling := now.Sub(f.ready) < f.settle
	f.mu.Unlock()
	wasAway := !f.away.IsZero()
	if f.overdue(now) {
		if f.restart != nil {
			f.mu.Lock()
			f.restart.unsafe = true
			changed = true
			f.mu.Unlock()
		}
		a.Log.Warn("no election held here for so long that another node may have the floating addresses: this one waits to hear from the others",
			"since", now.Sub(f.renewed).Round(time.Millisecond).String())
		f.away = now
	} else if paused && f.overdue(now.Add(f.heartbeat)) {
		f.regained = now // another may be taking over at this moment
	}
	heard := lastAnswer(self, members, now)
	if old := now.Sub(heard); !quorum && old > f.deadAfter/2 && old < f.deadAfter {
		heard = now // the others are going quiet, and this node holds on without them
	}
	f.until = heard.Add(f.deadAfter)
	if f.overdue(now) {
		return changed // stopped after the members were read: the next election knows more
	}
	if f.lapse != nil && f.away.IsZero() {
		// Before anything that the system can take long over: the others are to
		// count on this node's claims for as long as this node does.
		f.lapse(f.until)
	}
	// After such a pause this node knows the others as they were before it.
	// It holds nothing until they have answered or dead_after has passed, like
	// a node that starts.
	waiting := !f.away.IsZero() && now.Sub(f.away) < f.deadAfter && unheard(self, members, f.away)
	if !f.away.IsZero() && !waiting {
		f.regained = now
	}
	// With less time left than the shortest loan an address could stay on the
	// interface beside the next holder's, should this process stop now. The loan
	// it has ends in time, and the others' next answers give it another. Where
	// dead_after leaves no more than that at any time, it has to do.
	short := time.Until(f.until) < failover.ShortestLoan && f.deadAfter >= f.heartbeat+failover.ShortestLoan
	renew := !short && (f.missing.Swap(false) || now.Sub(f.renewed) >= renewEvery)
	if renew {
		f.renewed = now
	}
	for _, addr := range f.addrs {
		addr.Keep, addr.Until = failover.KeepFor(time.Until(f.until)), f.until
		ip := addr.Prefix.Addr()
		if ip == f.pair.companion.Prefix.Addr() {
			continue
		}
		group := f.pair.group(addr)
		held := f.holds(ip)
		if held {
			f.seen[ip] = true
		}
		mine := failover.Claim{Address: ip.String(), Preempt: addr.Preempt, Held: held, Since: f.since[ip]}
		// A drained node takes no address while there is another for it, and leaves
		// one that it has to it, unless something here needs it.
		leaves, taker := a.TL != nil && a.TL.CallDraining() && (!held || a.staysFor(ip) == ""), false
		behind, moved := f.knownBehind(ip, members, now)
		changed = changed || moved
		f.mu.Lock()
		mine.Priority = f.rankLocked(addr, leaves, held, behind) // as in its claims
		var restartWait, discard bool
		if r := f.restart; r != nil && ip == r.edge.at {
			var updated bool
			restartWait, discard, updated = r.vote(members, held, f.ready, now, f.deadAfter)
			changed = changed || updated
			r.claim(ip, &mine)
		}
		f.mu.Unlock()
		if discard {
			a.P.ForgetSaved()
			a.Log.Warn("mobile restart could not confirm the last owner with the standby, discarded disk registrations", "address", ip)
		}
		var others []failover.NodeClaim
		rival := false // another live node stands by for the address
		ahead := 0     // how many do that come before this one, whether they are known to live or not
		var after int64
		incompatible := false
		for _, m := range members {
			if m.Self {
				continue
			}
			if len(group) == 2 {
				if overlap, match := pairedClaims(m, ip, group[1].Prefix.Addr()); overlap && !match {
					// A single-stack peer could take just one half. Do not
					// campaign for the pair, or trust it with our phone table.
					incompatible = incompatible || standing(m)
					continue
				}
			}
			for _, c := range m.Floating {
				if c.Address != ip.String() {
					continue
				}
				if len(group) == 1 && c.Together != "" {
					incompatible = incompatible || standing(m)
					continue
				}
				if c.Held && standing(m) {
					f.seen[ip] = true
					if a.edgeAt(ip) {
						a.P.ForgetSaved()
					}
				}
				after = max(after, c.Since)
				able := !c.Waiting || settling && !f.seen[ip] && c.Permit == ""
				if leaves && m.State == "alive" && !c.Waiting && c.Priority > 0 {
					c.Preempt, taker = true, true // as if it asked for the address
				}
				others = append(others, failover.NodeClaim{Node: m.Name, Alive: standing(m) && able, Claim: c})
				rival = rival || m.State == "alive" && !c.Waiting
				if m.State != "left" && failover.Outranks(m.Name, c, self, mine) {
					ahead++
				}
			}
		}
		f.mu.Lock()
		if _, was := f.left[ip]; was != leaves {
			changed = true
		}
		for _, x := range group {
			if f.left[x.Prefix.Addr()] = taker; !leaves {
				delete(f.left, x.Prefix.Addr())
			}
		}
		// Record the first competing claim even if this node yields in
		// this election. Merely seeing a held address on standby is normal.
		conflict := held && heldBy(others) && !heldBy(f.others[ip])
		if !slices.Equal(others, f.others[ip]) {
			f.others[ip] = others
			if len(group) == 2 {
				other := group[1].Prefix.Addr()
				peers := slices.Clone(others)
				for i := range peers {
					peers[i].Address, peers[i].Together = other.String(), ip.String()
				}
				f.others[other] = peers
				delete(f.announced, other)
			}
			delete(f.announced, ip) // it is due, if this node keeps it (keepFloating)
			select {
			case f.news <- struct{}{}:
			default:
			}
		}
		until, out := f.withdrawn[ip]
		if out && (!rival || !now.Before(until)) {
			// Claimed again: its time is up, or no other node stands by.
			delete(f.withdrawn, ip)
			out, changed = false, true
		}
		f.mu.Unlock()
		if conflict {
			a.Env.M.VIPConflicts.Inc()
			a.Env.Emit("cluster.floating.conflict", "cluster", ip.String(),
				fmt.Sprintf("Another node also claims %s. Check ownership and cluster links before maintenance.", ip), nil)
		}
		if out {
			continue
		}
		count := alive
		if held {
			count = keep
		}
		want := !restartWait && !incompatible && failover.Decide(self, mine, others, total, count, quorum)
		preferred := held && !want && !incompatible && failover.Decide(self, mine, unforced(others), total, count, quorum)
		for _, x := range group {
			at := x.Prefix.Addr()
			if preferred {
				if a.partsLater(at, now) {
					want = true
				}
			} else if _, parted := f.parting[at]; parted {
				delete(f.parting, at)
				a.TL.TakeCalls(at)
			}
		}
		// A permit can veto the election, never override it. This must
		// follow the setup grace period and precede any phone or lease work.
		if f.permit != nil && !f.permit.active.Load() {
			want = false
		}
		if waiting || !f.away.IsZero() && heldBy(others) {
			want = false // another node has it, or may have: it stays there, whoever ranks higher
		}
		if turn := time.Duration(1+ahead)*f.heartbeat/2 - now.Sub(f.regained); want && !held && len(others) > 0 && turn > 0 {
			// What lets this node take it again may have let another one do so at
			// the same moment: a third node that is back, and gives a majority
			// to two that cannot hear each other, or the end of this one's own
			// pause. They take turns, the best first, and hear who has it.
			want = false
			time.AfterFunc(turn, f.poke)
		}
		if want && !held && short {
			want = false // until the others have answered again
		}
		if want && rival && slices.ContainsFunc(group, func(x failover.Address) bool { return !f.usable(x) }) {
			// It would be here for nobody, and the others stand back for it.
			if mine.Held {
				a.dropFloating(addr)
			}
			a.withdrawFloating(addr, errors.New("the interface has no carrier"))
			changed = true
			continue
		}
		if want && mine.Held {
			for _, x := range group {
				if len(group) > 1 && !short && !f.pairedLoan(&x) {
					f.poke()
					break
				}
				if err := a.keepFloating(x, others, renew); err != nil {
					// One lease was lost. Return the surviving address as well.
					for _, y := range group {
						if y.Prefix != x.Prefix {
							a.releaseFloating(y)
						}
					}
					a.letGoFloating(addr, fmt.Sprintf("%s went from %s and could not be put back (%v)", x.Prefix, x.Interface, err), false)
					if rival {
						a.withdrawFloating(addr, err)
					}
					changed = true
					break
				}
			}
			continue
		}
		if want == mine.Held {
			continue
		}
		if want {
			var phones int
			since := max(now.UnixNano(), after+1)
			if a.edgeAt(ip) {
				if r := f.restart; r != nil {
					f.mu.Lock()
					r.take()
					f.mu.Unlock()
				}
				since, phones = a.P.TakePhones(after) // before the first of them can be heard
			}
			notices, err := f.acquireGroup(group)
			if err != nil {
				if a.edgeAt(ip) {
					a.P.AbortTakePhones()
					if r := f.restart; r != nil {
						f.mu.Lock()
						r.unsafe = true // a partial lease may have escaped rollback
						r.leave(false)
						f.mu.Unlock()
					}
				}
				a.Log.Error("floating address not taken", "address", addr.Prefix, "interface", addr.Interface, "err", err)
				if rival {
					a.withdrawFloating(addr, err)
				}
				changed = true
				continue
			}
			for _, x := range group {
				f.loan[x.Prefix.Addr()] = now.Add(x.Keep + time.Second)
			}
			behind := 0 // the others go by what this node has from now on
			if a.edgeAt(ip) && a.P.PhonesUntold() {
				behind = failover.LacksMany
			}
			f.mu.Lock()
			if c := f.copies[ip]; c != nil {
				c.behind, c.asks = behind, false
			}
			if f.predecessor == nil {
				f.predecessor = make(map[netip.Addr]failedHolder)
			}
			for _, x := range group {
				at := x.Prefix.Addr()
				f.held[at], f.since[at] = true, since
				f.predecessor[at] = witnessHolder(at, members, total, alive)
				f.contested[at] = false
				delete(f.lost, at)
			}
			f.mu.Unlock()
			a.placeListeners()
			for i, x := range group {
				a.announcedFloating(x, notices[i])
			}
			if a.carrierReleases == nil {
				a.trunksMoved()
			}
			changed = true
			var keys []string
			if r := a.relay.Load(); r != nil {
				keys = r.Activate(ip)
				if len(group) == 2 {
					keys = append(keys, r.Activate(group[1].Prefix.Addr())...)
				}
				a.goOnRecording(r, keys)
			}
			// Resume trunk calls only after their media is active.
			if a.carrierReleases != nil {
				a.trunksMoved()
			}
			msg := fmt.Sprintf("This node took floating address %s on %s, carrying on %d calls' media", addr.Prefix, addr.Interface, len(keys))
			with := []any{"address", addr.Prefix, "interface", addr.Interface, "calls", len(keys)}
			if a.edgeAt(ip) {
				a.P.ServePhones()
				safe.Go(a.Log, "calls' audio taken over", func() { a.P.MediaCame(keys) })
				msg, with = msg+fmt.Sprintf(" and serving %d phones", phones), append(with, "phones", phones)
				// What a node that stands by as well has heard and this one has not.
				safe.Go(a.Log, "phones known elsewhere", a.Cluster.Sync)
			}
			if len(group) == 2 {
				mate := group[1].Prefix
				with = append(with, "together", mate)
				msg += fmt.Sprintf(" together with %s", mate)
			}
			a.Log.Info("floating address taken", with...)
			a.Env.Emit("cluster.floating", "cluster", ip.String(), msg, nil)
		} else {
			if heldBy(others) {
				f.yielded(ip)
			}
			a.dropFloating(addr)
			changed = true
		}
	}
	if !waiting {
		f.away = time.Time{}
	}
	if f.overdue(time.Now()) {
		f.poke() // it has taken too long: the next one asks who has them
	}
	return changed || wasAway != !f.away.IsZero()
}

// parting is what a node does for the calls that are being set up at an address
// before it gives the address to a preferred node: since when it has waited for
// them, when it left new ones to that node, when it had those end that were left,
// and whether it still waits for their far ends to confirm that. over is since when
// there are none any more, and busy when their legs were last seen to let go of what
// they held. It is kept until the address has gone.
type parting struct {
	since, closed, ended, over, busy time.Time
	dropped                          bool
}

// setupWait is how long an address stays for calls that are being set up there.
var setupWait = 30 * time.Second

const movingReason = `SIP;cause=503;text="The address moves to another server"`

// unforced are the claims without the wish to take the address from a node that
// is alive.
func unforced(others []failover.NodeClaim) []failover.NodeClaim {
	out := slices.Clone(others)
	for i := range out {
		out[i].Preempt = false
	}
	return out
}

// partsLater reports whether this node keeps an address for now that it is to
// give up for one reason only: a node is there again that is preferred for it.
// Nothing has failed, and that node waits until the address is free. Of the calls
// that are being set up at the address it would know nothing: this node waits for
// their answers, but not for longer than setupWait. Those that are left then are
// ended while it can still tell the parties. Where calls come all the time, some
// would come in just that moment: from shortly before they are left to the next
// holder, so that one which is answered at once is not ended.
func (a *App) partsLater(ip netip.Addr, now time.Time) bool {
	if a.TL == nil {
		return false
	}
	calls := a.TL.SettingUp(ip)
	p, begun := a.float.parting[ip]
	if !p.over.IsZero() && p.ended.IsZero() && calls != (txn.Setups{}) {
		p, begun = parting{}, false // an emergency call has come: it is waited for too
		a.TL.TakeCalls(ip)
	}
	stays := true
	switch {
	case calls == txn.Setups{}, p.dropped:
		if p.over.IsZero() {
			p.over = now
			if lately, _ := a.TL.InviteActivity(); lately > 0 {
				p.busy = now // else nobody has called for a while
			}
			a.TL.TakeNoCalls(ip)
		}
		if a.TL.Handling() && now.Sub(p.over) < legsLetGo {
			p.busy = now
		}
		if stays = now.Sub(p.busy) < mediaTold; stays {
			time.AfterFunc(mediaTold/2, a.float.poke)
		}
	case !begun:
		p.since = now
		a.Log.Info("another node waits for a floating address: it gets it when the calls that are being set up there are answered",
			"address", ip, "calls", calls.Calls+calls.Emergency, "at_most", setupWait.String())
	case p.closed.IsZero() && now.Sub(p.since) >= setupWait:
		p.closed = now
		a.TL.TakeNoCalls(ip)
		time.AfterFunc(setupsEnd, a.float.poke)
	case p.ended.IsZero() && !p.closed.IsZero() && now.Sub(p.closed) >= setupsEnd:
		p.ended = now
		a.Log.Info("calls that are still being set up at a floating address end, as another node waits for it", "address", ip, "calls", calls.Calls)
		a.TL.EndSetups(ip, movingReason)
	case !p.ended.IsZero() && now.Sub(p.ended) >= setupsEnd:
		p.dropped = true
		a.TL.DropSetups(ip)
	}
	a.float.parting[ip] = p
	return stays
}

// lastAnswer is when the heartbeat went out that a majority, this node, self,
// among them, has answered: none of them can take it for dead before
// dead_after from then. Without a majority it is now.
func lastAnswer(self string, members []cluster.Member, now time.Time) time.Time {
	total := 0
	var at []time.Time
	for _, m := range members {
		if m.State != "left" {
			total++
		}
		if !m.Self && answers(self, m) {
			at = append(at, m.Confirmed)
		}
	}
	n := total / 2 // with this node more than half
	if n == 0 || n > len(at) {
		return now
	}
	slices.SortFunc(at, func(x, y time.Time) int { return y.Compare(x) })
	return at[n-1]
}

// answers reports whether a member counts for keeping an address: it has
// confirmed that it hears this node, self (cluster.Member.Quiet, HearsNode),
// so lately that it cannot have given it up yet. Its connection may have
// closed since (Leased).
func answers(self string, m cluster.Member) bool {
	return m.HearsNode(self) && (m.State == "alive" && !m.Quiet || m.State == "dead" && m.Leased)
}

// yielded notes that another node may have the address that this one has just had
// on its interface (failover.Claim.Gave).
func (f *floating) yielded(ip netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gave[ip] = max(time.Now().UnixNano(), f.gave[ip]+1)
}

// unheard reports whether some member that may be there has not answered a
// heartbeat that went out since then. One that answered an earlier one may have
// taken an address afterwards, and may not be able to say so.
func unheard(self string, members []cluster.Member, since time.Time) bool {
	return slices.ContainsFunc(members, func(m cluster.Member) bool {
		return !m.Self && standing(m) && !(answers(self, m) && m.Confirmed.After(since))
	})
}

// heldBy reports whether another node holds the address.
func heldBy(others []failover.NodeClaim) bool {
	return slices.ContainsFunc(others, func(o failover.NodeClaim) bool { return o.Alive && o.Held })
}

// overdue reports whether so long has passed since the last election here,
// this process frozen or starved, that another node may have taken over.
func (f *floating) overdue(now time.Time) bool { return !f.until.IsZero() && now.After(f.until) }

// standing reports whether a member's claims stand: it is alive, or this
// node has lost it, or never reached it, while others hear it, or while nothing
// says that it has stopped (cluster.Member.HeardBy, Unsure). An address taken
// over from a node that goes on would have two holders.
func standing(m cluster.Member) bool {
	return m.State == "alive" || (m.State == "dead" || m.State == "joining") && (len(m.HeardBy) > 0 || m.Unsure)
}

// keepFloating looks after an address this node keeps holding. When
// another live node claims it too (both took it while they could not see
// each other), that node gives way; the network may have learnt that
// node's hardware address for it meanwhile, so the address is announced
// again whenever what the others claim has changed. It is announced
// again every floatRefresh besides, and sooner after an announcement
// failed. With renew its interface is told to keep it for another while. One
// that is gone from there, because something removed it or because this
// process came late, is put back at once, and once a second if that goes on.
// When it cannot be put back, it reports the error so the election can
// retire the entire group.
func (a *App) keepFloating(addr failover.Address, others []failover.NodeClaim, renew bool) error {
	f := a.float
	ip := addr.Prefix.Addr()
	contested := heldBy(others)
	gone := renew && !a.renewFloating(addr)
	if gone && f.overdue(time.Now()) {
		return nil // stopped just now: the next election asks who has it
	}
	f.mu.Lock()
	was := f.contested[ip]
	f.contested[ip] = contested
	if contested {
		delete(f.predecessor, ip)
	}
	next := f.announced[ip].Add(floatRefresh)
	if f.annFails[ip] > 0 {
		next = f.retryAt[ip]
	}
	due := !time.Now().Before(next)
	// A paired edge cannot keep serving only one family while waiting
	// for the next periodic announcement. Repair or give up both now.
	if !a.edgeAt(ip) || !a.edge.other.IsValid() {
		gone = gone && time.Since(f.announced[ip]) >= time.Second
	}
	f.mu.Unlock()
	if contested && !was {
		a.Log.Warn("floating address held by another node too: that node gives way to this one", "address", addr.Prefix)
	}
	if contested == was && !due && !gone {
		return nil
	}
	err := f.refresh(addr)
	if errors.Is(err, failover.ErrLate) {
		return nil // as above
	}
	if err == nil || errors.Is(err, failover.ErrNotAnnounced) {
		if gone {
			f.loan[ip] = time.Now().Add(addr.Keep + time.Second)
			a.Log.Warn("floating address was gone from its interface: put back", "address", addr.Prefix, "interface", addr.Interface)
			a.Env.Emit("cluster.floating", "cluster", ip.String(),
				fmt.Sprintf("Floating address %s was gone from %s and has been put back", addr.Prefix, addr.Interface), nil)
		}
		a.announcedFloating(addr, err)
		return nil
	}
	// Not put back on the interface: kept while it is still there (or
	// that cannot be told), and tried again.
	if ok, perr := f.present(addr); ok || perr != nil && !gone {
		a.announcedFloating(addr, err)
		return nil
	}
	a.Log.Error("floating address gone from its interface and not put back: given up, so that the election can move it",
		"address", addr.Prefix, "interface", addr.Interface, "err", err)
	return err
}

// renewFloating tells the interface to keep an address held here for another
// while (failover.Address.Keep), and reports false when it has lost it: it
// says so, or it could not be told for longer than it keeps an address.
func (a *App) renewFloating(addr failover.Address) bool {
	f := a.float
	ip := addr.Prefix.Addr()
	err := f.renew(addr)
	if err == nil {
		f.loan[ip] = time.Now().Add(addr.Keep + time.Second) // the kernel can be a second late
		return true
	}
	a.Log.Debug("floating address not renewed", "address", addr.Prefix, "interface", addr.Interface, "err", err)
	return !errors.Is(err, failover.ErrGone) && time.Now().Before(f.loan[ip])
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
	a.releaseGroup(addr, false)
}

// Only the explicit shutdown sweep, after the election loop has stopped,
// may certify a departure. An ordinary loss racing Close is not a clean stop.
func (a *App) releaseGroup(addr failover.Address, clean bool) {
	for _, x := range a.float.pair.group(addr) {
		if !a.releaseFloating(x) {
			clean = false
		}
	}
	a.letGoFloating(addr, "", clean)
}

func (a *App) releaseFloating(addr failover.Address) bool {
	if err := a.float.release(addr); err != nil {
		a.Log.Error("floating address not released", "address", addr.Prefix, "err", err)
		return false
	}
	return true
}

// lastCopies publishes the protected sessions on an address this node gives
// up once more, while they are still its own, for the next holder to go on
// from where they really are. The next holder waits for this node's word:
// what takes longer than lastCopiesWait goes on from the periodic copies.
func (a *App) lastCopies(ip netip.Addr) {
	cl, r := a.Cluster, a.relay.Load()
	if cl == nil || r == nil {
		return
	}
	for start, keys := time.Now(), r.FloatingSessions(ip); len(keys) > 0 && time.Since(start) < lastCopiesWait; keys = keys[1:] {
		if it, ok := cl.Get(NSMedia, keys[0]); ok && !it.Del {
			a.publishMedia(cl, r, keys[0], true)
		}
	}
	// Which sessions have ended at the last moment, too: the word that the address
	// is free would overtake it.
	cl.Flush(NSMedia, lastCopiesWait)
}

const lastCopiesWait = 50 * time.Millisecond

// letGoFloating marks an address no longer held by this node (released,
// or gone from its interface), saying why when given.
func (a *App) letGoFloating(addr failover.Address, why string, clean bool) {
	f := a.float
	ip := addr.Prefix.Addr()
	group := f.pair.group(addr)
	if f.away.IsZero() { // else the next holder may have gone on with them long since
		for _, x := range group {
			a.lastCopies(x.Prefix.Addr())
		}
	}
	f.mu.Lock()
	if r := f.restart; r != nil && ip == r.edge.at {
		r.leave(clean && f.away.IsZero() && !f.contested[ip] && !f.overdue(time.Now()))
	}
	for _, x := range group {
		at := x.Prefix.Addr()
		f.held[at] = false
		delete(f.predecessor, at)
		delete(f.contested, at)
		delete(f.annFails, at)
		delete(f.retryAt, at)
	}
	f.mu.Unlock()
	a.placeListeners()
	a.trunksMoved()
	if a.edgeAt(ip) {
		select {
		case <-f.stop:
			a.P.LeavePhones(true)
		default:
			a.P.LeavePhones(false)
		}
	}
	if r := a.relay.Load(); r != nil {
		for _, x := range group {
			r.Standby(x.Prefix.Addr())
		}
	}
	if cl := a.Cluster; cl != nil && a.edgeAt(ip) && f.away.IsZero() {
		cl.Flush(NSMedia, lastCopiesWait) // all that was said here goes before the word that the address is free
	}
	for _, x := range group {
		a.Log.Info("floating address given up", "address", x.Prefix, "interface", x.Interface)
	}
	msg := fmt.Sprintf("This node gave up floating address %s", addr.Prefix)
	if len(group) == 2 {
		msg += fmt.Sprintf(" together with %s", group[1].Prefix)
	}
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
	if f.permit != nil {
		defer f.permit.close()
	}
	if now := time.Now(); f.overdue(now) {
		f.away = now // told to stop while it was frozen
		if f.restart != nil {
			f.mu.Lock()
			f.restart.unsafe = true
			f.mu.Unlock()
		}
	}
	for _, addr := range f.addrs {
		if addr.Prefix.Addr() != f.pair.companion.Prefix.Addr() && f.holds(addr.Prefix.Addr()) {
			a.releaseGroup(addr, true)
		}
	}
	if a.Cluster != nil {
		f.publish(a.Cluster)
	}
}
