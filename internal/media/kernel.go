package media

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ebpf"
)

// In-kernel forwarding: a stream whose packets the relay only passes on
// (no transcoding, SRTP, WebRTC, recording or audio the relay plays) is
// handed to the eBPF program once both parties' addresses are latched and
// both are reached through interfaces the program is attached to
// (Ethernet, or a tun device or IP tunnel such as a packet core's
// ogstun), in IPv4 or IPv6, and between the two (a handset on IPv6, a
// carrier on IPv4). The kernel then rewrites and sends its packets; the
// relay reads the program's counters for statistics and media timeouts.
// Any change that needs the relay to see the packets takes the stream
// back first.

type kernelPath struct {
	fw     *ebpf.Forwarder
	ifaces map[int]string // attached interfaces by index
	names  string
}

var (
	kernelMu  sync.Mutex
	kernelCur kernelAttachment
	routeTo   = routeIndex // tests replace it
)

// Publish the first attachment only after disabling the userspace-only
// shortcut. Once a stream could have rules or partners, even a nil path
// must run normal synchronisation to retire stale state after a detach.
// Ordinary packet forwarding still needs only the existing pointer load.
type kernelAttachment struct {
	path atomic.Pointer[kernelPath]
	ever atomic.Bool
}

func (a *kernelAttachment) Load() *kernelPath { return a.path.Load() }

func (a *kernelAttachment) Store(kp *kernelPath) {
	if kp != nil {
		a.ever.Store(true)
	}
	a.path.Store(kp)
}

// SetKernel attaches in-kernel forwarding to the named interfaces
// (Ethernet, tun devices, IP tunnels; none: off). Streams move to the new attachment as they
// change; a failure leaves forwarding in user space.
func SetKernel(ifaces []string) error {
	kernelMu.Lock()
	defer kernelMu.Unlock()
	names := append([]string(nil), ifaces...)
	sort.Strings(names)
	key := strings.Join(names, ",")
	old := kernelCur.Load()
	if old != nil && old.names == key {
		return nil
	}
	kernelCur.Store(nil)
	if old != nil {
		old.fw.Close()
	}
	if len(names) == 0 {
		return nil
	}
	fw, err := ebpf.New(names)
	if err != nil {
		return err
	}
	kp := &kernelPath{fw: fw, ifaces: map[int]string{}, names: key}
	for n, i := range fw.Interfaces() {
		kp.ifaces[i] = n
	}
	kernelCur.Store(kp)
	return nil
}

// KernelInterfaces lists the interfaces in-kernel forwarding is attached
// to ("" when off).
func KernelInterfaces() string {
	if kp := kernelCur.Load(); kp != nil {
		return kp.names
	}
	return ""
}

// kentry is one direction of one socket handed to the kernel.
type kentry struct {
	key   ebpf.Key
	rule  ebpf.Rule
	from  int         // the party whose packets these are (0 caller, 1 callee)
	extra []*rtpStats // the same packets as other anchorings of the call count them
	last  ebpf.Counters
}

// kernelState is a stream's entries (stream.kmu).
type kernelState struct {
	on       *kernelPath
	entries  []kentry
	partners []*stream // other anchorings of the call the entries go through
}

// localAddr is the address the party sends to for a leg.
func localAddr(l *leg, f Interface) netip.AddrPort {
	ap := l.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	a := ap.Addr().Unmap()
	if a.IsUnspecified() {
		a = f.Advertise
	}
	return netip.AddrPortFrom(a, ap.Port())
}

// legRef finds a leg of this relay by its local address: a call anchored
// twice by one node (the P-CSCF's and a trunk's anchoring) has its two
// anchorings talk to each other through such addresses.
type legRef struct {
	st         *stream
	side, sock int
}

// Check actual socket addresses, including wildcard advertisements,
// aliases and borrowed ports. Publish the exception before the entry.
func (r *Relay) indexLeg(ap netip.AddrPort, ref legRef) {
	if ap.Addr() != r.defaultBind {
		r.otherBind.Store(true)
	}
	r.legs.Store(ap, ref)
}

func (r *Relay) indexLegs(st *stream) {
	for side := 0; side < 2; side++ {
		for sock := 0; sock < 2; sock++ {
			r.indexLeg(localAddr(st.leg(side, sock), st.iface(side)), legRef{st, side, sock})
		}
	}
}

func (r *Relay) unindexLegs(st *stream) {
	for side := 0; side < 2; side++ {
		for sock := 0; sock < 2; sock++ {
			r.legs.Delete(localAddr(st.leg(side, sock), st.iface(side)))
		}
	}
}

func (r *Relay) legAt(ap netip.AddrPort) (legRef, bool) {
	if r == nil {
		return legRef{}, false
	}
	// A single-address relay cannot have either outside endpoint as
	// another anchoring. Always consult the live index for a possible
	// hit. Do not cache positive entries across port reuse.
	if ap.Addr() != r.defaultBind && r.defaultBind.IsValid() && !r.otherBind.Load() {
		return legRef{}, false
	}
	v, ok := r.legs.Load(ap)
	if !ok {
		return legRef{}, false
	}
	return v.(legRef), true
}

func (st *stream) iface(side int) Interface {
	if side == 0 {
		return st.sess.ifA
	}
	return st.sess.ifB
}

func (st *stream) statsFrom(side int) *rtpStats {
	if side == 0 {
		return &st.fromA
	}
	return &st.fromB
}

// passive reports whether the relay only passes the stream's packets on.
// A fax stream's UDPTL is checked for its framing, which the kernel does
// not do: it stays here. One that has ended passes nothing on.
func (st *stream) passive() bool {
	if st.udptl.Load() || st.over.Load() {
		return false
	}
	for i := 0; i < 2; i++ {
		if st.xc[i].Load() != nil || st.sec[i].Load() != nil || st.webLive[i].Load() != nil || st.gen[i].Load() != nil {
			return false
		}
	}
	return st.rec.Load() == nil
}

// latched is a leg's party as learnt from its packets.
func (l *leg) latched() (netip.AddrPort, bool) {
	p := l.peer.Load()
	if p == nil || !l.latch.Load() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port()), true
}

// hop is an anchoring a stream's packets pass through: its side facing
// the stream before.
type hop struct {
	st   *stream
	side int
}

// far follows a side of the stream to where its packets really go: its
// party, or, when the party is another anchoring of this relay that only
// passes packets on, that anchoring's far party. It returns the local
// address facing that party, the party, and the anchorings passed.
func (st *stream) far(side, sock int) (netip.AddrPort, netip.AddrPort, []hop, bool) {
	cur, s := st, side
	var via []hop
	for depth := 0; depth < 4; depth++ {
		l := cur.leg(s, sock)
		peer, ok := l.latched()
		if !ok {
			return netip.AddrPort{}, netip.AddrPort{}, nil, false
		}
		local := localAddr(l, cur.iface(s))
		ref, inner := cur.sess.relay.legAt(peer)
		if !inner {
			// Media may still go there (the policy can have changed
			// since the party was learnt).
			if _, ok := cur.sess.relay.destination(cur.iface(s), peer); !ok {
				return netip.AddrPort{}, netip.AddrPort{}, nil, false
			}
			return local, peer, via, true
		}
		// The other anchoring must be talking back to this leg, and pass
		// packets on too.
		back, ok := ref.st.leg(ref.side, sock).latched()
		if !ok || back != local || ref.st == cur || ref.sock != sock || !ref.st.passive() {
			return netip.AddrPort{}, netip.AddrPort{}, nil, false
		}
		via = append(via, hop{ref.st, ref.side})
		cur, s = ref.st, 1-ref.side
	}
	return netip.AddrPort{}, netip.AddrPort{}, nil, false
}

// usable says whether the kernel can address a party or a local leg.
func usable(aps ...netip.AddrPort) bool {
	for _, ap := range aps {
		x := ap.Addr()
		if !x.IsValid() || x.IsLoopback() || x.IsUnspecified() || x.IsLinkLocalUnicast() || x.Zone() != "" {
			return false
		}
	}
	return true
}

// kernelRules says what the kernel may forward for a stream now: for each
// side whose party is outside this relay, its packets go straight to the
// far party (through any other anchorings of the call on this node), as
// long as every anchoring on the way only passes packets on, and both
// parties are where media may go (destination), as the relay checks for
// what it sends itself. It also returns those other anchorings.
func (st *stream) kernelRules(kp *kernelPath) ([]kentry, []*stream) {
	if kp == nil || st.sess == nil || !st.passive() {
		return nil, nil
	}
	var out []kentry
	var partners []*stream
	for sock := 0; sock < 2; sock++ {
		var entries []kentry
		var via []*stream
		ok := true
		for x := 0; x < 2 && ok; x++ {
			l := st.leg(x, sock)
			peer, latched := l.latched()
			if !latched {
				ok = false
				break
			}
			if _, inner := st.sess.relay.legAt(peer); inner {
				continue // another anchoring of this relay forwards for this side
			}
			if _, good := st.sess.relay.destination(st.iface(x), peer); !good {
				ok = false // its party is no longer one media may go to
				break
			}
			local := localAddr(l, st.iface(x))
			exitLocal, exitPeer, hops, good := st.far(1-x, sock)
			if !good || !usable(local, peer, exitLocal, exitPeer) || local.Addr().Is4() != peer.Addr().Is4() || exitLocal.Addr().Is4() != exitPeer.Addr().Is4() {
				ok = false
				break
			}
			in, ein := routeTo(peer.Addr())
			outIdx, eout := routeTo(exitPeer.Addr())
			if ein != nil || eout != nil || kp.ifaces[in] == "" || kp.ifaces[outIdx] == "" {
				ok = false
				break
			}
			e := kentry{key: ebpf.Key{Dst: local, Src: peer}, rule: ebpf.Rule{Src: exitLocal, Dst: exitPeer, Ifindex: outIdx}, from: x}
			for _, h := range hops {
				e.extra = append(e.extra, h.st.statsFrom(h.side))
				via = append(via, h.st)
			}
			entries = append(entries, e)
		}
		if !ok || len(entries) == 0 {
			if sock == 0 {
				return nil, nil // RTP goes to the kernel first, or nothing does
			}
			continue // RTCP stays with the relay
		}
		out = append(out, entries...)
		partners = append(partners, via...)
	}
	return out, partners
}

// kernelSync hands the stream to the kernel, or takes it back, as its
// state now allows, and has the other anchorings of the call it goes
// through (or went through) look again.
func (st *stream) kernelSync() {
	// A false load precedes the first possible path publication. There
	// are no old rules to harvest, nor any adjacent rules to recompute.
	if kernelCur.ever.Load() {
		st.kernelSyncAt(true)
	}
}

func (st *stream) kernelSyncAt(propagate bool) {
	kp := kernelCur.Load()
	want, partners := st.kernelRules(kp)
	st.kmu.Lock()
	if st.over.Load() {
		want, partners = nil, nil // it has ended meanwhile
	}
	cur := st.kern
	same := cur.on == kp && len(cur.entries) == len(want)
	for i := 0; same && i < len(want); i++ {
		same = cur.entries[i].key == want[i].key && cur.entries[i].rule == want[i].rule
	}
	if !same {
		st.kernelHarvestLocked()
		if cur.on != nil && cur.on == kernelCur.Load() {
			for _, e := range cur.entries {
				cur.on.fw.Delete(e.key)
			}
		}
		st.kern = kernelState{}
		installed := len(want) > 0
		for i := range want {
			if err := kp.fw.Put(want[i].key, want[i].rule); err != nil {
				for _, e := range want[:i] {
					kp.fw.Delete(e.key)
				}
				installed = false
				break
			}
		}
		if installed {
			st.kern = kernelState{on: kp, entries: want, partners: partners}
		}
	}
	old := cur.partners
	st.kmu.Unlock()
	if propagate {
		for _, p := range uniqueStreams(slices.Concat(old, partners, st.neighbours()), st) {
			p.kernelSyncAt(false)
		}
	}
}

// neighbours are the anchorings of this relay the stream's legs talk to.
func (st *stream) neighbours() []*stream {
	if st.sess == nil {
		return nil
	}
	var out []*stream
	for side := 0; side < 2; side++ {
		for sock := 0; sock < 2; sock++ {
			if peer, ok := st.leg(side, sock).latched(); ok {
				if ref, inner := st.sess.relay.legAt(peer); inner {
					out = append(out, ref.st)
				}
			}
		}
	}
	return out
}

func uniqueStreams(list []*stream, not *stream) []*stream {
	var out []*stream
	for _, s := range list {
		if s != not && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// kernelClear takes the stream back for good (it is ending); the other
// anchorings it went through look again. What ends after it, such as a
// translation or an announcement, has the stream's rules looked at once more,
// and so may a packet that was on its way. They must not come back then:
// nobody would remove them, and the parties would go on hearing each other.
func (st *stream) kernelClear() {
	st.kmu.Lock()
	st.over.Store(true)
	st.kernelHarvestLocked()
	if st.kern.on != nil && st.kern.on == kernelCur.Load() {
		for _, e := range st.kern.entries {
			st.kern.on.fw.Delete(e.key)
		}
	}
	partners := st.kern.partners
	st.kern = kernelState{}
	st.kmu.Unlock()
	for _, p := range uniqueStreams(append(partners, st.neighbours()...), st) {
		p.kernelSyncAt(false)
	}
}

// kernelHarvest adds what the kernel forwarded since the last look to the
// stream's statistics.
func (st *stream) kernelHarvest() {
	st.kmu.Lock()
	defer st.kmu.Unlock()
	st.kernelHarvestLocked()
}

func (st *stream) kernelHarvestLocked() {
	k := &st.kern
	if k.on == nil || k.on != kernelCur.Load() {
		return
	}
	now := time.Now().UnixNano()
	for i := range k.entries {
		e := &k.entries[i]
		c, ok := k.on.fw.Counters(e.key)
		if ok {
			st.accountKernel(e, c, now)
		}
	}
}

// accountKernel updates one rule under kmu. Count at ingress only. Linked
// on-node anchors share a datagram but each still needs its own CDR updates.
func (st *stream) accountKernel(e *kentry, c ebpf.Counters, now int64) {
	if c.Packets < e.last.Packets || c.Bytes < e.last.Bytes {
		return
	}
	dp, db := c.Packets-e.last.Packets, c.Bytes-e.last.Bytes
	e.last = c
	if dp == 0 && db == 0 {
		return
	}
	traffic := st.leg(e.from, 0).traffic
	traffic.kernelPackets.Add(dp)
	traffic.kernelBytes.Add(db)
	update := func(stats *rtpStats) {
		if e.key.Dst.Port()%2 == 0 { // the RTP socket
			stats.packets.Add(dp)
			stats.bytes.Add(db)
			if dp != 0 {
				stats.offloaded.Store(true)
			}
		}
		if dp != 0 {
			stats.last.Store(now)
		}
	}
	update(st.statsFrom(e.from))
	for _, extra := range e.extra {
		update(extra)
	}
}

// inKernel reports whether the kernel forwards the stream.
func (st *stream) inKernel() bool {
	st.kmu.Lock()
	defer st.kmu.Unlock()
	return len(st.kern.entries) > 0
}

func (k kentry) String() string { return fmt.Sprintf("%v→%v", k.key, k.rule) }
