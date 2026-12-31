package txn

import (
	"errors"
	"hash/maphash"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Limits apply to ordinary work. Use separate budgets for retained state
// (including completed UDP transactions) and for running request handlers.
// Co-located forwarding, dialog signalling, and emergency calls can each
// borrow from an independent reserve once the normal budget is exhausted.
type Limits struct {
	Handlers, Server, Client int64
	EmergencyNumbers         []string
	Callback                 func(string) bool
	// PerSourceHandlers and PerSourceServer are the most handler and
	// server slots one sender may hold at once, so that one sender cannot
	// take a budget from everyone else; of those, it may borrow from a
	// reserve only the part the reserve is of the budget (an eighth, a
	// thirty-second for emergency calls), so that requests that only look
	// like dialog requests or emergency calls cannot drain it. A sender is
	// an IPv4 address or an IPv6 prefix of IPv6Prefix bits (64 when 0). 0
	// is a sixteenth of the budget, at least 64 handlers and 1024 server
	// transactions; negative is no limit. Requests built or handed over in
	// this process, and those from loopback addresses or Exempt networks
	// (the network's own nodes, trunks: each carries many users), are not
	// counted.
	PerSourceHandlers, PerSourceServer int64
	IPv6Prefix                         int
	Exempt                             []netip.Prefix
	RetryAfterMaxSeconds               int
	// EdgeReserve confirms a protected registration refresh or a known
	// dialog release. Only called on exhausted incoming budgets. Must be
	// nonblocking, safe under contention and independent of wire priority.
	EdgeReserve func(*sip.Message) bool
}

var ErrCapacity = errors.New("transaction capacity exhausted")
var ErrDuplicate = errors.New("client transaction already present")

const (
	ordinary = iota
	local
	dialog
	emergency
	renewal
	teardown
	classes
)

// bucket counts the slots of a class in use. A slot held by a sender with
// a share is a bucket of its own, which gives back the class's slot (of)
// and the sender's (src) when released.
type bucket struct {
	used  atomic.Int64
	of    *bucket
	src   *share
	class int
	_     [32]byte
}
type budget struct {
	live    [classes]bucket
	refused [classes]atomic.Uint64
	// The slots each sender holds, and the requests refused because their
	// sender held its share.
	senders senders
	crowded atomic.Uint64
}
type admission struct {
	limits                   atomic.Pointer[Limits]
	server, client, handlers budget
}

// SetLimits keeps accounting intact across reload. Reducing the limits
// does not abort work already admitted. The classifier must not block.
func (l *Layer) SetLimits(v Limits) {
	if v.Handlers <= 0 {
		v.Handlers = 8192
	}
	if v.Server <= 0 {
		v.Server = 131072
	}
	if v.Client <= 0 {
		v.Client = 131072
	}
	if len(v.EmergencyNumbers) == 0 {
		v.EmergencyNumbers = []string{"999", "112", "911"}
	}
	v.EmergencyNumbers = append([]string(nil), v.EmergencyNumbers...)
	if v.PerSourceHandlers == 0 {
		v.PerSourceHandlers = max(v.Handlers/16, 64)
	}
	if v.PerSourceServer == 0 {
		v.PerSourceServer = max(v.Server/16, 1024)
	}
	if v.IPv6Prefix <= 0 || v.IPv6Prefix > 128 {
		v.IPv6Prefix = 64
	}
	v.Exempt = append([]netip.Prefix(nil), v.Exempt...)
	v.RetryAfterMaxSeconds = min(max(v.RetryAfterMaxSeconds, 0), 300)
	l.gate.limits.Store(&v)
}

// Keep the same advice for retransmissions without retaining a rejected
// transaction. Use a separate seed from the transaction table's shards.
var retrySeed = maphash.MakeSeed()

func (a *Limits) retryAfter(m *sip.Message, key string) int {
	n := a.RetryAfterMaxSeconds
	if n <= 0 || m.Recv == nil || a.reserve(m, m.Recv.Loopback) != ordinary {
		return 0
	}
	return 1 + int(maphash.String(retrySeed, key)%uint64(n))
}

// sender returns what a request's sender is counted as, and false when it
// is not counted (see Limits.PerSourceServer).
func (a *Limits) sender(m *sip.Message) (netip.Addr, bool) {
	if m.Recv == nil || m.Recv.Loopback {
		return netip.Addr{}, false
	}
	ip := m.Recv.Src.Addr().Unmap()
	if !ip.IsValid() || ip.IsLoopback() {
		return netip.Addr{}, false
	}
	for _, p := range a.Exempt {
		if p.Contains(ip) {
			return netip.Addr{}, false
		}
	}
	// A host with an IPv6 prefix (a handset on the IMS APN has a /64) can
	// send from any address in it.
	if ip.Is6() {
		if p, err := ip.Prefix(a.IPv6Prefix); err == nil {
			return p.Addr(), true
		}
	}
	return ip, true
}
func (a *Limits) reserve(m *sip.Message, loop bool) int {
	switch m.Method {
	case sip.MethodCancel, sip.MethodBye, sip.MethodPrack, sip.MethodAck:
		return dialog
	case sip.MethodInvite:
		if m.EmergencyRoute {
			return emergency
		}
		u, err := sip.ParseURI(m.RequestURI)
		if err == nil {
			if u.Scheme == "urn" && (strings.EqualFold(u.Opaque, "service:sos") || strings.HasPrefix(strings.ToLower(u.Opaque), "service:sos.")) {
				return emergency
			}
			n := strings.TrimPrefix(u.Number(), "+")
			if n != "" {
				for _, v := range a.EmergencyNumbers {
					if n == v {
						return emergency
					}
				}
				if a.Callback != nil && a.Callback(n) {
					return emergency
				}
			}
		}
	}
	if m.ToTag() != "" && m.Method != sip.MethodRegister {
		return dialog
	}
	if loop {
		return local
	}
	return ordinary
}

func capacity(limit int64, class int) int64 {
	switch class {
	case local, dialog:
		return (limit + 7) / 8
	case renewal:
		return (limit + 15) / 16
	case emergency, teardown:
		return (limit + 31) / 32
	}
	return limit
}
func (b *bucket) try(limit int64) bool {
	for {
		n := b.used.Load()
		if n >= limit {
			return false
		}
		if b.used.CompareAndSwap(n, n+1) {
			return true
		}
	}
}
func (b *bucket) release() {
	if b.of == nil {
		b.used.Add(-1)
		return
	}
	b.of.used.Add(-1)
	b.src.release(b.class)
}

func (b *budget) acquire(a *Limits, size int64, m *sip.Message, loop bool) *bucket {
	if class := b.take(a, size, m, loop, false); class >= 0 {
		return &b.live[class]
	}
	return nil
}

// take takes a slot for a request and returns its class, or -1 when the
// budget and the request's reserve are both used up.
func (b *budget) take(a *Limits, size int64, m *sip.Message, loop, incoming bool) int {
	if b.live[ordinary].try(size) {
		return ordinary
	}
	class := a.reserve(m, loop)
	if class != ordinary && b.live[class].try(capacity(size, class)) {
		return class
	}
	// A handset release may use this last reserve only after the ordinary
	// and dialog budgets are both busy. Neither class changes peer advice,
	// client-side limits, or the treatment of co-located work.
	if incoming && !loop && m.Recv != nil && a.EdgeReserve != nil &&
		(m.Method == sip.MethodRegister || m.Method == sip.MethodBye) && a.EdgeReserve(m) {
		class = renewal
		if m.Method == sip.MethodBye {
			class = teardown
		}
		if b.live[class].try(capacity(size, class)) {
			return class
		}
	}
	b.refused[class].Add(1)
	return -1
}

// acquireShare is acquire for a request whose sender may hold at most per
// slots of the budget (any number when per is negative).
func (b *budget) acquireShare(a *Limits, size, per int64, m *sip.Message, loop bool) *bucket {
	class := b.take(a, size, m, loop, true)
	if class < 0 {
		return nil
	}
	key, counted := a.sender(m)
	if !counted || per < 0 {
		return &b.live[class]
	}
	src := b.senders.take(key, class, per)
	if src == nil {
		b.live[class].release()
		b.crowded.Add(1)
		return nil
	}
	return &bucket{of: &b.live[class], src: src, class: class}
}

// senders counts the slots of a budget each sender holds.
type senders struct {
	shards [64]senderShard
}

type senderShard struct {
	mu sync.Mutex
	m  map[netip.Addr]*share
	_  [48]byte
}

// share is what one sender holds of a budget, in all and by class.
type share struct {
	key   netip.Addr
	shard *senderShard
	held  int64
	class [classes]int64
}

// senderSeed spreads senders over the shards: the low bits of every IPv6
// prefix are zero.
var senderSeed = maphash.MakeSeed()

// take counts a slot of a class for a sender, unless it holds per slots
// already, or the reserve's share of per in that reserve class.
func (s *senders) take(key netip.Addr, class int, per int64) *share {
	a := key.As16()
	sh := &s.shards[maphash.Bytes(senderSeed, a[:])%uint64(len(s.shards))]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	p := sh.m[key]
	if p != nil && (p.held >= per || class != ordinary && p.class[class] >= capacity(per, class)) {
		return nil
	}
	if p == nil {
		if sh.m == nil {
			sh.m = map[netip.Addr]*share{}
		}
		p = &share{key: key, shard: sh}
		sh.m[key] = p
	}
	p.held++
	p.class[class]++
	return p
}

func (p *share) release(class int) {
	sh := p.shard
	sh.mu.Lock()
	p.held--
	p.class[class]--
	if p.held == 0 {
		delete(sh.m, p.key)
	}
	sh.mu.Unlock()
}

// count is how many senders hold slots.
func (s *senders) count() int64 {
	var n int64
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		n += int64(len(sh.m))
		sh.mu.Unlock()
	}
	return n
}

// Usage is one aggregate resource gauge and rejection counter, never
// labelled by an address, identity, method or user-supplied field. Class
// "sender" is the share of one sender: Used is how many senders hold
// slots, Max how many one may hold, Refused how many requests were
// refused because their sender held that many.
type Usage struct {
	Resource, Class string
	Used, Max       int64
	Refused         uint64
}

// Handling reports work admitted to the SIP handlers, including queued
// work. Completed transactions retained for retransmissions do not count.
func (l *Layer) Handling() bool {
	for i := range l.gate.handlers.live {
		if l.gate.handlers.live[i].used.Load() > 0 {
			return true
		}
	}
	return false
}

func (l *Layer) Usage() []Usage {
	a := l.gate.limits.Load()
	out := make([]Usage, 0, 3*classes+2)
	add := func(k string, b *budget, limit int64) {
		for i, name := range [...]string{"ordinary", "local", "dialog", "emergency", "renewal", "teardown"} {
			u := Usage{k, name, b.live[i].used.Load(), capacity(limit, i), b.refused[i].Load()}
			if i >= renewal && (a.EdgeReserve == nil || b == &l.gate.client) {
				if u.Used == 0 && u.Refused == 0 {
					continue
				}
				u.Max = 0 // drained on disable, keep any outstanding counts
			}
			out = append(out, u)
		}
	}
	add("handlers", &l.gate.handlers, a.Handlers)
	add("server", &l.gate.server, a.Server)
	add("client", &l.gate.client, a.Client)
	for _, x := range []struct {
		k   string
		b   *budget
		per int64
	}{{"handlers", &l.gate.handlers, a.PerSourceHandlers}, {"server", &l.gate.server, a.PerSourceServer}} {
		out = append(out, Usage{x.k, "sender", x.b.senders.count(), max(x.per, 0), x.b.crowded.Load()})
	}
	return out
}

func (l *Layer) acceptServer(key string, m *sip.Message) (*ServerTx, bool) {
	return l.srv.getOrPut(key, func() *ServerTx {
		a := l.gate.limits.Load()
		loop := m.Recv != nil && m.Recv.Loopback
		slot := l.gate.server.acquireShare(a, a.Server, a.PerSourceServer, m, loop)
		if slot == nil {
			return nil
		}
		var work *bucket
		if m.Method != sip.MethodCancel {
			work = l.gate.handlers.acquireShare(a, a.Handlers, a.PerSourceHandlers, m, loop)
			if work == nil {
				slot.release()
				return nil
			}
		}
		// getOrPut runs this only on first receipt. Count before checking
		// the gate, so a concurrent drain always sees admitted setups.
		if m.Method == sip.MethodInvite {
			l.invites.Add(1)
			if l.draining.Load() && a.reserve(m, loop) == ordinary && (l.StillTakes == nil || m.Recv == nil || !l.StillTakes(m)) {
				l.invites.Add(-1)
				l.drainRefused.Add(1)
				work.release()
				slot.release()
				return nil
			}
		}
		st := l.newServerTx(key, m)
		st.slot, st.work = slot, work
		return st
	})
}
func (ct *ClientTx) remove() {
	if ct.l.cli.del(ct.key, ct) {
		if ct.invite {
			ct.l.invites.Add(-1)
		}
		ct.slot.release()
	}
}

// SetCallDrain blocks fresh ordinary INVITEs on the wire. Requests
// already forwarded internally and existing transactions can finish, and
// what no other node can take yet gets in (StillTakes).
// Kept separate from admission limits so reloads never end a drain.
func (l *Layer) SetCallDrain(on bool) { l.draining.Store(on) }

func (l *Layer) CallDraining() bool { return l.draining.Load() }

// InviteActivity includes client and server transactions until their
// retransmission windows expire. Refusals count request attempts.
func (l *Layer) InviteActivity() (retained int64, refused uint64) {
	return l.invites.Load(), l.drainRefused.Load()
}
