package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// A dual-stack edge has one phone table, one set of calls and one election.
// IPv4 is the election key regardless of listener or floating address order.
// Kernel leases, interface checks and announcement retries remain per address.
type edgePair struct {
	primary   netip.Addr
	companion failover.Address
}

func (p edgePair) group(addr failover.Address) []failover.Address {
	if p.primary.IsValid() && addr.Prefix.Addr() == p.primary {
		mate := p.companion
		mate.Keep, mate.Until = addr.Keep, addr.Until
		return []failover.Address{addr, mate}
	}
	return []failover.Address{addr}
}

// A claim is useful only when both halves of the same election arrived.
// In particular, two independent addresses held by an old node are not a
// pair. Witnesses relay the claims even when the node is no longer linked.
func pairedClaims(m cluster.Member, v4, v6 netip.Addr) (overlap, matched bool) {
	a, b := v4.String(), v6.String()
	var first, second failover.Claim
	for _, c := range m.Floating {
		switch c.Address {
		case a:
			if first.Address != "" {
				return true, false
			}
			first = c
		case b:
			if second.Address != "" {
				return true, false
			}
			second = c
		}
	}
	if first.Address == "" && second.Address == "" {
		return false, false
	}
	if first.Together != b || second.Together != a {
		return true, false
	}
	first.Address, first.Together = b, a
	return true, first == second
}

func (e *edgePhones) matches(m cluster.Member) bool {
	if !e.other.IsValid() {
		for _, c := range m.Floating {
			if c.Address == e.at.String() {
				return c.Together == ""
			}
		}
		return false
	}
	_, ok := pairedClaims(m, e.at, e.other)
	return ok
}

func (e *edgePhones) keepsPair(m cluster.Member) bool {
	return len(m.Wants) > 0 && m.WantsNS(e.phones.ns) && m.WantsNS(e.calls.ns) && m.WantsNS(NSMedia)
}

func (e *edgePhones) contains(ip netip.Addr) bool {
	return ip.IsValid() && (ip.Unmap() == e.at || ip.Unmap() == e.other)
}

func (e *edgePhones) label() string {
	if e.other.IsValid() {
		return e.at.String() + "+" + e.other.String()
	}
	return e.at.String()
}

// pairedLoan recalculates the lease from the election deadline immediately
// before each kernel operation. The other address may have taken a while.
// The short test profiles, like a single address, use the minimum loan.
func (f *floating) pairedLoan(addr *failover.Address) bool {
	left := time.Until(addr.Until)
	if left <= 0 || left < failover.ShortestLoan && f.deadAfter >= f.heartbeat+failover.ShortestLoan {
		return false
	}
	addr.Keep = failover.KeepFor(left)
	return true
}

// acquireGroup moves no listener or relay until every kernel operation
// succeeds. If an announcement alone failed, the address is present and
// keepFloating retries the announcement on its usual schedule.
func (f *floating) acquireGroup(group []failover.Address) (announcements [2]error, err error) {
	acquired := 0
	for i := range group {
		addr := &group[i]
		if len(group) > 1 && !f.pairedLoan(addr) {
			err = failover.ErrLate
			break
		}
		result := f.acquire(*addr)
		if result != nil && !errors.Is(result, failover.ErrNotAnnounced) {
			err = fmt.Errorf("taking %s: %w", addr.Prefix, result)
			break
		}
		acquired++
		announcements[i] = result
		if f.overdue(time.Now()) {
			err = failover.ErrLate
			break
		}
	}
	if err == nil && len(group) > 1 {
		// If the first lease expired or was removed while the second one was
		// installed, the address watcher could not see it as ours yet.
		if !f.pairedLoan(&group[0]) {
			err = failover.ErrLate
		} else if rerr := f.renew(group[0]); rerr != nil {
			err = fmt.Errorf("rechecking %s: %w", group[0].Prefix, rerr)
		} else if f.overdue(time.Now()) {
			err = failover.ErrLate
		}
	}
	if err != nil && acquired > 0 {
		// A partial acquisition may already have changed a neighbour cache.
		for i := acquired - 1; i >= 0; i-- {
			if rerr := f.release(group[i]); rerr != nil {
				err = errors.Join(err, rerr)
			}
		}
		f.yielded(group[0].Prefix.Addr())
	}
	return announcements, err
}

// restoreMediaItem is called with the media namespace locked. The startup
// scan uses WithCurrent, so an earlier failure cannot undo a later success.
func (a *App) restoreMediaItem(r *media.Relay, it cluster.Item) {
	f := a.float
	var snap media.Snapshot
	if it.Key == "" || json.Unmarshal(it.Data, &snap) != nil || snap.Key != it.Key || !f.candidate(snap.Addr) {
		return
	}
	kept := r != nil && a.keepCopy(r, snap)
	if snap.Addr == f.pair.primary || snap.Addr == f.pair.companion.Prefix.Addr() {
		f.pairedCopy(it, kept)
	}
}

func (f *floating) pairBlockedLocked(ip netip.Addr) bool {
	return f.pair.primary.IsValid() && ip == f.pair.primary && !f.held[ip] && (f.checkingPair || len(f.missedMedia) > 0)
}

// Keep the edge eligible for disaster recovery as a last resort. It must
// not request a voluntary handover from a healthy holder, even after the
// usual catch-up timeout. The two addresses share one progress record.
func (f *floating) pairedCopy(it cluster.Item, kept bool) {
	ip := f.pair.primary
	if !ip.IsValid() || !strings.HasPrefix(it.Key, "pcscf|") {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if kept {
		delete(f.missedMedia, it.Key)
		return
	}
	if f.missedMedia == nil {
		f.missedMedia = make(map[string]cluster.Item)
	}
	it.Data = nil
	f.missedMedia[it.Key] = it
	if c := f.copies[ip]; c != nil && !f.held[ip] {
		c.behind, c.asks, f.restate = failover.LacksMany, false, true
		f.poke()
	}
}

// Remote updates and deletions run the handler. Expiry and local writes
// do not. Forget those stale failures during the normal progress check.
func (f *floating) pairedMediaMissing(cl *cluster.Cluster) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	for key, it := range f.missedMedia {
		cur, ok := cl.Get(NSMedia, key)
		if !ok || cur.Del || cur.Expired(now) || cur.Newer(it) && cur.Node == cl.Name() {
			delete(f.missedMedia, key)
			continue
		}
		// A newer remote revision still needs its own restore result.
		return true
	}
	return f.checkingPair
}
