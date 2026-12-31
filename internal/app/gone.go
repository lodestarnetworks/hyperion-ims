package app

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// watchGone ends what waits for a node of the cluster once it is certain
// that the node has stopped (txn.PeerGone), and takes over what this node has
// carried along for it (servingLegs.membersChanged): not while others still
// hear it.
// It replaces cl.OnChange by one that also looks here.
func (a *App) watchGone(cl *cluster.Cluster) {
	if a.gone == nil {
		a.gone = make(chan struct{}, 1)
	}
	before := cl.OnChange
	cl.OnChange = func() {
		if before != nil {
			before()
		}
		a.lookGone()
	}
	safe.Go(a.Log, "failed cluster nodes", func() {
		seen := newGoneNodes()
		for {
			select {
			case <-cl.Done():
				return
			case <-a.gone:
				a.settleGone(cl.Members(), seen)
				if a.legs != nil {
					a.legs.membersChanged()
				}
			}
		}
	})
}

// lookGone has watchGone look again.
func (a *App) lookGone() {
	select {
	case a.gone <- struct{}{}:
	default:
	}
}

// goneNodes is what a node has seen of the others' ends.
type goneNodes struct {
	done map[string]time.Time // by node, the start of the process dealt with
	// letGo is when a node let go of a floating address, by "node address":
	// before it said goodbye, and before the next one took it. It is zero while
	// the node has the address.
	letGo map[string]time.Time
	// deaf is since when what came to an address may not have been dealt with,
	// as the node that had it has stopped (acksAgain).
	deaf map[netip.AddrPort]time.Time
}

func newGoneNodes() *goneNodes {
	return &goneNodes{done: map[string]time.Time{}, letGo: map[string]time.Time{}, deaf: map[netip.AddrPort]time.Time{}}
}

// note follows who has which floating address.
func (g *goneNodes) note(members []cluster.Member, now time.Time) {
	for _, m := range members {
		for _, c := range m.Floating {
			key := m.Name + " " + c.Address
			if at, had := g.letGo[key]; c.Held {
				g.letGo[key] = time.Time{}
			} else if had && at.IsZero() {
				g.letGo[key] = now
			}
		}
	}
}

// until is when a member that has stopped was last at one of its addresses:
// never (zero) at a floating one that it only stood by for.
func (g *goneNodes) until(m cluster.Member, ip netip.Addr) time.Time {
	at, had := g.letGo[m.Name+" "+ip.Unmap().String()]
	if !had && slices.ContainsFunc(m.Floating, func(c failover.Claim) bool { return !c.Held && c.Address == ip.Unmap().String() }) {
		return time.Time{}
	}
	if !at.IsZero() && at.Before(m.Lost) {
		return at
	}
	return m.Lost
}

// goneAddrs are the SIP addresses of members that have stopped, but for those
// that a member which goes on, this one among them, has as well.
func goneAddrs(members []cluster.Member) map[netip.AddrPort]bool {
	gone := map[netip.AddrPort]bool{}
	for _, up := range []bool{false, true} {
		for _, m := range members {
			if (m.Self || standing(m)) != up {
				continue
			}
			for _, ap := range sipAddrs(m) {
				if gone[ap] = !up; up {
					delete(gone, ap)
				}
			}
		}
	}
	return gone
}

// sipAddrs are the addresses at which a member's functions take SIP.
func sipAddrs(m cluster.Member) (out []netip.AddrPort) {
	for _, list := range m.SIP {
		for _, s := range list {
			_, hp, _ := strings.Cut(s, ":")
			if ap, err := netip.ParseAddrPort(hp); err == nil {
				out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			}
		}
	}
	return out
}

func (a *App) settleGone(members []cluster.Member, seen *goneNodes) {
	seen.note(members, time.Now())
	gone := goneAddrs(members)
	a.TL.SetGone(gone)
	for _, m := range members {
		// One not heard since this node started has nothing pending here.
		if m.Self || m.State != "dead" && m.State != "left" || standing(m) || m.Started.IsZero() || seen.done[m.Name].Equal(m.Started) {
			continue
		}
		seen.done[m.Name] = m.Started
		fate := a.fates(m, gone)
		for ap := range fate {
			if !seen.until(m, ap.Addr()).IsZero() {
				seen.deaf[ap] = deafSince(m)
			}
		}
		if requests, calls := a.TL.PeerGone(func(ap netip.AddrPort) (txn.Fate, time.Time) {
			return fate[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())], seen.until(m, ap.Addr())
		}); requests+calls > 0 {
			a.Log.Info("requests waiting for a failed node ended", "node", m.Name, "sent_to_it", requests, "calls_from_it", calls)
		}
	}
	a.acksAgain(members, gone, seen)
}

// ackMargin is for how long before it is known to have stopped a node may have
// taken no more ACKs: one that stops on purpose leaves requests to the others
// before it says goodbye (leaveCalls).
const ackMargin = 2 * time.Second

// deafSince is since when a member that has stopped may not have dealt with
// what came to it. One that fell silent is missed only later.
func deafSince(m cluster.Member) time.Time {
	if at := m.Lost.Add(-ackMargin); at.Before(m.Seen) {
		return at
	}
	return m.Seen
}

// acksAgain sends the ACKs again that have gone to nodes which had stopped
// (proxy.Engine.AcksAgain). One that is to pass a floating address which nobody
// has at the moment waits for the next holder. Those of emergency calls are left
// as they are.
func (a *App) acksAgain(members []cluster.Member, gone map[netip.AddrPort]bool, seen *goneNodes) {
	if len(seen.deaf) == 0 || a.Engine == nil {
		return
	}
	free := unheld(members)
	if n := a.Engine.AcksAgain(func(dst netip.AddrPort, at time.Time, m *sip.Message) bool {
		since, stopped := seen.deaf[dst]
		if !stopped || at.Before(since) || free[dst.Addr()] {
			return false
		}
		for _, r := range m.Values(sip.HdrRoute) {
			if hop, err := sip.ParseAddr(r); err == nil {
				if ip, ok := hop.URI.IP(); ok && free[ip.Unmap()] {
					return false
				}
			}
		}
		return !a.ofEmergency(m)
	}); n > 0 {
		a.Log.Info("ACKs that went to a failed node sent again", "count", n)
	}
	for ap := range seen.deaf {
		if !gone[ap] && !free[ap.Addr()] {
			delete(seen.deaf, ap) // another node answers there now
		}
	}
}

// ofEmergency reports whether a request belongs to an emergency call: by what its
// caller dialled, or by a leg that the call has here.
func (a *App) ofEmergency(m *sip.Message) bool {
	if to, err := m.ToAddr(); err == nil && a.TL.IsEmergency(&sip.Message{Method: sip.MethodInvite, RequestURI: to.URI.String()}) {
		return true
	}
	return a.Calls != nil && a.Calls.Emergency(m.CallID())
}

// unheld are the floating addresses, with true for those that no node which goes
// on has.
func unheld(members []cluster.Member) map[netip.Addr]bool {
	free := map[netip.Addr]bool{}
	for _, m := range members {
		for _, c := range m.Floating {
			ip, err := netip.ParseAddr(c.Address)
			if err != nil {
				continue
			}
			if _, known := free[ip]; c.Held && (m.Self || standing(m)) {
				free[ip] = false
			} else if !known {
				free[ip] = true
			}
		}
	}
	return free
}

// fates says what has become of the SIP addresses of a member that has stopped,
// of which gone are nobody's now. A floating one that another node stands by for
// is where that node answers, if not yet then in a moment.
func (a *App) fates(m cluster.Member, gone map[netip.AddrPort]bool) map[netip.AddrPort]txn.Fate {
	at := map[netip.AddrPort]txn.Fate{}
	for _, ap := range sipAddrs(m) {
		if at[ap] = txn.Moved; gone[ap] && (a.float == nil || !a.float.candidate(ap.Addr())) {
			at[ap] = txn.Gone
		}
	}
	return at
}
