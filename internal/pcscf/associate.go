package pcscf

import (
	"errors"
	"iter"
	"net/netip"
	"slices"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Phones registered with IPsec, for the node that takes the address over
// (handover.go).
//
// A node that stands by has the kernel ready for them: when it takes the address
// there is no time to tell the kernel of thousands of phones. That takes a while
// for each phone, too long for the connection that the records come by. So the
// record of a phone waits until the kernel has its associations, and nobody knows
// the phone here before that. It is never served without its protection: without
// an association the kernel would send to it in the clear, and take what anybody
// sends in its name.
//
// The numbers of an association's packets go on from node to node by turns
// (ipsec.SA.Turn). The holder says which turn is its own, and those that stand by
// have the next one ready. It also says which packets have come from the phone, so
// that the next node does not take them again from somebody who has recorded them.

// servesAssociation reports whether this node listens where the P-CSCF's end of an
// association is.
func (p *PCSCF) servesAssociation(sa *ipsec.SA) bool {
	c := p.Cfg().PCSCF.IPsec
	return c.Enabled && slices.ContainsFunc(c.Sides(), func(side config.IPsecAddress) bool {
		at, _ := netip.ParseAddr(side.Address)
		return (side.Address == "" || at.Unmap() == sa.PCSCF.Unmap()) && sa.PortPS == side.PortS &&
			(sa.PortPC == side.PortC || side.PortCAlt != 0 && sa.PortPC == side.PortCAlt)
	})
}

// samePorts reports whether two registrations have an association between the same
// ports. The kernel has room for the later one.
func samePorts(a, b *UE) bool {
	return slices.ContainsFunc(a.associations(), func(x *ipsec.SA) bool {
		return slices.ContainsFunc(b.associations(), func(y *ipsec.SA) bool {
			return x.UE == y.UE && x.PCSCF == y.PCSCF && (x.PortUC == y.PortUC && x.PortPS == y.PortPS || x.PortUS == y.PortUS && x.PortPC == y.PortPC)
		})
	})
}

// carryAssociations keeps those associations that a registration had already,
// with what a later record says of them, and returns those that it has no more.
func (u *UE) carryAssociations(was *UE) (unused []*ipsec.SA) {
	unused = was.associations()
	for _, at := range []**ipsec.SA{&u.RetiringSA, &u.SA, &u.NextSA} {
		if *at == nil {
			continue
		}
		if i := slices.IndexFunc(unused, (*at).Same); i >= 0 {
			had := unused[i]
			if had.Learn(*at); len(had.IK) == 0 {
				had.IK, had.CK = (*at).IK, (*at).CK
			}
			*at, unused = had, slices.Delete(unused, i, i+1)
		}
	}
	return unused
}

// missing is what the kernel lacks for a phone: an association or, for one that it
// has, the numbers of a later turn or of packets that another node has received.
type missing struct {
	sa    *ipsec.SA
	raise bool
}

// knownLocked are the associations that this node has of a subscriber.
func (p *PCSCF) knownLocked(name string) (had []*ipsec.SA) {
	if s := p.phonesLocked().subs[name]; s != nil {
		for _, u := range s.phones {
			had = append(had, u.associations()...)
		}
	}
	return had
}

// commonLocked are those associations of a record that this node has as well: as they
// are known here, and as the record has them.
func (p *PCSCF) commonLocked(w *arrival) iter.Seq2[*ipsec.SA, *ipsec.SA] {
	return func(yield func(had, sa *ipsec.SA) bool) {
		known := p.knownLocked(w.name)
		for _, u := range w.phones {
			for _, sa := range u.associations() {
				if i := slices.IndexFunc(known, sa.Same); i >= 0 && !yield(known[i], sa) {
					return
				}
			}
		}
	}
}

// laterLocked is what a record knows of the turns of associations, and of the packets
// received, that is not known here. It counts whoever has said it, and also if the
// record is outdated in all else. A node can take the address without having heard that
// another one had it meanwhile. The phone refuses what comes by the turn before then.
func (p *PCSCF) laterLocked(w *arrival) (list []missing) {
	for had, sa := range p.commonLocked(w) {
		if had.Behind(sa) {
			list = append(list, missing{sa, true})
		}
	}
	return list
}

// aheadLocked reports whether this node, which stands by, knows more of the turns than a
// record says, and has to tell the writer. It does not tell the same one again at once: a
// writer of the version before does not go by that, and only repeats what it has said.
func (p *PCSCF) aheadLocked(w *arrival) bool {
	now := time.Now()
	for had, sa := range p.commonLocked(w) {
		if s := p.hand.copies.subs[w.name]; sa.Behind(had) && (s.corrected != w.held || now.Sub(s.correctedAt) > againSoon) {
			s.corrected, s.correctedAt = w.held, now
			return true
		}
	}
	return false
}

// learnLocked notes the turns that the kernel has been told of (laterLocked). If this
// node has the address, the others have to hear by which turn it goes on.
func (p *PCSCF) learnLocked(w *arrival) (again bool) {
	for had, sa := range p.commonLocked(w) {
		if had.Behind(sa) {
			had.Learn(sa)
			again = !p.hand.away
		}
	}
	if again {
		p.hand.saysLocked(p.ues.subs[w.name])
	}
	return again
}

// missingLocked is what the kernel lacks for the phones of a record.
func (p *PCSCF) missingLocked(w *arrival) (list []missing) {
	had := p.knownLocked(w.name)
	for _, u := range w.phones {
		again := false
		for _, sa := range u.associations() {
			i := slices.IndexFunc(had, sa.Same)
			switch {
			case i < 0 || again:
				// What the later ones share with it, such as the ports, has to
				// be theirs again.
				list, again = append(list, missing{sa: sa}), true
			case had[i].Behind(sa):
				list = append(list, missing{sa, true})
			}
		}
	}
	return list
}

// againSoon is how long a record waits until it is tried again, if what is in its way
// passes: the phone is registering here just now, one of its SPIs is still that of a
// phone that has gone, or two nodes that hear each other again both have the address.
const againSoon = 2 * time.Second

// besideLocked reports whether another node has the address too, by all that is known
// here, and took it later. As a rule that one keeps it.
func (h *handover) besideLocked() bool {
	return !h.away && h.last > h.held && time.Since(h.beside) < againSoon
}

// yieldsLocked reports whether this node leaves the associations of a record alone for
// now: another node has the address as well, and it is that one's turn. If each of the
// two took the turn after the other's, they would soon have used up all there are. And
// a packet that this one sent by a later turn would make the phone refuse those of the
// other one, which goes on. When this node has given the address up, it gets the next
// turn ready like any node that stands by. If it goes on itself, it takes that turn.
func (h *handover) yieldsLocked(w *arrival) bool {
	return w.held > h.held && h.besideLocked() && slices.ContainsFunc(w.phones, func(u *UE) bool { return len(u.associations()) > 0 })
}

// waitLocked has a record wait for the kernel, in the place of an earlier one.
func (h *handover) waitLocked(w *arrival) {
	if h.waiting == nil {
		h.waiting = map[string]*arrival{}
	}
	h.waiting[w.name], w.queued = w, true
	h.arrived = append(h.arrived, w)
}

// PhonesWaiting counts the records of phones that this node cannot use yet, as its
// kernel does not have their associations.
func (p *PCSCF) PhonesWaiting() int {
	if p.hand == nil {
		return 0
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return len(p.hand.waiting)
}

// retryLocked has those records tried again that the kernel did not take.
func (h *handover) retryLocked(now time.Time) {
	for name, w := range h.waiting {
		if now.After(w.until) {
			delete(h.waiting, name)
		} else if !w.queued {
			h.waitLocked(w)
		}
	}
}

// soonLocked has a record tried again in a moment.
func (p *PCSCF) soonLocked(w *arrival) {
	h := p.hand
	if w.soon = true; h.soon {
		return
	}
	h.soon = true
	time.AfterFunc(againSoon, func() {
		p.ues.mu.Lock()
		defer p.ues.mu.Unlock()
		h.soon = false
		for _, w := range h.waiting {
			if w.soon && !w.queued {
				h.waitLocked(w)
			}
		}
		p.associateLocked()
	})
}

// associateLocked has the kernel follow what has changed.
func (p *PCSCF) associateLocked() {
	h := p.hand
	if h.associating || len(h.unused)+len(h.arrived) == 0 {
		return
	}
	h.associating = true
	safe.Go(p.Log, "security associations of phones", func() {
		done := false
		defer func() {
			if !done { // it failed badly over one of them: the others go on
				p.ues.mu.Lock()
				defer p.ues.mu.Unlock()
				h.associating = false
				p.associateLocked()
			}
		}()
		for p.associate() {
		}
		done = true
	})
}

// associate tells the kernel of one change, and takes the record in that has waited
// for it. It reports whether there may be more.
func (p *PCSCF) associate() bool {
	select {
	case <-p.stop:
		return false
	default:
	}
	gone, again, more := p.associateNext()
	p.releaseGone(gone)
	if again != "" {
		p.hand.Tell([]string{again})
	}
	return more
}

func (p *PCSCF) associateNext() (gone []*UE, again string, more bool) {
	p.saMu.Lock()
	defer p.saMu.Unlock()
	unused, keep, w, list, more := p.nextAssociations()
	if unused != nil {
		p.IPsec.RemoveExcept(unused, keep...)
	}
	if w == nil {
		return nil, "", more
	}
	added, err := p.install(list)
	gone, told := p.installed(w, added, err)
	if told {
		again = w.name
	}
	return gone, again, true
}

// installed takes a record in that the kernel is ready for, unless a later one has
// come meanwhile. If the kernel is not ready, it is tried again later (retryLocked),
// or in a moment if one of its SPIs is another phone's still. Nothing is taken from
// that one: it may not have gone.
func (p *PCSCF) installed(w *arrival, added []*ipsec.SA, err error) (gone []*UE, again bool) {
	h := p.hand
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	if err == nil && h.waiting[w.name] == w {
		delete(h.waiting, w.name)
		if late, _ := p.outdatedLocked(w); !late {
			return p.keepLocked(w)
		}
	}
	h.unused = append(h.unused, added...)
	if err == nil {
		return nil, p.learnLocked(w)
	}
	if errors.Is(err, ipsec.ErrTaken) {
		first := !w.soon
		if p.soonLocked(w); first {
			return nil, false // the operator hears of it if it lasts
		}
	}
	if now := time.Now(); err != nil && now.Sub(h.warned) > time.Minute {
		h.warned = now
		p.Log.Warn("a phone of another node's cannot be served by this one: its security associations are not in the kernel", "waiting", len(h.waiting), "err", err)
	}
	return nil, false
}

// nextAssociations finds what the kernel has to be told next: of an association
// that is unused, but for what others at the address have in common with it, or of
// what the phones of a record need.
func (p *PCSCF) nextAssociations() (unused *ipsec.SA, keep []*ipsec.SA, w *arrival, list []missing, more bool) {
	h := p.hand
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	if len(h.unused) > 0 {
		unused, h.unused = h.unused[0], h.unused[1:]
		for _, u := range p.phonesLocked().byIP[unused.UE.Unmap()] {
			keep = append(keep, u.associations()...)
		}
		if ch := p.ues.pending[unused.UE.Unmap()]; ch != nil {
			keep = append(keep, ch.SA)
		}
		return unused, keep, nil, nil, true
	}
	if len(h.arrived) == 0 {
		h.unused, h.arrived, h.associating = nil, nil, false
		return nil, nil, nil, nil, false
	}
	w, h.arrived = h.arrived[0], h.arrived[1:]
	w.queued = false
	waits := h.waiting[w.name] == w // else a later one has come, or it was late
	if late, _ := p.outdatedLocked(w); late || !waits {
		if waits {
			delete(h.waiting, w.name)
		}
		if list = p.laterLocked(w); len(list) == 0 || h.yieldsLocked(w) {
			w = nil
		}
		return nil, nil, w, list, true
	}
	if h.yieldsLocked(w) {
		p.soonLocked(w)
		return nil, nil, nil, nil, true
	}
	t := p.phonesLocked()
	w.phones = slices.DeleteFunc(w.phones, func(u *UE) bool { _, ok := p.rivalsLocked(t, t.subs[w.name], u); return !ok })
	for _, u := range w.phones {
		if p.ues.pending[u.Src.Addr()] != nil { // it is registering here just now
			p.soonLocked(w)
			return nil, nil, nil, nil, true
		}
	}
	return nil, nil, w, p.missingLocked(w), true
}

// install tells the kernel what it lacks for a phone, and returns the associations
// that are new to it.
func (p *PCSCF) install(list []missing) (added []*ipsec.SA, err error) {
	for _, m := range list {
		if m.raise && p.IPsec.Raise(m.sa) == nil {
			continue // else it has lost it since: there are the keys to make it anew
		}
		p.IPsec.Reserve(m.sa.SPIPC, m.sa.SPIPS)
		sa := *m.sa
		sa.Kernel = false
		if err := p.IPsec.Install(&sa); err != nil {
			return added, err
		}
		added = append(added, m.sa)
		if m.sa.Kernel && !sa.Kernel { // the other node's kernel has it
			return added, errors.New("this node may not change them")
		}
	}
	return added, nil
}

// raise has associations go on with later numbers where the last holder has not
// said that it had them. It took the address, was lost before it had told of every
// phone, and may have used the numbers that this node had ready.
func (p *PCSCF) raise(u *UE) {
	p.saMu.Lock()
	defer p.saMu.Unlock()
	p.ues.mu.RLock()
	var list []*ipsec.SA
	var raised []ipsec.SA
	if u.sub != nil { // else it has gone
		list = u.associations()
	}
	for _, sa := range list {
		raised = append(raised, *sa)
	}
	p.ues.mu.RUnlock()
	for i, sa := range raised {
		sa.Turn += 2
		if err := p.IPsec.Raise(&sa); err != nil {
			p.Log.Warn("a phone that has been taken over may not hear this node until it registers", "err", err)
			continue
		}
		p.ues.mu.Lock()
		list[i].Turn = sa.Turn
		p.ues.mu.Unlock()
	}
}
