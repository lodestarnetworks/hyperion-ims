package scscf

import (
	"container/list"
	"strings"
	"sync"
	"time"
	"weak"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A BYE can arrive before the ACK, and an answer can be repeated after
// hang-up. Keep only the outbound translation of the accepted INVITE for
// the retransmission window. No live dialog, media, request or credentials
// are retained. A replacement configuration gets a different trunk identity.
type lateAckKey struct {
	call, leg, from, to string
	seq                 uint32
	trunk               weak.Pointer[config.Trunk]
}

type lateAnswer struct {
	key                  lateAckKey
	from, contact, route string
	offset               uint32
	required             bool
	until                time.Time
}

type lateAckBook struct {
	mu      sync.Mutex
	answers map[lateAckKey]*list.Element
	order   list.List
}

func (b *lateAckBook) sweep(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expire(now)
}

func (b *lateAckBook) expire(now time.Time) {
	for e := b.order.Front(); e != nil; e = b.order.Front() {
		if now.Before(e.Value.(*lateAnswer).until) {
			break
		}
		b.remove(e)
	}
}

func (b *lateAckBook) remove(e *list.Element) {
	delete(b.answers, b.order.Remove(e).(*lateAnswer).key)
}

// put returns true if an unexpired answer had to be evicted. Repeated
// answers cannot change the target or push back the deadline.
func (b *lateAckBook) put(a lateAnswer, now time.Time, limit int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expire(now)
	if limit <= 0 || b.answers[a.key] != nil {
		return false
	}
	if b.answers == nil {
		b.answers = make(map[lateAckKey]*list.Element)
	}
	evicted := len(b.answers) >= limit
	for len(b.answers) >= limit {
		b.remove(b.order.Front())
	}
	b.answers[a.key] = b.order.PushBack(&a)
	return evicted
}

func (b *lateAckBook) get(k lateAckKey, now time.Time) *lateAnswer {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.answers[k]; e != nil {
		a := e.Value.(*lateAnswer)
		if now.Before(a.until) {
			return a
		}
		b.remove(e)
	}
	return nil
}

func (s *SCSCF) rememberTrunkAck(key string, in, sent, resp *sip.Message, tl *trunkLeg, tr *config.Trunk) {
	cfg := s.Cfg()
	if sent == nil || tr == nil || tr.ID != tl.Trunk || cfg.Trunk(tr.ID) != tr || in.EmergencyRoute || sent.EmergencyRoute ||
		in.Method != sip.MethodInvite || sent.Method != sip.MethodInvite || resp.StatusCode/100 != 2 || s.carrierSent(in) {
		return
	}
	n, m, ok := in.CSeq()
	out, om, sok := sent.CSeq()
	num, method, rok := resp.CSeq()
	if !ok || !sok || !rok || m != sip.MethodInvite || om != m || method != m || num != out || out < n || out-n != tl.CSeqOffset {
		return
	}
	id, from, to := in.CallID(), in.FromTag(), resp.ToTag()
	if id == "" || id != sent.CallID() || id != resp.CallID() || from == "" || from != tl.FromTag || from != sent.FromTag() || from != resp.FromTag() || to == "" {
		return
	}
	contact := contactOf(resp)
	if contact == "" {
		return
	}
	// If the carrier used another proxy, only the same next Route may
	// receive the translated ACK. Never turn this into a direct target.
	var route string
	// The caller walks the response route set in reverse.
	for _, rr := range resp.Values(sip.HdrRecordRoute) {
		if s.ownEntry(rr) {
			break
		}
		a, err := sip.ParseAddr(rr)
		if err != nil || a.Wildcard {
			return
		}
		route = a.URI.String()
	}
	if len(key)+len(id)+len(from)+len(to)+len(contact)+len(route)+len(tl.TrunkFrom) > 4096 {
		s.M.Sessions.With("scscf", "dialog", "late_ack_oversize").Inc()
		return
	}
	now := time.Now()
	a := lateAnswer{
		key:  lateAckKey{strings.Clone(id), strings.Clone(key), strings.Clone(from), strings.Clone(to), n, weak.Make(tr)},
		from: strings.Clone(tl.TrunkFrom), offset: tl.CSeqOffset, required: tl.RequireRelay,
		contact: strings.Clone(contact), route: strings.Clone(route), until: now.Add(min(cfg.Timers.Linger.Duration, 32*time.Second)),
	}
	limit := cfg.SCSCF.MaxLateAcks
	if limit == 0 {
		limit = 50000
	}
	if s.lateAcks.put(a, now, limit) {
		s.M.Sessions.With("scscf", "dialog", "late_ack_evicted").Inc()
	}
}

// lateTrunkAck is an ACK-only fallback after normal local and replica
// lookup. A newly occupied leg wins, even when its tags differ.
func (s *SCSCF) lateTrunkAck(a *proxy.Ack) *trackedLeg {
	in, out, popped := a.In, a.Out, a.PoppedRoutes
	if len(popped) == 0 || in.Method != sip.MethodAck || in.EmergencyRoute || s.carrierSent(in) {
		return nil
	}
	last := popped[len(popped)-1:]
	id, _ := last[0].URI.Param("trunk")
	legs := legsOf(last)
	if id == "" || len(legs) != 1 || !outward(legs[0]) {
		return nil
	}
	tr := s.Cfg().Trunk(id)
	n, method, ok := in.CSeq()
	if tr == nil || s.fromTrunkOf(in, tr) || !ok || method != sip.MethodAck {
		return nil
	}
	k := lateAckKey{call: in.CallID(), from: in.FromTag(), to: in.ToTag(), seq: n, trunk: weak.Make(tr)}
	var found *lateAnswer
	for _, key := range legKeys(k.call, legs[0]) {
		if _, live := s.Calls.Get(key); live {
			return nil
		}
		k.leg = key
		if rec := s.lateAcks.get(k, time.Now()); rec != nil {
			if found != nil {
				return nil
			}
			found = rec
		}
	}
	if found == nil || out.RequestURI != found.contact || !sip.PlainRequestURI(out.RequestURI) {
		return nil
	}
	if top := out.First(sip.HdrRoute); top != "" || found.route != "" {
		r, err := sip.ParseAddr(top)
		if err != nil || r.Wildcard || r.URI.String() != found.route {
			return nil
		}
	}
	// In a multi-leg crossing another leg may already have touched out.
	// The carrier counts from this INVITE, never from the BYE.
	out.Set(sip.HdrCSeq, in.Get(sip.HdrCSeq))
	trunkCallerHeaders(out, &trunkLeg{TrunkFrom: found.from, CSeqOffset: found.offset})
	if found.required && dialogMediaBody(out) {
		declineRelayAck(out)
	}
	s.M.Sessions.With("scscf", "dialog", "late_ack").Inc()
	peer := &peerSide{Beyond: found.route != "", Targets: []string{targetKey(found.contact)}}
	return &trackedLeg{key: found.key.leg, fromTag: k.from, ackPeer: peer, ackTrunk: tr}
}
