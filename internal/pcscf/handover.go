package pcscf

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The phones of a P-CSCF on a floating address, for the node that takes the
// address over (cluster.recover_mobile_calls).
//
// The node that has the address has the phones, in the table that requests are
// looked up in. It shares a record of each subscriber's with the nodes that
// stand by for the address, when something changes and before the phone hears of
// it. They keep the phones ready beside that table, and go by them for nothing:
// a node that stands by answers for no phone of another's, and lets none expire,
// be renewed or be released. The node that takes the address over puts them in
// its table first, so that it knows them from the first request on. When the
// address goes to another node, its phones become copies here again. Nothing is
// released or deregistered by that: they go on with the other node.
//
// Two nodes can have something to say of one subscriber. What the last holder
// wrote just before it failed can arrive when the phone has registered with the
// next one, or has deregistered there, and clocks differ. So a record says when the
// phone was last heard: since when the holder that heard it had the address, in a
// count that every holder begins above the ones before it, and the time by its clock.
// What the later holder has heard stands. Of one holder's the last does.
//
// A holder says more of a phone than what that has told it: that it uses the phone's
// associations now (associate.go), or that a policy session has ended. By that it has
// heard nothing from the phone. Its copy may be older than what the holder before it
// has heard, if that one had the address for longer than others knew. So this does
// not make a record count for more than one with later news of the phone. Whoever has
// those says so, although it has not got the address any more.

// Handover is what a P-CSCF shares its phones by (ShareWith).
type Handover struct {
	// RouteKey is the key that every node of the cluster signs with.
	RouteKey [32]byte
	// AcceptSaved, if set, checks the exact bytes read from disk before
	// any registration is decoded or any kernel association recalled.
	AcceptSaved func([]byte) bool
	// OnFinalSave receives the bytes successfully published by Stop,
	// including an empty table. It runs under the snapshot lock.
	OnFinalSave func([]byte)
	// Name names the record of a subscriber, whom the name does not show.
	Name func(subscriber string) string
	// Tell shares records as they are now (PhoneRecord).
	Tell func(names []string)
	// TellLeg does so with the record of a leg, which has a name as subscribers
	// have (LegRecord). With wait it returns when the record is on its way, or
	// after a moment that somebody who waits for an answer does not notice.
	TellLeg func(name string, wait bool)
	// LegsKept reports whether every node that can take the address keeps the
	// records of legs. Else this node keeps the legs when the address goes, as
	// nobody would have them, and ends them when it hears of their end.
	LegsKept func() bool
	// Sure reports whether no other node can have taken the address from this
	// one yet. A process that was frozen for long cannot be. MayHave reports
	// whether a node that is out of sight may have the calls all the same that
	// were answered by a time, and the phones that had registered by then.
	Sure    func() bool
	MayHave func(answered time.Time) bool
	// For the Rx sessions that another node has opened (handover_rx.go). Through
	// has the node with a name say something in that name, if it is there. Lost
	// tells the node that has the address that the policy server has ended a
	// session, and Owe notes that a session has to be ended by the node whose
	// name it has.
	Through func(ctx context.Context, name string, ask RxAsk) (rx.Result, error)
	Lost    func(sid string, cause uint32)
	Owe     func(sid string)
}

type handover struct {
	Handover
	// All of this is guarded by the lock of the registration table.
	away   bool   // the address is not here: copies has its phones, and the table nobody
	copies *table // of another node's phones; empty while the address is here
	// held is when this node took the address, in the count of the holders, and since
	// what it hears then counts as: more, once it knows of one that took it later.
	held, since int64
	latest      int64     // the latest such time that any node is known to have
	last        int64     // the latest held of another node
	beside      time.Time // when such a one was last heard, later than that of this node
	before      int64     // the held of the last holder before this one
	took        time.Time
	turn        int // counts how often the address has come and gone
	// saved: among the copies is what this node itself had kept on its disk,
	// which counts as long as no other node has had the address since.
	// untold: it has taken the address with that, and not told the others all of it.
	// parting: this node stops, and the copies are what it had until now.
	saved, untold, parting bool
	// Once the departing table is frozen, a pending REGISTER could still
	// change a binding at the registrar. Never certify that table.
	registering    int
	restartBlocked bool
	// What the kernel is still to be told (associate.go).
	waiting     map[string]*arrival // by name, what has to wait for it
	arrived     []*arrival          // the same in the order it came
	unused      []*ipsec.SA         // what it has for nobody any more
	associating bool
	soon        bool          // some of what waits is tried again in a moment
	began       []*subscriber // whose record goes out again in a moment (beganLocked)
	warned      time.Time     // when it was last said that it does not take one
	// The answered legs of calls (handover_calls.go), by name, and the hang-ups
	// of calls whose record may still come.
	legs  map[string]*leg
	byes  map[string]missedBye
	tying sync.Mutex // one at a time is tied to its relay session
}

// subscriber is what the nodes that share an address know of one subscriber's
// phones there. One without phones is kept until nobody can have an older word.
type subscriber struct {
	name, id    string
	phones      []*UE
	recordPlace           // of the last record; held is 0 if this node has it from its own disk
	until       time.Time // when the last registration known of is over at every node
	due         bool
	began       bool // it is among those that beganLocked has noted
	// Which holder this node has last told of a later turn, and when (aheadLocked).
	corrected   int64
	correctedAt time.Time
}

// place is where a phone's last word comes among all that it has told the holders of
// the address: since when the one that heard it had the address, and when that heard
// it, by its own clock.
type place struct{ since, rev int64 }

// clocksApart is how far the clocks of two nodes may be apart.
const clocksApart = 5 * time.Second

// after reports whether a phone has said one thing after another. The later holder
// has heard it last, whatever the clocks say. But two nodes that do not hear each
// other can both have the address, and a phone can go back to the one that took it
// first. It has if it was heard there well after the other one took it.
func (a place) after(b place) bool {
	switch {
	case a.since == b.since:
		return a.rev > b.rev
	case a.since > b.since:
		return !b.after(a)
	}
	return a.rev > b.rev && a.rev > b.since+int64(clocksApart)
}

// recordPlace is where a record comes among all of a subscriber: by the last word of
// a phone in it, and then by who has written it: when that one took the address, and
// the place among its own records.
type recordPlace struct {
	place
	held, at int64
}

func (a recordPlace) after(b recordPlace) bool {
	if a.place != b.place {
		return a.place.after(b.place)
	}
	return a.held > b.held || a.held == b.held && a.at > b.at
}

// policyGrant is a policy session as the node before this one had it, or an
// earlier run of this one, which has left it on the disk.
type policyGrant struct {
	backend, resource, peer string
	told                    bool // by the node that had it
}

// phoneRecord is what the nodes share of a subscriber.
type phoneRecord struct {
	Version int           `json:"v"`
	Since   int64         `json:"since"`
	Phones  []sharedPhone `json:"phones,omitempty"` // none: the subscriber has deregistered
	// Since and Rev are the place of the phone's last word, and Held is when the node
	// that has written this took the address. The version before had only Since, for
	// both.
	Rev  int64 `json:"rev,omitempty"`
	Held int64 `json:"held,omitempty"`
}

// sharedPhone is a registration as it goes to a disk, and the keys of its
// associations, which never do.
type sharedPhone struct {
	savedUE
	Keys []associationKeys `json:"keys,omitempty"` // in the order of UE.associations
}

type associationKeys struct {
	IK []byte `json:"ik"`
	CK []byte `json:"ck,omitempty"`
	// What has been received from the phone by the association (ipsec.SA.Received).
	Received [2]ipsec.Received `json:"received,omitzero"`
}

const (
	recordVersion = 1
	// recordMargin is how long after a registration has run out its record is
	// still good: its holder lets it go some 30 s after, by its own clock.
	recordMargin = 2 * time.Minute
	// recordPhones bounds a record: the last ones registered. More are left
	// over from earlier attachments (pcscf.own_addresses).
	recordPhones = 8
	// lateRecordWait is how long after taking the address a request waits for
	// the record of a phone not known here, looking every lateRecordLook: it
	// may still be on its way.
	lateRecordWait = 2 * time.Second
	lateRecordLook = 20 * time.Millisecond
	// settleBatch bounds how many phones are seen to under one lock.
	settleBatch = 256
	// beganWait is how long the news waits that a phone has begun something, for what
	// the phone sends next and for other phones.
	beganWait = 100 * time.Millisecond
)

// ShareWith has the phones go with this P-CSCF's address. It is called before
// Start. The address is taken not to be here until TakePhones.
func (p *PCSCF) ShareWith(h Handover) {
	p.hand = &handover{Handover: h, away: true, copies: newTable(), legs: map[string]*leg{}, byes: map[string]missedBye{}}
	for _, t := range []*table{p.ues, p.hand.copies} {
		t.hand, t.subs = p.hand, map[string]*subscriber{}
	}
	if p.Calls != nil {
		p.Calls.OnWritten = p.legRecorded
	}
}

// phonesLocked is the table that has the phones, or the copies of them.
func (p *PCSCF) phonesLocked() *table {
	if p.hand != nil && p.hand.away {
		return p.hand.copies
	}
	return p.ues
}

// sure reports whether this node may still act for its phones on its own.
func (p *PCSCF) sure() bool { return p.hand == nil || p.hand.sure() }

func (h *handover) sure() bool { return h.Sure == nil || h.Sure() }

// unlockUEs ends a change of the table. The nodes that stand by have been told
// of it when it returns.
func (p *PCSCF) unlockUEs() {
	names := p.ues.takeDueLocked()
	p.ues.mu.Unlock()
	if len(names) > 0 {
		p.hand.Tell(names)
	}
}

// unlockUEsSoon is unlockUEs where nobody can wait for that.
func (p *PCSCF) unlockUEsSoon() {
	names := p.ues.takeDueLocked()
	p.ues.mu.Unlock()
	if len(names) > 0 {
		safe.Go(p.Log, "phones' records", func() { p.hand.Tell(names) })
	}
}

func (t *table) takeDueLocked() (names []string) {
	for _, s := range t.due {
		s.due = false
		names = append(names, s.name)
	}
	t.due = nil
	return names
}

// ---------------------------------------------------------------- the table's index by subscriber

// subscriberID is what a registration's subscriber is known by: the private
// identity, or the contact where the REGISTER gave none.
func subscriberID(impi, contactKey string) string {
	if impi != "" {
		return impi
	}
	return "contact " + contactKey
}

func (t *table) subscriberLocked(id string) *subscriber {
	name := t.hand.Name(id)
	s := t.subs[name]
	if s == nil {
		s = &subscriber{name: name}
		t.subs[name] = s
	}
	s.id = id
	return s
}

// toldLocked is changedLocked for what the phone itself has told this node.
func (t *table) toldLocked(u *UE) {
	t.changedLocked(u)
	if t.hand != nil {
		t.hand.heardLocked(u.sub)
	}
}

// heardLocked notes that this node hears from a subscriber's phone now. A process that
// was frozen deals with what had come before that when it goes on. The phone may have
// told another node something since: a word is not given the time of now then.
func (h *handover) heardLocked(s *subscriber) {
	rev := s.rev + 1
	if h.sure() {
		rev = max(rev, time.Now().UnixNano())
	}
	s.place = place{h.since, rev}
}

// changedLocked notes that something about a registration has changed that the
// nodes standing by have to know.
func (t *table) changedLocked(u *UE) {
	if t.hand == nil {
		return
	}
	if id := subscriberID(u.IMPI, u.ContactKey); u.sub == nil || u.sub.id != id {
		t.goneLocked(u)
		t.fileLocked(t.subscriberLocked(id), u)
	}
	u.sub.lasts(u.Expires)
	t.dueLocked(u.sub)
}

// goneLocked notes that a registration is not in the table any more.
func (t *table) goneLocked(u *UE) {
	if s := u.sub; s != nil {
		t.unfileLocked(u)
		t.dueLocked(s)
	}
}

// endedLocked notes that a subscriber has deregistered a contact, also one that
// this node does not know: another node may, and say so later.
func (t *table) endedLocked(impi, contactKey string, atMost time.Duration) {
	if t.hand == nil || impi == "" && contactKey == "" {
		return
	}
	s := t.subscriberLocked(subscriberID(impi, contactKey))
	if s.until.IsZero() {
		s.lasts(time.Now().Add(atMost))
	}
	t.hand.heardLocked(s)
	t.dueLocked(s)
}

func (t *table) dueLocked(s *subscriber) {
	t.hand.saysLocked(s)
	if !s.due {
		s.due = true
		t.due = append(t.due, s)
	}
}

// saysLocked notes that the record of a subscriber is this node's own word from now
// on.
func (h *handover) saysLocked(s *subscriber) {
	if !h.away && h.last > h.held && !h.besideLocked() {
		h.held = h.last + 1 // the one that took the address later has given way to this one
	}
	s.held, s.at = h.held, math.MaxInt64
}

func (t *table) fileLocked(s *subscriber, u *UE) {
	u.sub = s
	s.phones = append(s.phones, u)
}

func (t *table) unfileLocked(u *UE) {
	if s := u.sub; s != nil {
		u.sub = nil
		s.phones = slices.DeleteFunc(s.phones, func(o *UE) bool { return o == u })
	}
}

// lasts notes until when a registration can be known somewhere.
func (s *subscriber) lasts(expires time.Time) {
	if until := expires.Add(recordMargin); until.After(s.until) {
		s.until = until
	}
}

// placeLocked puts a registration that comes from elsewhere into the table.
// Those of one address stay in the order they registered in.
func (t *table) placeLocked(u *UE) {
	t.byContact[u.ContactKey] = u
	ip := u.Src.Addr()
	at := 0
	for i, o := range t.byIP[ip] {
		if !o.Registered.After(u.Registered) {
			at = i + 1
		}
	}
	t.byIP[ip] = slices.Insert(t.byIP[ip], at, u)
	if u.RegDialog != nil {
		t.regDialogs[u.RegDialog.CallID] = u
	}
}

// removeLocked takes a registration out of all indexes, without a word.
func (t *table) removeLocked(u *UE) {
	t.unfileLocked(u)
	if t.byContact[u.ContactKey] == u {
		delete(t.byContact, u.ContactKey)
	}
	t.unlistLocked(u)
	t.dropDialogLocked(u)
}

func (t *table) dropDialogLocked(u *UE) {
	if d := u.RegDialog; d != nil && t.regDialogs[d.CallID] == u {
		delete(t.regDialogs, d.CallID)
	}
}

// exchangeLocked swaps the phones of two tables.
func (t *table) exchangeLocked(o *table) {
	t.byIP, o.byIP = o.byIP, t.byIP
	t.byContact, o.byContact = o.byContact, t.byContact
	t.regDialogs, o.regDialogs = o.regDialogs, t.regDialogs
	t.subs, o.subs = o.subs, t.subs
}

// ---------------------------------------------------------------- records

// PhoneRecord is the record of a subscriber's phones as they are known here, and
// until when it is good. A node that has not got the address is asked for one too,
// when it knows better than the one that has (outdatedLocked).
func (p *PCSCF) PhoneRecord(name string) (data []byte, until time.Time, ok bool) {
	r := phoneRecord{Version: recordVersion}
	p.ues.mu.RLock()
	s := p.phonesLocked().subs[name]
	if s == nil {
		p.ues.mu.RUnlock()
		return nil, until, false
	}
	r.Since, r.Rev, r.Held, until = s.since, s.rev, s.held, s.until
	away := p.hand.away
	ready := away && s.held != p.hand.held // the turns here are the ones after the last holder's
	last := s.phones
	if len(last) > recordPhones {
		last = slices.Clone(last)
		slices.SortFunc(last, func(a, b *UE) int { return b.lastRegistered().Compare(a.lastRegistered()) })
		last = last[:recordPhones]
	}
	whole := true
	for _, u := range last {
		if s, ok := p.sharePhone(u); ok {
			r.Phones = append(r.Phones, s)
		} else {
			whole = false
		}
	}
	p.ues.mu.RUnlock()
	for _, s := range r.Phones {
		for i, sa := range s.associations() {
			if s.Keys[i].Received = p.IPsec.ReceivedBy(sa); ready && sa.Turn > 0 {
				sa.Turn--
			}
		}
	}
	data, err := json.Marshal(r)
	return data, until, err == nil && (whole || !away) // the one that has the address may be able to serve it
}

// sharePhone makes of a registration what other nodes get of it. One that has
// associations whose keys are not known here is of no use to them.
func (p *PCSCF) sharePhone(u *UE) (s sharedPhone, ok bool) {
	s.savedUE = p.checkpoint(*u)
	if s.RetiringSA != nil && len(s.RetiringSA.IK) == 0 {
		s.RetiringSA = nil // the phone does without
	}
	for _, sa := range s.associations() {
		if len(sa.IK) == 0 {
			return s, false
		}
		s.Keys = append(s.Keys, associationKeys{IK: sa.IK, CK: sa.CK})
	}
	return s, true
}

// beganLocked has the record of a subscriber go out again in a moment, as a phone of
// it has begun a call or sent a text over its association, or something of that kind.
// The record says how many of the phone's packets have come by then.
func (p *PCSCF) beganLocked(s *subscriber) {
	h := p.hand
	if s.began {
		return
	}
	s.began = true
	if h.began = append(h.began, s); len(h.began) > 1 {
		return // they all go out with the first of them
	}
	time.AfterFunc(beganWait, func() {
		p.ues.mu.Lock()
		for _, s := range h.began {
			if s.began = false; !h.away && p.ues.subs[s.name] == s {
				p.ues.dueLocked(s)
			}
		}
		h.began = nil
		p.unlockUEs()
	})
}

// arrival is a record of another node's.
type arrival struct {
	name string
	recordPlace
	until  time.Time
	phones []*UE
	queued bool // it is among those that wait for the kernel (associate.go)
	soon   bool // it is tried again in a moment
	again  bool // another node has spoken of the subscriber, and did not know all of this
}

// KeepPhones keeps another node's record of a subscriber, good until then: as
// copies or, where the address is here, as phones not heard of before. rev is its
// place among the words of that node. again asks for this node's own record to be
// shared once more: it knows better.
func (p *PCSCF) KeepPhones(name string, data []byte, rev int64, until time.Time) (again bool, err error) {
	var r phoneRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return false, err
	}
	if r.Version != recordVersion {
		return false, fmt.Errorf("a record of form %d", r.Version)
	}
	now := time.Now()
	w := &arrival{name: name, recordPlace: recordPlace{place{r.Since, cmp.Or(r.Rev, rev)}, cmp.Or(r.Held, r.Since), rev}, until: until, phones: make([]*UE, 0, len(r.Phones))}
	for i := range r.Phones {
		u, unfit := p.sharedUE(&r.Phones[i], now)
		if unfit != nil {
			err = unfit
		} else if u != nil {
			w.phones = append(w.phones, u)
		}
	}
	gone, again := p.keepPhones(w)
	p.releaseGone(gone)
	return again, err
}

func (p *PCSCF) releaseGone(gone []*UE) {
	for _, u := range gone {
		p.release(u, "deregistered before this node took over")
	}
}

// keepPhones takes a record in, or has it wait until the kernel has what its
// phones need.
func (p *PCSCF) keepPhones(w *arrival) (gone []*UE, again bool) {
	h := p.hand
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	h.last, h.latest = max(h.last, w.held), max(h.latest, w.held, w.since)
	if !h.away && h.latest > h.since {
		// The other one took the address while the two could not hear each other.
		// What this one hears from now on is later than what that one had heard.
		h.latest++
		h.since = h.latest
	}
	if !h.away && w.held > h.held {
		h.beside = time.Now()
	}
	if !h.away && w.held == h.held {
		for had, sa := range p.commonLocked(w) {
			if sa.Turn == had.Turn+1 {
				sa.Turn-- // one that stands by has heard of this node's own turn
			}
		}
	}
	if late, again := p.outdatedLocked(w); late {
		switch {
		case again && h.away: // what the holder says to that has its turn as well
		case len(p.laterLocked(w)) > 0 && !h.yieldsLocked(w):
			w.queued, h.arrived = true, append(h.arrived, w)
			p.associateLocked()
			again = false // it answers when it has gone on (learnLocked)
		case again:
			h.saysLocked(p.ues.subs[w.name])
		}
		return nil, again
	}
	if o := h.waiting[w.name]; o != nil && !w.after(o.recordPlace) {
		o.again = o.again || w.place != o.place
		return nil, false
	}
	delete(h.waiting, w.name)
	w.again = h.away && w.held == h.last && p.aheadLocked(w)
	if len(p.missingLocked(w)) > 0 || h.yieldsLocked(w) {
		h.waitLocked(w)
	} else {
		gone, again = p.keepLocked(w)
	}
	p.associateLocked()
	return gone, again
}

// outdatedLocked reports whether a later word than a record is known here, and
// whether the others should hear that again. They should if it is of the node that
// has the address, or if the phone has told something that the writer does not know.
func (p *PCSCF) outdatedLocked(w *arrival) (late, again bool) {
	h, s := p.hand, p.phonesLocked().subs[w.name]
	if s == nil || h.away && s.held == 0 || w.after(s.recordPlace) {
		return false, false
	}
	return true, s.place != w.place || !h.away && s.recordPlace != w.recordPlace
}

func (p *PCSCF) keepLocked(w *arrival) (gone []*UE, again bool) {
	h, t := p.hand, p.phonesLocked()
	s := t.subs[w.name]
	if s == nil {
		s = &subscriber{name: w.name}
		t.subs[w.name] = s
	}
	s.recordPlace = w.recordPlace
	if w.until.After(s.until) {
		s.until = w.until
	}
	gone = p.replaceLocked(t, s, w.phones)
	if h.away {
		for _, u := range gone {
			h.unused = append(h.unused, u.associations()...)
		}
		return nil, w.again
	}
	for _, u := range s.phones {
		p.claimPolicyLocked(u)
		if len(u.associations()) > 0 { // the others have to know whose turn it is
			h.saysLocked(s)
			again = true
		}
	}
	return gone, again
}

// sharedUE makes a registration of what another node says of it: nil if that is
// over, and why if it cannot be served here.
func (p *PCSCF) sharedUE(s *sharedPhone, now time.Time) (*UE, error) {
	if p.mixed && s.RxSession == "" {
		s.RxSession = s.MixedSession
	}
	u := s.UE
	if now.After(u.Expires.Add(recordMargin)) || !u.Src.IsValid() {
		return nil, nil
	}
	list := u.associations()
	if len(list) != len(s.Keys) {
		return nil, errors.New("a phone with associations without keys")
	}
	for i, sa := range list {
		if len(s.Keys[i].IK) != 16 {
			return nil, errors.New("a phone with associations without keys")
		}
		if !p.servesAssociation(sa) {
			return nil, fmt.Errorf("a phone registered with IPsec on the ports %d and %d: pcscf.ipsec of this node has others", sa.PortPC, sa.PortPS)
		}
		sa.IK, sa.CK, sa.Received = s.Keys[i].IK, s.Keys[i].CK, s.Keys[i].Received
		sa.Turn++ // this node's, if it is the next one
	}
	u.ContactKey = contactKey(u.Contact)
	u.IMPUs = publicAORs(u.IMPUs)
	// It was made before this. By a clock that is fast it may seem to come
	// after the next one, which the phone makes here.
	for _, at := range []*time.Time{&u.Registered, &u.Refreshed} {
		if at.After(now) {
			*at = now
		}
	}
	if u.RxSession != "" || p.mixed {
		u.grant = &policyGrant{s.Backend, s.Resource, s.Peer, true}
	}
	return &u, nil
}

// replaceLocked puts a subscriber's phones in the place of those known so far,
// and returns those that are not among them any more.
func (p *PCSCF) replaceLocked(t *table, s *subscriber, phones []*UE) (gone []*UE) {
	old := s.phones
	s.phones = nil
	for _, u := range phones {
		s.id = subscriberID(u.IMPI, u.ContactKey)
		rivals, ok := p.rivalsLocked(t, s, u)
		if !ok {
			continue
		}
		for _, o := range rivals {
			t.removeLocked(o)
			gone = append(gone, o)
		}
		if i := slices.IndexFunc(old, func(o *UE) bool { return o.ContactKey == u.ContactKey }); i >= 0 {
			o := old[i]
			old = slices.Delete(old, i, i+1)
			p.renewLocked(t, o, u)
			t.fileLocked(s, o)
			continue
		}
		t.placeLocked(u)
		t.fileLocked(s, u)
	}
	for _, o := range old {
		t.removeLocked(o)
	}
	return append(gone, old...)
}

// rivalsLocked are the registrations whose place one from elsewhere takes. A
// contact, an address, or the ports of an association that have gone from one
// subscriber to another are the later one's (on200, evictOthers). It is not ok if
// that is the one here.
func (p *PCSCF) rivalsLocked(t *table, s *subscriber, u *UE) (rivals []*UE, ok bool) {
	cfg := p.Cfg().PCSCF
	alone := cfg.OwnAddresses && !cfg.NAT
	if o := t.byContact[u.ContactKey]; o != nil && o.sub != s {
		rivals = append(rivals, o)
	}
	for _, o := range t.byIP[u.Src.Addr()] {
		if o.sub != s && !slices.Contains(rivals, o) && (alone && o.IMPI != "" && u.IMPI != "" && o.IMPI != u.IMPI || samePorts(o, u)) {
			rivals = append(rivals, o)
		}
	}
	return rivals, !slices.ContainsFunc(rivals, func(o *UE) bool { return o.lastRegistered().After(u.lastRegistered()) })
}

// renewLocked gives a registration in the table what a later record says of it.
// Others go by the pointer: what belongs to this process stays.
func (p *PCSCF) renewLocked(t *table, o, u *UE) {
	t.dropDialogLocked(o)
	t.unlistLocked(o)
	was := *o
	*o = *u
	o.conn, o.serving, o.rxPending, o.regRetry, o.regBackoff = was.conn, was.serving, was.rxPending, was.regRetry, was.regBackoff
	p.hand.unused = append(p.hand.unused, o.carryAssociations(&was)...)
	if was.grant == nil && was.RxSession != "" {
		if was.RxSession == o.RxSession {
			o.grant = nil // taken on already
		} else {
			p.leavePolicyLocked(o, was.RxSession)
		}
	}
	t.placeLocked(o)
}

// ---------------------------------------------------------------- taking and leaving the address

// TakePhones makes the phones of the address this node's own. after is the
// latest time that another node is known to have taken the address at, in the
// count that all of them go on with, and since is this node's. It is called
// before the address is on the interface, by a node that has won it. ServePhones
// follows when the address is there, or LeavePhones if it could not be put there.
func (p *PCSCF) TakePhones(after int64) (since int64, phones int) {
	h := p.hand
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	if h.away {
		h.took = time.Now()
		if h.saved {
			// The election may have outlasted some registrations. Apply
			// the same expiry rule as at load, only to the disk copies.
			p.pruneSavedLocked(h.took)
		}
		h.untold = h.untold || h.saved
		h.away, h.saved, h.parting = false, false, false
		h.before = max(h.last, h.held, after)
		h.held = max(h.took.UnixNano(), h.latest+1, after+1)
		h.since, h.latest = h.held, h.held
		h.turn++
		p.ues.exchangeLocked(h.copies)
		if h.before != 0 && p.IPsec != nil {
			p.IPsec.StartAnywhere()
		}
	}
	return h.held, len(p.ues.byContact)
}

// ServePhones carries on the calls that came with the address, and sees to what
// the phones need of their P-CSCF, beside their requests.
func (p *PCSCF) ServePhones() {
	p.ues.mu.RLock()
	turn := p.hand.turn
	phones := make([]*UE, 0, len(p.ues.byContact))
	var untold []*UE // the last holder has not said that it had them, whatever they do from now on
	for _, u := range p.ues.byContact {
		if phones = append(phones, u); u.sub != nil && u.sub.held < p.hand.before {
			untold = append(untold, u)
		}
	}
	p.ues.mu.RUnlock()
	safe.Go(p.Log, "calls taken over", func() { p.serveCalls(turn) })
	safe.Go(p.Log, "phones taken over", func() {
		for _, u := range untold {
			p.raise(u)
		}
		if !p.eachPhone(turn, phones, func(u *UE) {
			// Those from this node's own disk the others have not heard of. Of
			// associations they have to know whose turn it is.
			if p.claimPolicyLocked(u); u.sub.held == 0 || len(u.associations()) > 0 {
				p.ues.dueLocked(u.sub)
			}
		}) {
			return
		}
		p.ues.mu.Lock()
		p.hand.untold = p.hand.untold && p.hand.turn != turn
		p.ues.mu.Unlock()
		if p.Cfg().PCSCF.Subscribe {
			p.resubscribe()
		}
	})
	// The timers of the other node that were to remove them have gone with it
	// (supersede).
	time.AfterFunc(p.associationGrace(), func() {
		select {
		case <-p.stop:
			return
		default:
		}
		p.ues.mu.RLock()
		here := p.hand.turn == turn
		p.ues.mu.RUnlock()
		if here {
			p.dropSuperseded(p.Cfg())
		}
	})
}

// LeavePhones makes copies of the phones and their calls again: the address goes
// to another node, or nowhere. stopping says that this node stops.
func (p *PCSCF) LeavePhones(stopping bool) {
	p.leavePhones(stopping, false)
}

// AbortTakePhones undoes a TakePhones for which the kernel refused the
// address group. A one-use restart promise has already been consumed.
func (p *PCSCF) AbortTakePhones() { p.leavePhones(false, true) }

func (p *PCSCF) leavePhones(stopping, failed bool) {
	h := p.hand
	legs := h.LegsKept == nil || h.LegsKept()
	p.ues.mu.Lock()
	if h.away {
		p.ues.mu.Unlock()
		return
	}
	h.away, h.parting = true, stopping
	if stopping && h.registering != 0 {
		h.restartBlocked = true
	}
	h.turn++
	turn := h.turn
	if legs {
		p.leaveCallsLocked()
	}
	p.ues.exchangeLocked(h.copies)
	if failed && h.AcceptSaved != nil && h.untold {
		// TakePhones cleared saved before the acquisition. Drop only the
		// disk-only contacts while the table is locked. Preserve live updates.
		p.pruneSavedLocked(time.Time{})
		h.untold = false
	}
	h.retryLocked(time.Now()) // what the next holder has said of its turn
	p.associateLocked()
	// A phone that is just registering begins again with the next holder.
	pending := p.ues.pending
	p.ues.pending = map[netip.Addr]*registrationChallenge{}
	phones := make([]*UE, 0, len(h.copies.byContact))
	for _, u := range h.copies.byContact {
		if u.grant == nil && u.RxSession != "" {
			phones = append(phones, u)
		}
	}
	p.ues.mu.Unlock()
	safe.Go(p.Log, "phones handed on", func() {
		for _, ch := range pending {
			p.removeAssociation(ch.SA, nil)
		}
		p.eachPhone(turn, phones, func(u *UE) {
			if u.grant == nil && u.RxSession != "" {
				s := p.checkpoint(*u)
				u.grant = &policyGrant{s.Backend, s.Resource, s.Peer, true}
				p.leavePolicyLocked(u, u.RxSession)
			}
		})
	})
}

// eachPhone does something for every one of the phones that is still there, a
// few at a time, with the table locked. It ends, and reports false, when the
// address comes or goes.
func (p *PCSCF) eachPhone(turn int, phones []*UE, do func(u *UE)) bool {
	for some := range slices.Chunk(phones, settleBatch) {
		var here []UE
		p.ues.mu.Lock()
		if p.hand.turn != turn {
			p.ues.mu.Unlock()
			return false
		}
		for _, u := range some {
			if u.sub == nil {
				continue // it has gone
			}
			if do(u); !p.hand.away {
				here = append(here, *u)
			}
		}
		p.unlockUEs()
		p.recheckRestoredPolicy(here)
	}
	return true
}

// claimPolicyLocked takes on the policy session of a registration that another
// process of this P-CSCF opened, if it is one of the policy server used here.
func (p *PCSCF) claimPolicyLocked(u *UE) {
	g := u.grant
	if g == nil {
		return
	}
	u.grant = nil
	s := savedUE{UE: *u, Backend: g.backend, Resource: g.resource, Peer: g.peer}
	if !p.restorePolicy(&s, g.told) && u.RxSession != "" {
		u.RxSession = ""
		p.M.Rx.With("restore", "unbound").Inc()
	}
	u.PolicyAccess = s.PolicyAccess
	if u.RxSession != "" {
		p.rxMap.Store(u.RxSession, u)
	}
}

// leavePolicyLocked has nothing more to do with a policy session that is
// another node's now. It is not released.
func (p *PCSCF) leavePolicyLocked(u *UE, key string) {
	p.rxMap.CompareAndDelete(key, u)
	p.forgetGrant(key)
}

func (p *PCSCF) forgetGrant(key string) {
	if p.N5 != nil {
		if p.mixed {
			_, key, _ = strings.Cut(key, "|")
		}
		p.N5.Forget(key)
	}
}

// ---------------------------------------------------------------- standing by

// keepSavedLocked keeps a phone that this node had on its disk when it started.
// What any other node says counts for more.
func (h *handover) keepSavedLocked(u *UE) {
	s := h.copies.subscriberLocked(subscriberID(u.IMPI, u.ContactKey))
	s.rev = max(s.rev, u.lastRegistered().UnixNano())
	s.lasts(u.Expires)
	h.copies.placeLocked(u)
	h.copies.fileLocked(s, u)
	h.saved = true
}

// StandbyPhones counts the phones kept for another node.
func (p *PCSCF) StandbyPhones() int {
	if p.hand == nil {
		return 0
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return len(p.hand.copies.byContact)
}

// PhonesUntold reports whether this node has the address, and phones from its own disk
// that it has not told the nodes standing by of yet (ServePhones).
func (p *PCSCF) PhonesUntold() bool {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return p.hand != nil && !p.hand.away && p.hand.untold
}

// PhonesMissing counts the records of phones that are here and of no use yet, as this
// node's kernel does not have their associations. Those that wait only for a change of
// what it has are not among them (PhonesWaiting).
func (p *PCSCF) PhonesMissing() (n int) {
	if p.hand == nil {
		return 0
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for name := range p.hand.waiting {
		if s := p.phonesLocked().subs[name]; s == nil || len(s.phones) == 0 {
			n++
		}
	}
	return n
}

// StandbyLegs counts the legs of calls kept for another node.
func (p *PCSCF) StandbyLegs() (n int) {
	if p.hand == nil {
		return 0
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, l := range p.hand.legs {
		if l.standing() {
			n++
		}
	}
	return n
}

// ForgetSaved drops the phones that this node had on its disk when it started:
// another node has the address, and says which phones there are.
func (p *PCSCF) ForgetSaved() {
	h := p.hand
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	if !h.away || !h.saved {
		return
	}
	p.pruneSavedLocked(time.Time{})
}

// pruneSavedLocked discards expired disk copies, or all of them for a
// zero time. A standby never takes on or releases their policy sessions.
func (p *PCSCF) pruneSavedLocked(now time.Time) {
	h := p.hand
	h.saved = false
	for name, s := range h.copies.subs {
		if s.held == 0 {
			for i := len(s.phones) - 1; i >= 0; i-- {
				if u := s.phones[i]; now.IsZero() || !u.Expires.After(now) {
					h.dropCopyLocked(u)
				}
			}
			if len(s.phones) == 0 {
				delete(h.copies.subs, name)
			} else {
				h.saved = true
			}
		}
	}
	p.associateLocked()
}

func (h *handover) dropCopyLocked(u *UE) {
	h.copies.removeLocked(u)
	h.unused = append(h.unused, u.associations()...)
}

// sweepShared forgets the copies of registrations that are over, the subscribers of
// whom nobody can have an older word any more, and the hang-ups of calls that were not
// heard of.
func (p *PCSCF) sweepShared(now time.Time) {
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	for _, s := range p.hand.copies.subs {
		for i := len(s.phones) - 1; i >= 0; i-- {
			if u := s.phones[i]; now.After(u.Expires.Add(recordMargin)) {
				p.hand.dropCopyLocked(u)
			}
		}
	}
	p.hand.forgetByesLocked(now)
	p.hand.retryLocked(now)
	p.associateLocked()
	for _, t := range []*table{p.ues, p.hand.copies} {
		for name, s := range t.subs {
			if len(s.phones) == 0 && now.After(s.until) {
				delete(t.subs, name)
			}
		}
	}
	for name, l := range p.hand.legs {
		if l.live == nil && now.After(l.until) {
			delete(p.hand.legs, name)
		}
	}
}

// awaitUE finds a registration. While the address has only just come here, it
// waits a little for one that is not known: the record may be on its way still,
// from the node that failed or from another that stands by. Until the wait is over
// another phone at the same address is not taken for that one (ueByContact, sender).
func (p *PCSCF) awaitUE(find func() *UE) *UE {
	for p.justTaken() {
		if u := find(); u != nil {
			return u
		}
		time.Sleep(lateRecordLook)
	}
	return find()
}

func (p *PCSCF) justTaken() bool {
	if p.hand == nil {
		return false
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return p.hand.justTakenLocked()
}

func (h *handover) justTakenLocked() bool {
	return h != nil && !h.away && time.Since(h.took) < lateRecordWait
}

// sender is ueFrom for a request that can wait (awaitUE). As long as records may still
// be on their way, it finds only a registration that the request surely belongs to: by
// its address and port, or by the ports of an association.
func (p *PCSCF) sender(m *sip.Message) *UE {
	if m.Recv == nil || !p.justTaken() {
		return p.ueFrom(m)
	}
	src := m.Recv.Src
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, u := range p.ues.byIP[src.Addr()] {
		if u.Src == src || slices.ContainsFunc(u.associations(), func(sa *ipsec.SA) bool { return int(src.Port()) == sa.PortUC || int(src.Port()) == sa.PortUS }) {
			return copyUE(u)
		}
	}
	return nil
}

// EndedElsewhere ends what this P-CSCF still holds of a call whose phones have
// gone with the address, one that was being set up or that the next node has no
// record of: a hang-up passes by here on its way to the node that has them.
func (p *PCSCF) EndedElsewhere(bye *sip.Message) {
	for _, c := range p.Calls.LegsOf("pcscf", bye.CallID()) {
		phone, by := c.FromTag, "network"
		if c.Leg != "orig" {
			phone = c.ToTag
		}
		if bye.FromTag() == phone {
			by = "ue"
		}
		p.Calls.End(c.Key, 200, sip.ByeReason(bye), by)
	}
}

// PhonesAway reports whether another node has the phones of this P-CSCF's
// address.
func (p *PCSCF) PhonesAway() bool {
	if p.hand == nil {
		return false
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return p.hand.away
}
