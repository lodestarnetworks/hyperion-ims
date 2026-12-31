package pcscf

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The calls of a P-CSCF on a floating address, for the node that takes the
// address over. They go with its phones, by the same rules (handover.go).
//
// The node that has the address has the legs, in the table of calls. It shares
// a record of each answered one with the nodes that stand by. They keep the
// records ready beside that table, and go by them for nothing: they end no call,
// release no bearer and write no record of a call. The node that takes the
// address over puts the legs into its table and ties each to the relay session
// that has come with the address as well.
//
// A leg ends once. The node that has it says how it has ended, releases what
// the leg holds, writes the record of the call, and says then that it is over.
// If that node is lost in between, the next one does the rest. A leg that has
// ended stays so, whatever a record says that comes late.
//
// Records of phones, legs and relay sessions come in any order, some of them
// after the address. A leg looks its phone up when it needs it. It is tied to
// its relay session when both are here. A hang-up that has passed before the
// record of its leg was here ends the leg when that comes.
//
// Emergency calls are not shared. The next node passes on what their parties
// send, as it does for every call that it has no record of.

// leg is what the nodes that share an address know of an answered leg there.
// One that is over is kept until nobody can have an older word of it.
type leg struct {
	name       string
	answered   time.Time   // tells it from a later one with the same Call-ID
	since, rev int64       // of the last word, as subscriber has them
	until      time.Time   // the last word is good until then
	live       *calls.Call // in the table of calls here
	// kept is the leg as the node that has it had it last, or as it ended. There
	// is none while it is live here, or once it is over.
	kept *sharedLeg
	// here: it has ended at this node, which sees to it. Else heard is when this
	// node was told so. bearer is the policy session that it had when it ended.
	here   bool
	heard  time.Time
	bearer string
	// left was this node's leg until the address went, and adds says that this
	// node has something to add to what the next one knows (handOnBearer).
	left *calls.Call
	adds bool
	// mute is since when it has been live here without the audio that went through
	// the relay at the node before (MuteLegs).
	mute time.Time
	// audio identifies the relay generation to release even if the next
	// holder hears only the final word. The token is immutable.
	audio *media.SessionToken
}

// standing reports whether a leg waits here for the address.
func (l *leg) standing() bool { return l.kept != nil && l.kept.Call.Ended.IsZero() }

// ended reports whether a leg has ended, and its node has not said that it has
// seen to it.
func (l *leg) ended() bool { return l.kept != nil && !l.kept.Call.Ended.IsZero() }

// key is a leg's key in the table of calls, unless it is over.
func (l *leg) key() string {
	switch {
	case l == nil:
	case l.live != nil:
		return l.live.Key
	case l.kept != nil:
		return l.kept.Call.Key
	}
	return ""
}

// legRecord is what the nodes share of a leg.
type legRecord struct {
	Version  int       `json:"v"`
	Since    int64     `json:"since"`
	Answered time.Time `json:"answered"`
	// Leg is the leg as it is, or as it ended. There is none once it is over:
	// what it held is released, and the record of the call is written.
	Leg *sharedLeg `json:"leg,omitempty"`
	// Only on a final record. Older senders omit it and older readers
	// ignore it. The entire record is sealed under the name of this leg.
	Audio *media.SessionToken `json:"audio,omitempty"`
}

// sharedLeg is all that another node needs to carry a leg on. It is not changed
// once it is made.
type sharedLeg struct {
	Call   calls.Call         `json:"call"`
	Dialog *proxy.DialogState `json:"dialog,omitempty"`
	// Phone is the registration that the leg is of, and Tags are the tags of the
	// callee that it has had with it (handsetDialog).
	Phone *sharedParty `json:"phone,omitempty"`
	Tags  []string     `json:"tags,omitempty"`
	// From are the caller's identity as the network has it and as the phone was
	// shown it (dataFrom), and Called the phone's own (dataCalled).
	From   []string      `json:"from,omitempty"`
	Called string        `json:"called,omitempty"`
	Bearer *sharedBearer `json:"bearer,omitempty"`
	// Relayed says that the relay of that node has the audio.
	Relayed bool `json:"relayed,omitempty"`
	// Answers are the tags of the leg's answers when several phones have given one
	// (core.Answers).
	Answers []string `json:"answers,omitempty"`
}

type sharedParty struct {
	Contact string     `json:"contact"`
	IMPI    string     `json:"impi,omitempty"`
	Address netip.Addr `json:"address"`
}

// sharedBearer is the policy session of a leg, and the registration that it is
// for where more than one policy server is in use (policyBinding).
type sharedBearer struct {
	Session    string    `json:"session"`
	Backend    string    `json:"backend,omitempty"`
	Resource   string    `json:"resource,omitempty"`
	Peer       string    `json:"peer,omitempty"`
	Contact    string    `json:"contact,omitempty"`
	Registered time.Time `json:"registered,omitzero"`
}

// missedBye is a hang-up that passed here before the record of its leg came.
type missedBye struct {
	fromTag, toTag, reason, by string
	at                         time.Time
}

const (
	// legRecordLife is how long the record of a leg is good. The sweep of calls
	// that never ended comes first (App.sweeper).
	legRecordLife = 13 * time.Hour
	// lateLegTime is how long after this node has taken the address it can still
	// hear for the first time of a leg from before. A leg that is over is
	// remembered for longer, so that none comes back.
	lateLegTime = 10 * time.Minute
	overLegKept = 15 * time.Minute
	// endedLegWait is how long a node has to see to a leg that has ended there,
	// beside the time that a policy server gets to answer. After that it has been
	// lost.
	endedLegWait = 10 * time.Second
	// missedByeKept is how long a hang-up is remembered, and maxMissedByes how
	// many are.
	missedByeKept = time.Minute
	maxMissedByes = 10000
	// sureWait is how long the end of a call is put off until it is certain that
	// the call is this node's.
	sureWait = 10 * time.Second
	// dataElsewhere marks a leg whose end another node sees to.
	dataElsewhere = "ends_elsewhere"
)

// ---------------------------------------------------------------- the node that has the address

// shareLeg has the nodes that stand by know an answered leg as it is now.
func (p *PCSCF) shareLeg(key string) {
	h := p.hand
	if h == nil {
		return
	}
	c, ok := p.Calls.Get(key)
	if !ok {
		return
	}
	name := h.Name(key)
	p.ues.mu.Lock()
	told := !h.away && p.fileLegLocked(name, key, c)
	p.ues.mu.Unlock()
	if told {
		h.TellLeg(name, true)
	}
}

// fileLegLocked notes that something about a live leg, c, has changed that the
// others have to know. It reports false for one that is not theirs to know.
func (p *PCSCF) fileLegLocked(name, key string, c *calls.Call) bool {
	h := p.hand
	l := h.legs[name]
	if l == nil || l.live != c {
		at, _ := p.Calls.AnsweredAt(key)
		n := &leg{name: name, answered: at, until: at.Add(legRecordLife)}
		if at.IsZero() || c.Emergency || !p.Calls.AttachFirst(key, c, func(c *calls.Call) { n.live = c }, func(c *calls.Call) { p.legEnds(n, c) }) {
			return false
		}
		l, h.legs[name] = n, n
	}
	p.rememberAudioLocked(l)
	l.since, l.rev = h.since, math.MaxInt64
	return true
}

// Remember the generation while the call still owns its key. By the time
// legEnds runs another call may already have reused it.
func (p *PCSCF) rememberAudioLocked(l *leg) {
	r, _ := p.Anchor("builtin").(*media.Relay)
	if l.live == nil || r == nil {
		return
	}
	p.Calls.Update(l.live.Key, func(c *calls.Call) {
		if c == l.live && c.Media == "builtin" {
			if t, ok := r.ActiveToken(c.Key); ok && t.CallID == c.CallID {
				l.audio = &t
			}
		}
	})
}

// shareCall makes of a leg what other nodes get of it. The table of calls is
// locked, or the leg has left it.
func (p *PCSCF) shareCall(c *calls.Call) *sharedLeg {
	s := &sharedLeg{Call: c.Bare(), Relayed: p.relayed(c.Key, c.CallID)}
	if d, _ := c.Data["dialog"].(*proxy.Dialog); d != nil {
		s.Dialog = d.Export()
	}
	for name, v := range c.Data {
		if tag, ok := strings.CutPrefix(name, dataPhone); ok {
			reg := v.(handsetDialog).registration
			s.Phone, s.Tags = &sharedParty{reg.contact, reg.impi, reg.address}, append(s.Tags, tag)
		}
	}
	slices.Sort(s.Tags)
	if pair, ok := c.Data[dataFrom].([2]string); ok {
		s.From = pair[:]
	}
	s.Called, _ = c.Data[dataCalled].(string)
	if a, _ := c.Data[core.DataAnswers].(core.Answers); len(a) > 1 {
		s.Answers = a.Tags()
	}
	if sid, _ := c.Data["rx"].(string); sid != "" {
		s.Bearer = p.shareBearer(sid, c.Data["rx_owner"])
	}
	return s
}

// shareLive is shareCall for a leg that is live here. There is nothing of one that
// is ending just now. The registration table is locked.
func (p *PCSCF) shareLive(l *leg) (s *sharedLeg) {
	p.Calls.Update(l.live.Key, func(c *calls.Call) {
		if c == l.live {
			s = p.shareCall(c)
			s.Relayed = s.Relayed || !l.mute.IsZero()
		}
	})
	return s
}

func (p *PCSCF) shareBearer(sid string, owner any) *sharedBearer {
	g := p.grantOf(sid)
	b := &sharedBearer{Session: sid, Backend: g.backend, Resource: g.resource, Peer: g.peer}
	if o, ok := owner.(policyBinding); ok {
		b.Contact, b.Registered = o.key, o.registered
	}
	return b
}

// LegRecord is the record of a leg as it is now, and until when it is good.
// There is none of a leg that another node has.
func (p *PCSCF) LegRecord(name string) (data []byte, until time.Time, ok bool) {
	return p.exportLeg(name, false)
}

// CompactLegRecord uses a shorter final record for storage. Older peers
// receive JSON via ExpandFinalLeg. Live legs keep their original form.
func (p *PCSCF) CompactLegRecord(name string) (data []byte, until time.Time, ok bool) {
	return p.exportLeg(name, true)
}

func (p *PCSCF) exportLeg(name string, compact bool) (data []byte, until time.Time, ok bool) {
	h := p.hand
	p.ues.mu.RLock()
	l := h.legs[name]
	if l == nil || h.away && !l.here && !l.adds {
		p.ues.mu.RUnlock()
		return nil, until, false
	}
	r := legRecord{Version: recordVersion, Since: l.since, Answered: l.answered, Leg: l.kept}
	until = l.until
	if l.live != nil {
		if r.Leg = p.shareLive(l); r.Leg == nil { // that it ends is told next
			p.ues.mu.RUnlock()
			return nil, until, false
		}
	} else if l.kept == nil {
		r.Audio = l.audio
	}
	p.ues.mu.RUnlock()
	if compact {
		if final, ok := r.compactFinal(); ok {
			return final, until, true
		}
	}
	data, err := json.Marshal(r)
	return data, until, err == nil
}

// legEnds is told that a leg has left the table of calls here, before anything
// that it holds is released: if this node is lost meanwhile, the next one has to
// know that there is something to release.
func (p *PCSCF) legEnds(l *leg, c *calls.Call) {
	h := p.hand
	p.ues.mu.Lock()
	if l.live != c {
		p.ues.mu.Unlock()
		return // it has ended at another node, or goes on there
	}
	l.live, l.kept, l.here = nil, p.shareCall(c), true
	l.bearer, _ = c.Data["rx"].(string)
	l.since, l.rev = h.since, math.MaxInt64
	untied := !l.mute.IsZero() && c.Data["media"] == nil
	audio := l.audio
	p.ues.mu.Unlock()
	h.TellLeg(l.name, true)
	if untied { // and its audio may have come here just now
		p.endAudio(c.Key, audio)
	}
}

// legRecorded is told that what a leg held has been released and its record
// written (calls.Table.OnWritten): it is over. Should this node have been lost
// before, the next one writes the record.
func (p *PCSCF) legRecorded(c calls.Call) {
	h := p.hand
	if c.Function != "pcscf" || c.Answered.IsZero() || c.Emergency {
		return
	}
	name := h.Name(c.Key)
	p.ues.mu.Lock()
	l := h.legs[name]
	if l == nil || !l.here || l.kept == nil || !l.answered.Equal(c.Answered) {
		p.ues.mu.Unlock()
		return
	}
	p.overLocked(l)
	p.ues.mu.Unlock()
	h.TellLeg(name, false) // the next record waits meanwhile
}

func (p *PCSCF) overLocked(l *leg) {
	l.kept, l.here, l.adds = nil, true, false
	l.since, l.rev, l.until = p.hand.since, math.MaxInt64, time.Now().Add(overLegKept)
}

// LegsEnding reports whether this node is still seeing to a leg that has ended.
func (p *PCSCF) LegsEnding() bool {
	if p.hand == nil {
		return false
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, l := range p.hand.legs {
		if l.here && l.ended() {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- what other nodes say

// legWord is another node's word of a leg.
type legWord struct {
	name       string
	answered   time.Time
	since, rev int64
	until      time.Time
	leg        *sharedLeg
	audio      *media.SessionToken
}

func (w *legWord) standing() bool { return w.leg != nil && w.leg.Call.Ended.IsZero() }

// KeepLeg keeps another node's record of a leg, good until then: ready for when
// this node has the address or, where the address is here, as a leg not heard of
// before. rev is its place among the words of that node. again asks for what
// this node knows of the leg to be shared once more: it knows better.
func (p *PCSCF) KeepLeg(name string, data []byte, rev int64, until time.Time) (again bool, err error) {
	var r legRecord
	if err := readLegRecord(data, &r); err != nil {
		return false, err
	}
	if r.Version != recordVersion {
		return false, fmt.Errorf("a record of form %d", r.Version)
	}
	if s := r.Leg; r.Answered.IsZero() || s != nil && (s.Call.Function != "pcscf" || p.hand.Name(s.Call.Key) != name || !s.Call.Answered.Equal(r.Answered)) {
		return false, errors.New("not the record of a leg")
	}
	if t := r.Audio; t != nil {
		side, ok := strings.CutPrefix(t.Key, calls.Key("pcscf", t.CallID, ""))
		if r.Leg != nil || t.CallID == "" || !ok || side == "" || strings.Contains(side, "|") ||
			p.hand.Name(t.Key) != name || !t.ValidIncarnation() || !t.Addr.IsValid() || t.Addr.IsUnspecified() ||
			t.Addr.IsMulticast() || t.Addr.Zone() != "" {
			return false, errors.New("not the audio of a finished leg")
		}
	}
	w := &legWord{name, r.Answered, r.Since, rev, until, r.Leg, r.Audio}
	p.ues.mu.Lock()
	key := p.hand.legs[name].key()
	then, again := p.keepLegLocked(w)
	if l := p.hand.legs[name]; !p.hand.away {
		switch key = cmp.Or(key, l.key()); {
		case l.standing():
			then = p.adoptLocked(l) // it has come after the address
		case l.live == nil && !l.here && (key != "" || l.audio != nil): // it has ended elsewhere
			release, audio := then, l.audio
			then = func() {
				if release != nil {
					release()
				}
				p.endAudio(key, audio)
			}
		}
	}
	p.ues.mu.Unlock()
	if then != nil {
		// Records wait for each other here, and this may have to tell one.
		safe.Go(p.Log, "call at another node", then)
	}
	return again, nil
}

// keepLegLocked takes a word in. then does the rest that somebody may have to
// wait for.
func (p *PCSCF) keepLegLocked(w *legWord) (then func(), again bool) {
	h := p.hand
	h.latest = max(h.latest, w.since)
	l := h.legs[w.name]
	if l != nil && !l.answered.Equal(w.answered) { // another call with the same Call-ID
		if w.answered.Before(l.answered) {
			return nil, !h.away
		}
		if l.live != nil {
			return nil, false
		}
		l = nil
	}
	own, older := w.since == h.since, w.since < h.since // the word of this node, or of a holder before it
	if !h.away && !older {
		// The other one took it while the two could not hear each other. What this
		// one says from now on counts for more, if it keeps the address.
		h.since, h.latest = w.since+1, w.since+1
	}
	switch {
	case l == nil:
		l = &leg{name: w.name, answered: w.answered}
		h.legs[w.name] = l
		if !h.away && w.standing() && (own || w.answered.Before(h.took) && time.Since(h.took) > lateLegTime) {
			// It has ended here, so long ago that this node has forgotten it.
			p.overLocked(l)
			return nil, true
		}
	case !w.standing():
		if l.audio != nil && w.audio != nil && *l.audio != *w.audio {
			return nil, !h.away // do not detach a live replacement
		}
		if l.here || l.kept == nil && l.live == nil {
			if !l.here && l.audio == nil && w.audio != nil {
				l.audio = w.audio // a legacy copy of the final word came first
			}
			return nil, w.leg != nil && (l.here || !h.away) // over is over
		}
	case l.live != nil:
		// This node knows better, but for a bearer that had been asked for there. If
		// a holder before it said so, and it came late, the others hear it again. If
		// two have the address, the election tells which of them goes on.
		if b, live, result := w.leg.Bearer, l.live, w.leg.Call.RxInitial; b != nil {
			then = func() { p.lateBearer(l, live, b, result) }
		}
		if l.since, l.rev = w.since, w.rev; older && !h.away {
			l.since, l.rev, again = h.since, math.MaxInt64, true
		}
		return then, again
	case !l.standing(): // it has ended, whoever said so
		if b := w.leg.Bearer; l.here && b != nil && b.Session != l.bearer {
			l.bearer = b.Session
			then = func() { p.releaseLate(b) }
		}
		return then, l.here || !h.away
	case l.since > w.since || l.since == w.since && l.rev >= w.rev:
		return nil, !h.away && (l.since != w.since || l.rev != w.rev)
	}
	if c := l.live; c != nil {
		// It has ended at the other node, which records it, or this one will.
		release, ok := p.Calls.Detach(c.Key, c, time.Now())
		if !ok {
			return nil, false // here as well, at this moment
		}
		c.Data[dataElsewhere] = true
		l.live, then = nil, release
	}
	l.since, l.rev, l.until, l.kept, l.heard, l.adds = w.since, w.rev, w.until, w.leg, time.Now(), false
	if w.audio != nil {
		l.audio = w.audio
	}
	return then, false
}

// ---------------------------------------------------------------- taking and leaving the address

// carryOn has a leg that has come with the address live here, if it is not yet.
func (p *PCSCF) carryOn(key string) {
	h := p.hand
	if h == nil {
		return
	}
	if _, live := p.Calls.Get(key); live {
		return
	}
	var settle func()
	p.ues.mu.Lock()
	if l := h.legs[h.Name(key)]; !h.away && l != nil && l.standing() {
		settle = p.adoptLocked(l)
	}
	p.ues.mu.Unlock()
	if settle != nil {
		settle()
	}
}

// adoptLocked puts a leg into the table of calls. settle does the rest.
func (p *PCSCF) adoptLocked(l *leg) (settle func()) {
	h, s := p.hand, l.kept
	call := s.Call.Bare()
	c := &call
	c.Adopted, c.Data = true, map[string]any{}
	var reg handsetRegistration
	if s.Phone != nil {
		reg = handsetRegistration{s.Phone.Contact, s.Phone.IMPI, s.Phone.Address}
	}
	for _, tag := range s.Tags {
		c.Data[dataPhone+tag] = handsetDialog{fromTag: c.FromTag, registration: reg}
	}
	if s.Dialog != nil {
		d := p.Node.RestoreDialog(c.CallID, s.Dialog)
		p.reachPhone(d, c.Leg == "orig", reg)
		c.Data["dialog"] = d
	}
	if len(s.From) == 2 {
		c.Data[dataFrom] = [2]string(s.From)
	}
	if s.Called != "" {
		c.Data[dataCalled] = s.Called
	}
	if len(s.Answers) > 0 {
		c.Data[core.DataAnswers] = core.AnswersOf(s.Answers)
	}
	if b := s.Bearer; b != nil {
		c.Data["rx"] = b.Session
		if b.Contact != "" {
			c.Data["rx_owner"] = policyBinding{key: b.Contact, registered: b.Registered}
		}
	}
	if !p.Calls.Adopt(c, func(c *calls.Call) { p.legEnds(l, c) }) {
		return nil // a later call of this node's own has the key
	}
	l.live, l.kept, l.mute = c, nil, time.Time{}
	if s.Relayed {
		l.mute = time.Now()
	}
	var bye *missedBye
	if e, passed := h.byes[l.name]; passed && e.of(c) {
		bye = &e
	}
	delete(h.byes, l.name)
	return func() { p.settleLeg(l, c, s.Bearer, bye) }
}

// settleLeg ties a leg that has just come here to what it holds, and ends it if
// a hang-up has passed before.
func (p *PCSCF) settleLeg(l *leg, c *calls.Call, b *sharedBearer, bye *missedBye) {
	p.mediaHere(c.Key)
	if b != nil {
		p.takeBearer(l, c, b)
	}
	if bye != nil {
		safe.Go(p.Log, "call that had ended", func() { p.Calls.EndOwnedAt(c.Key, c, 200, bye.reason, bye.by, bye.at) })
	}
}

// mediaHere is the relay session of a leg. If it has come here with the address,
// it is tied to the leg now.
func (p *PCSCF) mediaHere(key string) *core.MediaLeg {
	if ml := p.MediaLegOf(key); ml != nil || p.hand == nil {
		return ml
	}
	p.hand.tying.Lock()
	defer p.hand.tying.Unlock()
	if ml := p.MediaLegOf(key); ml != nil {
		return ml
	}
	ml := p.ResumeLeg(key, core.MediaOptions{})
	if ml != nil {
		p.ues.mu.Lock()
		if l := p.hand.legs[p.hand.Name(key)]; l != nil {
			l.mute = time.Time{}
			p.rememberAudioLocked(l)
		}
		p.ues.mu.Unlock()
	}
	return ml
}

// MediaCame is told of relay sessions that have come here with the address, or
// after it. They are tied to their legs. One of a leg that is over ends.
func (p *PCSCF) MediaCame(keys []string) {
	for _, key := range keys {
		if !strings.HasPrefix(key, "pcscf|") || p.mediaHere(key) != nil {
			continue
		}
		p.ues.mu.RLock()
		l := p.hand.legs[p.hand.Name(key)]
		if l == nil || l.live != nil || l.standing() {
			p.ues.mu.RUnlock()
			continue
		}
		audio := l.audio
		p.ues.mu.RUnlock()
		p.endAudio(key, audio)
	}
}

// endAudio ends the relay session that a leg had, should it have come here with the
// address: the leg has ended at another node, which had the session no more.
func (p *PCSCF) endAudio(key string, audio *media.SessionToken) {
	r, _ := p.Anchor("builtin").(*media.Relay)
	if r == nil {
		return
	}
	if audio == nil {
		// Earlier records need the key from a known leg or arriving media.
		t, ok := r.ActiveToken(key)
		if !ok {
			return
		}
		audio = &t
	}
	if _, live := p.Calls.Get(audio.Key); !live {
		r.DeleteActive(*audio)
	}
}

// MuteLegs lists the legs that came here with the address so long ago, and whose
// audio did not. That of a browser never does: its keys stay with the node that it
// spoke to. The relay, which finds the calls that have fallen silent, does not know
// of these.
func (p *PCSCF) MuteLegs(after time.Duration) (keys []string) {
	if p.hand == nil {
		return nil
	}
	since := map[string]time.Time{}
	p.ues.mu.RLock()
	for _, l := range p.hand.legs {
		if l.live != nil && !l.mute.IsZero() {
			since[l.live.Key] = l.mute
		}
	}
	p.ues.mu.RUnlock()
	for key, at := range since {
		// A request may have brought the leg here just before the relay had the
		// address.
		if p.mediaHere(key) == nil && time.Since(at) > after {
			keys = append(keys, key)
		}
	}
	return keys
}

// awaitsAudio reports whether the audio of a leg that has come here was at the
// relay of the node before, and is not here.
func (p *PCSCF) awaitsAudio(key string) bool {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	l := p.hand.legs[p.hand.Name(key)]
	return l != nil && l.live != nil && !l.mute.IsZero()
}

// serveCalls carries on the calls that came with the address.
func (p *PCSCF) serveCalls(turn int) {
	var keys []string
	p.ues.mu.RLock()
	for _, l := range p.hand.legs {
		if l.standing() {
			keys = append(keys, l.kept.Call.Key)
		}
	}
	p.ues.mu.RUnlock()
	slices.Sort(keys) // the caller's leg first: a call is recorded there
	at := time.Now()
	for _, key := range keys {
		p.ues.mu.RLock()
		here := p.hand.turn == turn
		p.ues.mu.RUnlock()
		if !here {
			return
		}
		p.carryOn(key)
	}
	p.MuteLegs(0) // those that a request has brought here before
	if len(keys) > 0 {
		p.Log.Info("calls of the node before carried on", "legs", len(keys), "took", time.Since(at).Round(time.Microsecond).String())
	}
}

// leaveCallsLocked leaves the calls to the next node with the address.
func (p *PCSCF) leaveCallsLocked() {
	for _, l := range p.hand.legs {
		c := l.live
		if c == nil {
			continue
		}
		s := p.shareLive(l)
		if s == nil {
			continue // it is ending just now: this node sees to it
		}
		if _, ok := p.Calls.Detach(c.Key, c, time.Now()); !ok {
			continue
		}
		p.LeaveLeg(c.Key, c)
		if s.Bearer != nil {
			p.forgetBearer(s.Bearer.Session)
		}
		l.live, l.kept, l.left = nil, s, c
	}
}

// awaitLeg reports whether a leg is known here. While the address has only just
// come, it waits a little for the record of one that is not, as awaitUE does.
func (p *PCSCF) awaitLeg(key string) bool {
	for {
		p.carryOn(key)
		if _, ok := p.Calls.Get(key); ok || !p.justTaken() {
			return ok
		}
		time.Sleep(lateRecordLook)
	}
}

// awaitMedia is the relay session of a leg for new addresses or codecs. The one
// of a leg that has just come here may still be on its way.
func (p *PCSCF) awaitMedia(key string) *core.MediaLeg {
	for {
		ml := p.mediaHere(key)
		if ml != nil || !p.justTaken() || !p.awaitsAudio(key) {
			return ml
		}
		time.Sleep(lateRecordLook)
	}
}

// missBye remembers a hang-up of a call that this node has no record of, while
// one may still come.
func (p *PCSCF) missBye(key string, bye *sip.Message, by string) {
	h := p.hand
	if h == nil {
		return
	}
	p.ues.mu.Lock()
	defer p.ues.mu.Unlock()
	now := time.Now()
	if h.away || now.Sub(h.took) > lateLegTime {
		return
	}
	name := h.Name(key)
	if l := h.legs[name]; l != nil && !l.standing() {
		return // it has ended here
	}
	if len(h.byes) >= maxMissedByes {
		h.forgetByesLocked(now)
	}
	if len(h.byes) < maxMissedByes {
		h.byes[name] = missedBye{bye.FromTag(), bye.ToTag(), sip.ByeReason(bye), by, now.UTC()}
	}
}

// forgetByesLocked forgets the hang-ups whose legs' records have not come in time.
func (h *handover) forgetByesLocked(now time.Time) {
	for name, e := range h.byes {
		if now.Sub(e.at) > missedByeKept {
			delete(h.byes, name)
		}
	}
}

// of reports whether a hang-up is one of this leg.
func (e *missedBye) of(c *calls.Call) bool {
	return time.Since(e.at) <= missedByeKept &&
		(e.fromTag == c.FromTag && e.toTag == c.ToTag || e.fromTag == c.ToTag && e.toTag == c.FromTag)
}

// MayEndCalls reports whether this node may end calls that nobody has hung up: no
// other node can have them by now.
func (p *PCSCF) MayEndCalls() bool { return p.sure() }

// MayEnd is MayEndCalls for one leg. Two nodes that have lost each other may both
// have the address where no third one can tell which of them goes on. A call that
// both can have falls silent at the one, and people talk through the other. An
// emergency call is never another node's, nor is a leg that has stayed here when
// the address went.
func (p *PCSCF) MayEnd(key string) bool {
	c, ok := p.Calls.Snapshot(key)
	switch h := p.hand; {
	case c.Emergency:
		return true
	case !p.sure():
		return false
	default:
		return !ok || c.Answered.IsZero() || h == nil || h.MayHave == nil || p.PhonesAway() || !h.MayHave(c.Answered)
	}
}

// awaitSure is MayEnd for something that happens once. After a pause of this
// process, the next election says whose the calls are. Those of another node are
// not in the table here any more then.
func (p *PCSCF) awaitSure(key string) bool {
	for until := time.Now().Add(sureWait); !p.MayEnd(key); time.Sleep(lateRecordLook) {
		if time.Now().After(until) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- what is left of calls that have ended

// settleEnded sees to the legs that had ended when the node that had them was
// lost, if it has not said meanwhile that it did.
func (p *PCSCF) settleEnded(now time.Time) {
	h, wait := p.hand, p.endedWait()
	var due []*leg
	p.ues.mu.Lock()
	if !h.away && now.Sub(h.took) > wait {
		for _, l := range h.legs {
			if l.ended() && !l.here && now.Sub(l.heard) > wait {
				l.here = true
				due = append(due, l)
			}
		}
	}
	p.ues.mu.Unlock()
	for _, l := range due {
		p.recordLeg(l)
	}
}

func (p *PCSCF) endedWait() time.Duration {
	return endedLegWait + p.Cfg().Diameter.RequestTimeout.Duration
}

// recordLeg does for a leg that has ended what the node could not do any more
// that had it.
func (p *PCSCF) recordLeg(l *leg) {
	s := l.kept
	call := s.Call.Bare()
	c := &call
	c.State, c.Ended = "answered", time.Time{}
	release := func(*calls.Call) {
		if s.Bearer != nil {
			p.releaseLate(s.Bearer)
		}
	}
	if !p.Calls.Adopt(c, release) { // a later call has the key by now
		release(nil)
		p.legRecorded(s.Call)
		return
	}
	p.mediaHere(c.Key) // it ends with the leg, should it have come here
	p.Calls.EndOwnedAt(c.Key, c, c.Code, c.Reason, c.EndedBy, s.Call.Ended)
}

// ---------------------------------------------------------------- bearers

// claimBearer goes on with a policy session that another node has opened or had
// last, if it is one of the policy server used here.
func (p *PCSCF) claimBearer(b *sharedBearer) bool {
	sid, backend := b.Session, "rx"
	if p.mixed {
		backend, sid, _ = strings.Cut(b.Session, "|")
	} else if p.N5 != nil {
		backend = "n5"
	}
	return sid != "" && b.Backend == backend && p.takeOn(b.Session, sid, policyGrant{b.Backend, b.Resource, b.Peer, true})
}

// takeBearer has a leg that has come here, c, hold its bearer.
func (p *PCSCF) takeBearer(l *leg, c *calls.Call, b *sharedBearer) {
	if !p.claimBearer(b) {
		p.M.Rx.With("restore", "unbound").Inc()
		p.Calls.Update(c.Key, func(live *calls.Call) {
			if live == c && c.Data["rx"] == b.Session {
				c.Rx = false
				delete(c.Data, "rx")
				delete(c.Data, "rx_owner")
			}
		})
		return
	}
	if p.Calls.AttachResource(c.Key, c, func(*calls.Call) { p.rxMap.Store(b.Session, c.Key) }, p.bearerRelease(b.Session)) {
		p.checkAllocation(b.Session)
		return
	}
	// The leg has ended meanwhile, or has left with the address again.
	p.ues.mu.RLock()
	ended := l.here || l.live == c
	p.ues.mu.RUnlock()
	if ended {
		p.bearerRelease(b.Session)(nil)
	} else {
		p.forgetBearer(b.Session)
	}
}

// lateBearer has a leg hold the bearer that the last node with the address had
// asked the policy server for, when that node could not say so in time.
func (p *PCSCF) lateBearer(l *leg, c *calls.Call, b *sharedBearer, result string) {
	fresh := false
	var changed func(sid string)
	p.Calls.Update(c.Key, func(live *calls.Call) {
		if had, _ := c.Data["rx"].(string); live != c || had != "" || c.RxUpdate == "released" {
			return
		}
		fresh = true
		c.Rx, c.RxInitial, c.Data["rx"] = true, result, b.Session
		if b.Contact != "" {
			c.Data["rx_owner"] = policyBinding{key: b.Contact, registered: b.Registered}
		}
		changed, _ = c.Data["rx_update"].(func(string))
		delete(c.Data, "rx_update")
	})
	if !fresh {
		p.ues.mu.Lock()
		owed := l.here && l.bearer != b.Session // it has ended here meanwhile
		if owed {
			l.bearer = b.Session
		}
		p.ues.mu.Unlock()
		if owed {
			p.releaseLate(b)
		}
		return
	}
	p.takeBearer(l, c, b)
	p.shareLeg(c.Key)
	if changed != nil {
		changed(b.Session)
	}
}

// releaseLate releases a bearer of a leg that had ended when this node heard of
// it.
func (p *PCSCF) releaseLate(b *sharedBearer) {
	defer p.asks()()
	if p.claimBearer(b) {
		p.bearerRelease(b.Session)(nil)
	}
}

// awaitBearer finds whose a policy session is, a registration's or a leg's. One
// that is not known here may be coming with the address just now.
func (p *PCSCF) awaitBearer(key string) (owner any, ok bool) {
	for {
		if owner, ok = p.rxMap.Load(key); ok || !p.justTaken() {
			return owner, ok
		}
		time.Sleep(lateRecordLook)
	}
}

// forgetBearer has nothing more to do with a policy session that is another
// node's now. It is not released.
func (p *PCSCF) forgetBearer(key string) {
	p.rxMap.Delete(key)
	p.forgetGrant(key)
}

// handOnBearer leaves a policy session, which has only just been opened for a leg
// of this node's, c, to the node that has the leg by now.
func (p *PCSCF) handOnBearer(key string, c *calls.Call, u *UE, sid, result string) bool {
	h := p.hand
	if h == nil {
		return false
	}
	b := p.shareBearer(sid, bindingOf(u))
	p.ues.mu.Lock()
	l := h.legs[h.Name(key)]
	if l == nil || l.left != c || !h.away && l.live == nil || h.away && !l.standing() {
		p.ues.mu.Unlock()
		return false
	}
	live := l.live
	if h.away {
		s := *l.kept
		s.Bearer, s.Call.Rx, s.Call.RxInitial = b, true, result
		l.kept, l.adds = &s, true
	}
	p.ues.mu.Unlock()
	p.forgetBearer(sid)
	if live != nil { // the address has come back since
		p.lateBearer(l, live, b, result)
	} else {
		h.TellLeg(l.name, true)
	}
	return true
}
