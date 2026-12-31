package app

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Which node an answered S-CSCF leg belongs to.
//
// Any core can get a request of a call: the route names the pool. The node
// that set the leg up holds its charging, its media and its timers, and
// writes its record, once. Another core that gets a request while that node
// goes on carries the leg along as its guest. When the call ends there, it
// says so in the leg's shared record, and the owner ends the leg as if the
// request had come to it. Only when the owner is gone, or has started again
// and lost its calls, does another core take the leg over and write the
// record itself. Two nodes that each took the leg for theirs would write two
// records, one of them when the forgotten leg is swept, twelve hours long.
//
// An end handed over is not forgotten until the owner has withdrawn the shared
// record, which it does once it has its own. An owner whose host has vanished
// counts as standing for a while, and its callers hang up in just that time.

// legEnding is how a leg ended at a node that carried it along.
type legEnding struct {
	Code   int       `json:"code"`
	Reason string    `json:"reason,omitempty"`
	By     string    `json:"by,omitempty"`
	At     time.Time `json:"at,omitzero"`
	// Owner is whose leg it is. The shared record is its last writer's.
	Owner string `json:"owner"`
}

// legRecordLife is how long a shared record is kept. The owner's sweep of
// calls that never ended comes first (App.sweeper).
const legRecordLife = 13 * time.Hour

// servingLegs settles with the other cores whose each answered leg is.
type servingLegs struct {
	a       *App
	cl      *cluster.Cluster
	started time.Time

	writing atomic.Int64 // records being shared (later)

	mu sync.Mutex
	// handed are the legs whose end this node has handed to their owners,
	// with the ending, until the owner has recorded it.
	handed map[string]dialogRecord
	// over are the legs recorded here a short while ago. A core that has just
	// come back may claim one before it hears of the end: it is told again.
	over map[string]time.Time // by key, when the leg was answered
	// early are hang-ups of calls that this node has no record of (yet).
	early map[string]earlyBye

	placed placedCalls
}

// earlyBye is a hang-up that came before the record of its call.
type earlyBye struct {
	fromTag, toTag string
	at             time.Time
}

const (
	// earlyByeKept is how long such a hang-up is remembered: a core that has
	// just come back fetches the calls it missed within seconds.
	earlyByeKept = time.Minute
	maxEarlyByes = 10000
	// overLegKept is how long a recorded leg is remembered at least, and
	// maxOverLegs how many are before older ones are forgotten.
	overLegKept = 2 * time.Minute
	maxOverLegs = 50000
)

// legOwnerStands reports whether the process that owns a leg goes on, as far
// as this node can tell.
func legOwnerStands(cl *cluster.Cluster, owner string, started time.Time) bool {
	for _, m := range cl.Members() {
		if m.Name == owner {
			return (m.Self || standing(m)) && (started.IsZero() || m.Started.IsZero() || m.Started.Equal(started))
		}
	}
	return false
}

// sharesCharging reports whether the nodes keep the charging sessions of
// answered legs for each other.
func (a *App) sharesCharging() bool { return a.Env != nil && a.Env.Cfg().Cluster.RecoverCharging }

// mayCharge reports whether this node, self, may report the use of a charged
// leg by itself, or cut it off. A node that others have lost sight of must
// not: one of them may have taken the leg over. It takes a majority, which a
// cluster of two cannot have. There, a leg stays with the node that set it up,
// and one that was taken over is only closed, when a party hangs up.
func (a *App) mayCharge(self string, members []cluster.Member, adopted bool) bool {
	if !a.sharesCharging() {
		return true
	}
	total, alive := votes(self, members)
	return total >= 3 && 2*alive > total || total < 3 && !adopted
}

func (a *App) shareServingLegs(cl *cluster.Cluster, started time.Time) {
	l := &servingLegs{a: a, cl: cl, started: started, handed: map[string]dialogRecord{}, over: map[string]time.Time{}, early: map[string]earlyBye{}, placed: placedCalls{legs: map[string]func(){}}}
	a.legs = l
	a.S.ReplicaDialog = l.replica
	a.S.LegChanged = func(key string) {
		if c, ok := a.Calls.Snapshot(key); ok {
			a.publishServingLeg(cl, c, started)
		}
	}
	a.S.Adopted = func(leg scscf.SharedLeg) {
		if a.Rf != nil && leg.Accounting != nil {
			a.Rf.Resume(leg.Call, *leg.Accounting)
			current, live := a.Calls.Snapshot(leg.Call.Key)
			current.ToTag = leg.Call.ToTag // another answered fork may have survived
			if !live || !sameServingLeg(current, leg.Call) {
				a.Rf.Ended(leg.Call)
			} else if current.Guest != "" {
				a.Rf.LeaveLeg(leg.Call)
			}
		}
		l.later(func() { a.publishServingLeg(cl, leg.Call, started); l.count(leg.Call.Key, false) })
	}
	a.S.MayCharge = func(adopted bool) bool { return a.mayCharge(cl.Name(), cl.Members(), adopted) }
	a.S.UnknownBye = l.unknownBye
	a.Calls.GuestEnd = l.guestEnd
	cl.Handle(NSDlg, func(it cluster.Item) {
		if it.Node == cl.Name() {
			return
		}
		if l.placedElsewhere(it) {
			l.recount(it.Key)
		}
		if !l.concerns(it) {
			return
		}
		// Outside the namespace's lock: ending a leg withdraws its record.
		l.later(func() { safe.Run(a.Log, "serving leg elsewhere", func() { l.received(it) }) })
	})
	l.watchLost(lostCallWait)
}

// concerns reports whether this node has anything to do with a changed record:
// most are of calls it has no part in.
func (l *servingLegs) concerns(it cluster.Item) bool {
	if _, live := l.a.Calls.Get(it.Key); live {
		return true
	}
	l.mu.Lock()
	_, handed := l.handed[it.Key]
	_, early := l.early[it.Key]
	_, over := l.over[it.Key]
	l.mu.Unlock()
	if over && !it.Del {
		return true
	}
	if handed || early || it.Del || !bytes.Contains(it.Data, []byte(`"ending"`)) {
		return handed || early
	}
	rec, ok := readLeg(it)
	return ok && l.mine(rec)
}

// later shares something while the request it comes from goes on.
func (l *servingLegs) later(f func()) {
	l.writing.Add(1)
	go func() { defer l.writing.Add(-1); f() }()
}

// flush waits until what this node has to tell of its legs has been written, but
// not for long.
func (l *servingLegs) flush() {
	for until := time.Now().Add(100 * time.Millisecond); l.writing.Load() > 0 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
}

// recorded withdraws the shared record of a leg that has ended here, and
// remembers for a while that it has.
func (l *servingLegs) recorded(c calls.Call) {
	l.mu.Lock()
	if now := time.Now(); len(l.over) >= maxOverLegs {
		for k, at := range l.over {
			if now.Sub(at) > overLegKept { // it lasted that long, or ended that long ago
				delete(l.over, k)
			}
		}
	}
	if len(l.over) < maxOverLegs {
		l.over[c.Key] = c.Answered
	}
	l.mu.Unlock()
	withdrawServingLeg(l.cl, c)
	if l.placed.has(c.Key) {
		l.recount(c.Key)
	}
}

// mine reports whether a record hands the end of a leg to this process.
func (l *servingLegs) mine(rec dialogRecord) bool {
	return rec.Ending != nil && rec.Ending.Owner == l.cl.Name() && rec.Started.Equal(l.started)
}

func readLeg(it cluster.Item) (rec dialogRecord, ok bool) {
	return rec, it.Key != "" && !it.Del && json.Unmarshal(it.Data, &rec) == nil && rec.Call.Key == it.Key
}

// shared is a record as the S-CSCF takes it.
func (l *servingLegs) shared(rec dialogRecord) scscf.SharedLeg {
	leg := scscf.SharedLeg{Call: rec.Call, Trunk: rec.Trunk, Dialog: rec.Dialog, Answers: rec.Answers}
	if l.a.sharesCharging() {
		leg.Credit, leg.Accounting = rec.Credit, rec.Accounting
	}
	return leg
}

// replica is SCSCF.ReplicaDialog: a leg this node does not have, as its
// owner's guest or to take over.
func (l *servingLegs) replica(key string) (scscf.SharedLeg, bool) {
	it, _ := l.cl.Get(NSDlg, key)
	rec, ok := readLeg(it)
	if !ok || rec.Ending != nil || it.Expired(time.Now()) {
		return scscf.SharedLeg{}, false
	}
	switch {
	case it.Node == l.cl.Name():
		// This node does not have the leg: it has ended here, or this process
		// has started since. Records of earlier versions do not say when their
		// process started, but the item says when it was written.
		if rec.Started.Equal(l.started) || rec.Started.IsZero() && time.Unix(0, it.Rev).After(l.started) {
			return scscf.SharedLeg{}, false
		}
		rec.Call.Adopted = true
	case !rec.Started.IsZero() && legOwnerStands(l.cl, it.Node, rec.Started):
		// A node of an earlier version does not say when it started, and does
		// not act on an ending either: its legs are taken over.
		rec.Call.Guest = it.Node
	default:
		rec.Call.Adopted, rec.Call.Bequeathed = true, l.left(it.Node)
	}
	return l.shared(rec), true
}

// left reports whether a node has said goodbye.
func (l *servingLegs) left(node string) bool {
	m, _ := l.cl.Member(node)
	return m.State == "left"
}

// guestEnd is calls.Table.GuestEnd: a leg that this node carried along has
// ended here. It reports whether the leg's owner records that.
func (l *servingLegs) guestEnd(c calls.Call) bool {
	if c.Function != "scscf" || l.cl.Stopping() {
		return false // nobody would hear of it any more
	}
	return l.tell(c, legEnding{Code: c.Code, Reason: c.Reason, By: c.EndedBy, At: c.Ended})
}

// tell hands the end of a leg to its owner. It reports false when there is no
// owner to do anything about it.
func (l *servingLegs) tell(c calls.Call, e legEnding) (settled bool) {
	l.cl.Publish(NSDlg, c.Key, func() (any, time.Time, bool) {
		it, found := l.cl.Get(NSDlg, c.Key)
		if found && it.Del && c.Answered.Before(time.Unix(0, it.Rev)) {
			settled = true // the owner has recorded it meanwhile
			return nil, time.Time{}, false
		}
		rec, ok := readLeg(it)
		if !ok || !sameServingLeg(rec.Call, c) {
			return nil, time.Time{}, false
		}
		if rec.Ending != nil {
			settled = true // another node has told it
			return nil, time.Time{}, false
		}
		if e.Owner = it.Node; e.Owner == l.cl.Name() || rec.Started.IsZero() || !legOwnerStands(l.cl, e.Owner, rec.Started) {
			return nil, time.Time{}, false
		}
		settled = true
		rec.Ending = &e
		l.mu.Lock()
		l.handed[c.Key] = rec
		l.mu.Unlock()
		return rec, time.Unix(0, it.Exp), true
	})
	return settled
}

// record records the end of a leg whose owner did not get to it.
func (l *servingLegs) record(rec dialogRecord, e legEnding) {
	leg := l.shared(rec)
	leg.Call.Guest, leg.Call.Adopted = "", true
	l.a.S.EndShared(leg, e.Code, e.Reason, e.By, e.At)
}

// unknownBye is SCSCF.UnknownBye: a hang-up of a call this node knows nothing
// of has been passed on. This node may have just come back, or the call may
// have been answered an instant ago: when its record comes, the owner is told.
func (l *servingLegs) unknownBye(keys []string, m *sip.Message) {
	e := earlyBye{fromTag: m.FromTag(), toTag: m.ToTag(), at: time.Now()}
	l.mu.Lock()
	for k, old := range l.early {
		if len(l.early) < maxEarlyByes/2 {
			break
		}
		if e.at.Sub(old.at) > earlyByeKept {
			delete(l.early, k)
		}
	}
	for _, k := range keys {
		if len(l.early) < maxEarlyByes {
			l.early[k] = e
		}
	}
	l.mu.Unlock()
	for _, k := range keys { // it may have come meanwhile
		it, ok := l.cl.Get(NSDlg, k)
		if ok {
			l.hungUp(it)
		}
		if !ok || it.Del {
			l.endMedia(k)
		}
	}
}

// endMedia ends the audio of a leg whose hang-up passes, when this node has only
// that of it: the audio has come here with its address, and the core that set the
// leg up, and went on, has just ended it.
func (l *servingLegs) endMedia(key string) {
	r := l.a.relay.Load()
	if _, live := l.a.Calls.Get(key); r != nil && !live && r.Carries(key) {
		_, _ = r.Delete(context.Background(), key)
	}
}

// hungUp ends a leg whose hang-up came here before its record did.
func (l *servingLegs) hungUp(it cluster.Item) bool {
	rec, ok := readLeg(it)
	l.mu.Lock()
	e, early := l.early[it.Key]
	if early && ok {
		delete(l.early, it.Key)
	}
	l.mu.Unlock()
	c := rec.Call
	if !early || !ok || rec.Ending != nil || it.Node == l.cl.Name() && rec.Started.Equal(l.started) || time.Since(e.at) > earlyByeKept || e.at.Before(c.Answered) ||
		(e.fromTag != c.FromTag || e.toTag != c.ToTag) && (e.fromTag != c.ToTag || e.toTag != c.FromTag) {
		return false
	}
	end := legEnding{Code: 200, By: "callee", At: e.at}
	if e.fromTag == c.FromTag {
		end.By = "caller"
	}
	if !l.tell(c, end) {
		l.record(rec, end)
	}
	return true
}

// received acts on what another node says of a leg.
func (l *servingLegs) received(it cluster.Item) {
	a := l.a
	var live *calls.Call
	var here calls.Call
	isLive := a.Calls.Update(it.Key, func(c *calls.Call) { live, here = c, c.Bare() })
	if it.Del {
		l.endedElsewhere(it, live, here)
		return
	}
	rec, ok := readLeg(it)
	if !ok || l.hungUp(it) {
		return
	}
	if isLive && rec.Ending == nil && (here.Guest != "" || here.Adopted) {
		// A later owner and the surviving answer of a fork can change together.
		// Only the current publication can update them. Never copy a hang-up's
		// tag to make the hang-up itself match.
		var stop func()
		yielded := false
		l.cl.WithCurrent(it, func(cur cluster.Item) {
			a.Calls.Update(it.Key, func(c *calls.Call) {
				if c != live || cur.Node == "" {
					return
				}
				candidate := c.Bare()
				if c.Guest != "" {
					candidate.ToTag = rec.Call.ToTag
				}
				if !sameServingLeg(rec.Call, candidate) {
					return
				}
				switch {
				case c.Guest != "":
					c.ToTag, c.Data[core.DataAnswers] = candidate.ToTag, core.AnswersOf(rec.Answers)
				case c.Adopted:
					if a.sharesCharging() {
						stop = scscf.DetachCredit(c)
						yielded = true
					}
				default:
					return
				}
				c.Guest = cur.Node
				here = c.Bare()
			})
		})
		if stop != nil {
			stop()
		}
		if yielded && a.Rf != nil {
			a.Rf.LeaveLeg(here)
		}
	}
	isLive = isLive && sameServingLeg(rec.Call, here)
	l.mu.Lock()
	answered, over := l.over[it.Key]
	l.mu.Unlock()
	if over && !isLive && answered.Equal(rec.Call.Answered) {
		withdrawServingLeg(l.cl, rec.Call)
		return
	}
	if e := rec.Ending; e != nil {
		switch {
		case !l.mine(rec):
		case isLive:
			// This node may have left the leg to another by now, whose claim
			// the one that tells of the end had not heard, and has replaced.
			// The end is this node's to record all the same.
			a.Calls.EndHandedAt(live, rec.Call, e.Code, e.Reason, e.By, e.At)
		case over:
			// It ended here at the same moment, and has been recorded. The
			// record that says otherwise goes, or its writer would take it
			// for lost with this node one day.
			withdrawServingLeg(l.cl, rec.Call)
		default:
			l.record(rec, *e)
		}
		return
	}
	l.mu.Lock()
	h, handed := l.handed[it.Key]
	l.mu.Unlock()
	if handed && sameServingLeg(h.Call, rec.Call) {
		// The owner has shared the leg once more before it heard of the end.
		l.tell(h.Call, *h.Ending)
		return
	}
	if isLive && here.Guest == "" && !here.Adopted {
		// This node set the leg up and still has all of it. Whoever took it
		// over could not see this node: it hears that the leg is not gone.
		a.S.ReclaimCredit(it.Key, rec.Credit)
		a.publishServingLeg(l.cl, here, l.started)
	}
}

// endedElsewhere lets go of a leg that has ended at another node, which has
// recorded it. This node was its guest, or could not hear that node when it
// took the leg over, or it is of an earlier version and does not ask whose leg
// it is. A second record would be wrong, and hours too long.
func (l *servingLegs) endedElsewhere(it cluster.Item, live *calls.Call, here calls.Call) {
	at := time.Unix(0, it.Rev)
	var release func()
	l.cl.WithDeletion(it, func(cluster.Item) {
		l.mu.Lock()
		if h, ok := l.handed[it.Key]; ok && h.Call.Answered.Before(at) {
			delete(l.handed, it.Key)
		}
		l.mu.Unlock()
		if live == nil || here.Key != it.Key || here.Function != "scscf" || here.Answered.IsZero() || !here.Answered.Before(at) || here.Created.After(at) {
			return
		}
		release, _ = l.a.Calls.DetachServing(live, here, at)
	})
	if release == nil {
		return
	}
	// Only the removed call's resources may be relinquished. A replacement
	// may already have the same key. Run cleanup outside the namespace lock.
	if l.a.sharesCharging() {
		if stop := scscf.DetachCredit(live); stop != nil {
			stop()
		}
		if l.a.Rf != nil {
			l.a.Rf.LeaveLeg(here)
		}
	}
	release()
	if l.a.Rf != nil {
		here.Ended = at
		l.a.Rf.Ended(here)
	}
}

// membersChanged takes over what belonged to nodes that have gone: the ends
// handed to them, which they may not have recorded, and the legs that this node
// carries along for them. When several nodes carry a leg along, each claims it,
// and the latest claim stands (received).
func (l *servingLegs) membersChanged() {
	l.mu.Lock()
	var lost []dialogRecord
	for key, rec := range l.handed {
		if !legOwnerStands(l.cl, rec.Ending.Owner, rec.Started) {
			lost = append(lost, rec)
			delete(l.handed, key)
		}
	}
	l.mu.Unlock()
	for _, rec := range lost {
		l.record(rec, *rec.Ending)
	}
	l.later(func() { l.countPlaced(false) })
	for _, c := range l.a.Calls.Live() {
		if c.Function != "scscf" || c.Guest == "" {
			continue
		}
		if leg, ok := l.replica(c.Key); ok && leg.Call.Guest == "" && sameServingLeg(leg.Call, c) {
			l.a.S.Inherit(leg)
		}
	}
}
