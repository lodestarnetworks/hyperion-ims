package app

import (
	"bytes"
	"slices"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
)

// Calls that other cores have placed at a trunk.
//
// All calls to a carrier whose trunk is at a floating address leave from the core
// that holds it, and that core counts them for the trunk's limit (max_calls). When
// the address moves the calls go on, and the carrier goes on counting them. So the
// core that has the address then counts those as well that others have placed, by
// their shared records, until each has ended or has become this core's own. In doubt
// a call does not count: the carrier can refuse one too many, but a place that nobody
// uses would keep others from calling.

// placedCalls are the legs of other cores that count at this core's trunks.
type placedCalls struct {
	mu   sync.Mutex
	legs map[string]func() // by key, with what gives the leg's place back
}

func (p *placedCalls) has(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.legs[key]
	return ok
}

// trunkMark is in the record of a leg to a carrier (dialogRecord.Trunk).
var trunkMark = []byte(`"trunk":{`)

// placedElsewhere reports whether a changed record can make a difference to what
// counts here.
func (l *servingLegs) placedElsewhere(it cluster.Item) bool {
	return l.placed.has(it.Key) || !it.Del && bytes.Contains(it.Data, trunkMark) && len(l.a.heldAddrs()) > 0
}

// recount looks at a leg again whose record has changed.
func (l *servingLegs) recount(key string) {
	l.later(func() {
		if s := l.a.carrierReleases; s != nil {
			it, _ := l.cl.Get(NSDlg, key)
			if rec, ok := readLeg(it); ok && s.resumeCarrier(it, rec) {
				l.uncount(key)
				return
			}
		}
		l.count(key, false)
	})
}

// count has a leg count from now on, or no longer, as its record says by now. One
// whose core has gone begins to count only when up says that the call goes on: nobody
// may ever tell of its end.
func (l *servingLegs) count(key string, up bool) {
	l.placed.mu.Lock()
	defer l.placed.mu.Unlock()
	it, _ := l.cl.Get(NSDlg, key)
	rec, ok := readLeg(it)
	here, live := l.a.Calls.Snapshot(key)
	due := ok && rec.Trunk != nil && rec.Ending == nil && !it.Expired(time.Now()) && !(live && here.Guest == "") && l.a.S.PlacesFor(rec.Trunk.Trunk)
	release, counted := l.placed.legs[key]
	switch {
	case due && !counted && (up || legOwnerStands(l.cl, it.Node, rec.Started)):
		if release := l.a.S.HoldPlace(rec.Trunk.Trunk); release != nil {
			l.placed.legs[key] = release
		}
	case !due && counted:
		delete(l.placed.legs, key)
		release()
	}
}

// uncount has a leg count no longer, whatever its record says.
func (l *servingLegs) uncount(key string) {
	l.placed.mu.Lock()
	defer l.placed.mu.Unlock()
	if release := l.placed.legs[key]; release != nil {
		delete(l.placed.legs, key)
		release()
	}
}

// trunksMoved has the calls counted again, as a floating address has come here or
// has gone.
func (a *App) trunksMoved() {
	if l := a.legs; l != nil {
		l.later(func() { l.countPlaced(true) })
	}
}

// countPlaced goes through the shared records, or without all only through those
// that count here. Of the calls whose core has gone it asks the nodes which go on, as
// closeLost does later: a phone that hangs up may find nobody who knows its call.
func (l *servingLegs) countPlaced(all bool) {
	l.placed.mu.Lock()
	keys := make([]string, 0, len(l.placed.legs))
	for key := range l.placed.legs {
		keys = append(keys, key)
	}
	l.placed.mu.Unlock()
	if all && len(l.a.heldAddrs()) > 0 {
		for _, it := range l.cl.Items(NSDlg) {
			if !it.Del && bytes.Contains(it.Data, trunkMark) {
				keys = append(keys, it.Key)
			}
		}
	}
	var lost []lostLeg
	for _, key := range keys {
		it, _ := l.cl.Get(NSDlg, key)
		if rec, ok := readLeg(it); ok && !legOwnerStands(l.cl, it.Node, rec.Started) {
			if s := l.a.carrierReleases; s != nil && s.resumeCarrier(it, rec) {
				l.uncount(key)
				continue
			}
			lost = append(lost, lostLeg{rec: rec})
			continue
		}
		l.count(key, false)
	}
	for batch := range slices.Chunk(lost, lostCallBatch) {
		up, sure := l.inProgress(l.cl.Members(), batch)
		for _, x := range batch {
			if key := x.rec.Call.Key; up[x.rec.Call.CallID] {
				l.count(key, true)
			} else if sure {
				l.uncount(key)
			}
		}
	}
}
