package app

import (
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
)

func identityFixture(t *testing.T) (*servingLegs, calls.Call) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "a")
	if err := cluster.Init(dir, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	n := startLegNode(t, dir, "a")
	now := time.Now().UTC()
	return n.legs, calls.Call{Key: legKey, CallID: "call-1", Function: "scscf", Leg: "orig", Created: now.Add(-3 * time.Second), Answered: now.Add(-time.Second), State: "answered", FromTag: "f", ToTag: "first", Guest: "b"}
}

func putIdentity(t *testing.T, l *servingLegs, rec dialogRecord) cluster.Item {
	t.Helper()
	it, err := l.cl.Put(NSDlg, legKey, rec, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func TestServingIdentityHandback(t *testing.T) {
	l, c := identityFixture(t)
	tab := l.a.Calls
	live := tab.Start(&c)
	rec := dialogRecord{Call: c.Bare(), Started: l.started, Answers: []string{"first", "second"}}
	rec.Call.Guest = ""
	rec.Call.ToTag = "second"
	rec.Ending = &legEnding{Owner: l.cl.Name(), At: time.Now().UTC(), Code: 200, By: "callee"}
	l.received(putIdentity(t, l, rec))
	if _, ok := tab.EndHandedAt(live, rec.Call, 200, "", "callee", time.Now()); ok {
		t.Fatal("accepted wrong winning tag")
	}
	rec.Ending = nil
	rec.Call.Created = rec.Call.Created.Add(-time.Second)
	l.received(putIdentity(t, l, rec))
	here, ok := tab.Snapshot(legKey)
	if !ok || here.Guest != "b" || here.ToTag != "first" || len(tab.Recent(2, "")) != 0 {
		t.Fatal("stale update or end changed a guest")
	}
	rec.Call.Created = here.Created
	stale := putIdentity(t, l, rec)
	rec.Call.ToTag = "third"
	rec.Answers = []string{"first", "third"}
	newest := putIdentity(t, l, rec)
	l.received(newest)
	l.received(stale)
	here, ok = tab.Snapshot(legKey)
	if !ok || here.Guest != newest.Node || here.ToTag != "third" || len(tab.Value(legKey, core.DataAnswers).(core.Answers)) != 2 {
		t.Fatal("current winner and owner did not travel together")
	}
	rec.Ending = &legEnding{Owner: l.cl.Name(), At: time.Now().UTC(), Code: 200, By: "callee"}
	l.received(putIdentity(t, l, rec))
	if _, live := tab.Get(legKey); live || len(tab.Recent(2, "")) != 1 {
		t.Fatal("matching handback did not settle once")
	}
}

func TestServingIdentityTombstone(t *testing.T) {
	l, c := identityFixture(t)
	tab := l.a.Calls
	first := tab.Start(&c)
	here := first.Bare()
	if !tab.Drop(legKey, first, time.Now()) {
		t.Fatal("failed to remove old guest")
	}
	replacement := here
	replacement.Created = time.Now().UTC()
	replacement.State = "setup"
	replacement.Answered = time.Time{}
	replacement.Guest = ""
	next := tab.Start(&replacement)
	l.cl.Delete(NSDlg, legKey)
	del, _ := l.cl.Get(NSDlg, legKey)
	if !del.Del {
		t.Fatal("missing tombstone")
	}
	l.endedElsewhere(del, first, here)
	l.received(del)
	if current, _ := tab.Get(legKey); current != next {
		t.Fatal("deleted a replacement in setup")
	}
	tab.Update(legKey, func(c *calls.Call) { c.Answered = here.Answered; c.State = "answered" })
	putIdentity(t, l, dialogRecord{Call: here})
	l.received(del)
	if current, _ := tab.Get(legKey); current != next {
		t.Fatal("applied superseded deletion")
	}
	l.cl.Delete(NSDlg, legKey)
	fresh, _ := l.cl.Get(NSDlg, legKey)
	l.received(fresh)
	if _, live := tab.Get(legKey); live || len(tab.Recent(2, "")) != 0 {
		t.Fatal("current deletion must clean up without another record")
	}
}
