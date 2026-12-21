package accounts

import (
	"path/filepath"
	"testing"
	"time"
)

// register appends a newly refreshed Contact to the end of a.binds[user]
// and drops the oldest from the front when max_contacts is reached.
// A newer desk phone can have a shorter lease than the older phone.
func TestCheckpointKeepsContactEvictionOrder(t *testing.T) {
	now := time.Now()
	const user = "desk"
	const first = "sip:desk@192.0.2.10:5060"
	const newest = "sip:desk@192.0.2.11:5060"
	a := loadBindings(t, []Binding{
		{User: user, Contact: first, Proto: "UDP", Expires: now.Add(time.Hour)},
		{User: user, Contact: newest, Proto: "UDP", Expires: now.Add(10 * time.Minute)},
	})
	defer a.Close()
	before := a.binds[user]
	if len(before) != 2 || before[0].Contact != first || before[1].Contact != newest {
		t.Fatal("fixture registration order incorrect")
	}
	a.save()
	if status := a.SnapshotStatus(); status.Publications != 1 || status.Failures != 0 {
		t.Fatalf("snapshot failed: %+v", status)
	}
	b, err := New(nil, filepath.Dir(a.snapPath))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	after := b.binds[user]
	if len(after) != 2 {
		t.Fatalf("reloaded %d contacts, want 2", len(after))
	}
	if after[0].Contact != first || after[1].Contact != newest {
		t.Fatalf("at max_contacts=2 the next REGISTER will evict %s instead of the oldest contact %s", after[0].Contact, first)
	}
}

// Updating the older phone's media capability replaces its binding in
// the expiry heap, but does not count as a REGISTER refresh.
func TestCheckpointOrderAfterMediaUpdate(t *testing.T) {
	now := time.Now()
	const desk = "sip:desk@192.0.2.1"
	const mobile = "sip:mobile@192.0.2.2"
	a := loadBindings(t, []Binding{
		{User: "one", Contact: desk, Proto: "UDP", Expires: now.Add(time.Hour)},
		{User: "two", Contact: "sip:other@192.0.2.3", Proto: "UDP", Expires: now.Add(2 * time.Hour)},
		{User: "one", Contact: mobile, Proto: "UDP", Expires: now.Add(10 * time.Minute)},
	})
	defer a.Close()
	a.noteSRTP("<" + desk + ">")
	var contacts []*Binding
	for _, b := range a.liveBindings(false) {
		if b.User == "one" {
			contacts = append(contacts, b)
		}
	}
	if len(contacts) != 2 || contacts[0].Contact != desk || !contacts[0].SRTP || contacts[1].Contact != mobile {
		t.Fatal("media update changed the checkpoint's registration order or lost SRTP")
	}
	a.expire(now.Add(15 * time.Minute))
	if left := a.liveBindings(false); len(left) != 2 || a.bindingFor(mobile) != nil || a.bindingFor(desk) == nil {
		t.Fatal("checkpoint capture disturbed lease expiry or lost a single-contact account")
	}
}
