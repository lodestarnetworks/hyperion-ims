package registrar

import (
	"testing"
	"time"
)

func TestStaleRestorationLeavesNewBinding(t *testing.T) {
	store := New()
	req := Registration{IMPI: "unity", IMPU: "sip:test@example.invalid", Contacts: []*Contact{{URI: "sip:u@127.0.0.1", Expires: time.Now().Add(time.Hour)}}}
	old, _ := store.Save(req)
	req.Contacts[0].Expires = time.Now().Add(2 * time.Hour)
	newer, _ := store.Save(req)
	if _, applied := store.UnregisterForRestoration(old); applied {
		t.Fatal("old restoration overwrote a refresh")
	}
	got, found := store.Get(req.IMPU)
	if !found || !got.Updated.Equal(newer.Updated) || len(got.Contacts) != 1 || got.State != "registered" {
		t.Fatal("newer binding changed")
	}
}
