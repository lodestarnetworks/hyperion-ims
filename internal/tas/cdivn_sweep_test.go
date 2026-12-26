package tas

import (
	"testing"
	"time"
)

// TestCDIVExpiredSubscriptionsRemoved (TAS-10): diversion notification
// subscriptions that were not refreshed leave the table and their dialogs
// end, whether the sweep or a diversion finds them first.
func TestCDIVExpiredSubscriptionsRemoved(t *testing.T) {
	server := testUtDocument(t)
	now := time.Now()
	sub := func(key string, left time.Duration) *cdivSub {
		d := server.newDialog("cdivn")
		server.track(d)
		s := &cdivSub{d: d, key: key, created: now, expires: now.Add(left)}
		if old := server.cdiv.add(s); old != nil {
			t.Fatalf("a subscription replaced with room left")
		}
		return s
	}
	live := sub("447700900101", time.Hour)
	lapsed := sub("447700900101", -time.Second)
	other := sub("447700900102", -time.Second)
	if live.d.counted.Load() || !live.d.subscription() {
		t.Fatal("a subscription counted as a session")
	}

	// A diversion for the first subscriber finds one live subscription
	// and drops the lapsed one.
	if got := server.cdiv.of("447700900101"); len(got) != 1 || got[0] != live {
		t.Fatalf("live subscriptions: %v", got)
	}
	if !lapsed.d.done() {
		t.Fatal("the lapsed subscription's dialog was kept")
	}
	// The sweep takes the other subscriber's.
	gone := server.cdiv.expired(now, server.Log)
	if len(gone) != 1 || gone[0] != other {
		t.Fatalf("expired: %v", gone)
	}
	server.cdiv.mu.Lock()
	n := len(server.cdiv.subs)
	server.cdiv.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d subscribers left in the table, want 1", n)
	}
	if server.Dialogs() != 2 {
		t.Fatalf("%d dialogs, want the live one and the one being ended", server.Dialogs())
	}
}
