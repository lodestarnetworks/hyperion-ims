package media

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
)

// Exercise a large promotion without binding sockets for every leg.
func activationCopies() (*Relay, netip.Addr, []string) {
	addr := netip.MustParseAddr("192.0.2.20")
	r := &Relay{sessions: make(map[string]*session)}
	keys := make([]string, 2000)
	for i := range keys {
		key := fmt.Sprintf("leg-%04d", i)
		s := &session{relay: r, key: key, floatAddr: addr}
		s.standby.Store(true)
		r.sessions[key] = s
		r.standbys++
		keys[i] = key
	}
	return r, addr, keys
}

func TestRelayActivationNotifications(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, addr, keys := activationCopies()
		resume := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(resume) })
		defer unblock()
		entered := make(chan string, len(keys))
		r.OnChange = func(key string, deleted bool) {
			if deleted {
				t.Error("activation reported a deletion")
			}
			entered <- key
			<-resume
		}
		got := r.Activate(addr)
		if !slices.Equal(got, keys) {
			t.Fatal("wrong promotion list")
		}
		synctest.Wait()
		if len(entered) != activationWorkers {
			t.Fatalf("got %d concurrent callbacks, want %d", len(entered), activationWorkers)
		}
		clear(got) // the caller owns this slice even while publishers wait
		var seen []string
		for len(entered) > 0 {
			seen = append(seen, <-entered)
		}
		// Two sessions cease to be live while still in the queue.
		waiting := slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return slices.Contains(seen, k) })
		r.mu.Lock()
		delete(r.sessions, waiting[0])
		r.sessions[waiting[1]].standby.Store(true)
		r.standbys++
		r.mu.Unlock()
		unblock()
		synctest.Wait()
		close(entered)
		for key := range entered {
			seen = append(seen, key)
		}
		slices.Sort(seen)
		want := slices.DeleteFunc(keys, func(k string) bool { return k == waiting[0] || k == waiting[1] })
		if !slices.Equal(seen, want) {
			t.Fatal("expected exactly one callback per still active key")
		}
	})
}

func TestRelayActivationCallbackIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, addr, keys := activationCopies()
		// Block the first callback in one stripe. Let the first callback
		// in another stripe panic, then check the rest of its work ran.
		var groups [len(r.notify)][]string
		for _, key := range keys {
			i := r.changeStripe(key)
			groups[i] = append(groups[i], key)
		}
		var blocked, failed []string
		for _, group := range groups {
			if len(group) > 1 {
				if blocked == nil {
					blocked = group
				} else {
					failed = group
					break
				}
			}
		}
		if failed == nil {
			t.Fatal("fixture needs two populated notification stripes")
		}
		resume := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(resume) })
		defer unblock()
		entered := make(chan string, len(keys))
		r.OnChange = func(key string, _ bool) {
			if key == blocked[0] {
				<-resume
			}
			entered <- key
			if key == failed[0] {
				panic("one failed activation callback")
			}
		}
		r.Activate(addr)
		synctest.Wait()
		if n := len(entered); n != len(keys)-len(blocked) {
			t.Fatalf("unrelated notifications stalled, got %d of %d", n, len(keys)-len(blocked))
		}
		unblock()
		synctest.Wait()
		if len(entered) != len(keys) {
			t.Fatalf("only %d of %d callbacks ran", len(entered), len(keys))
		}
	})
}
