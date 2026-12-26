package tas

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

func BenchmarkTASCallTables(b *testing.B) {
	for _, n := range []int{1000, 50000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			busy := busyTable{calls: map[string]busyEntry{}}
			var calls proxiedTable
			for i := range n {
				id := fmt.Sprint(i)
				busy.start(id, id)
				calls.put(id+"|o", &proxiedCall{since: time.Now()})
			}
			b.Run("busy", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if busy.active("500") != 1 {
						b.Fatal("missing busy")
					}
				}
			})
			b.Run("cycle", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					busy.start("cycle", "caller")
					busy.start("cycle", "callee")
					calls.put("cycle|o", &proxiedCall{})
					calls.put("cycle|t", &proxiedCall{})
					busy.end("cycle")
					calls.drop("cycle")
				}
			})
		})
	}
}

func TestBusyIndexLifetimes(t *testing.T) {
	b := busyTable{calls: map[string]busyEntry{}}
	changes, local := 0, 0
	b.onChange = func(key string, started bool) {
		if started {
			changes++
		} else {
			changes--
		}
		_ = b.active(key) // callbacks must be outside the critical section
	}
	b.onLocal = func(id, key string, started bool) {
		if started {
			local++
		} else {
			local--
		}
	}
	b.start("a", "alice")
	b.start("a", "bob")
	b.start("a", "bob")
	b.start("a|other", "bob")
	b.remote("x|alice", "alice", "second", true)
	b.remote("x|alice", "alice", "second", true)
	b.remote("z|alice", "alice", "third", true)
	if changes != 5 || local != 3 || b.users() != 2 || b.active("alice") != 3 || b.active("bob") != 2 {
		t.Fatal("duplicate or missed legs")
	}
	b.end("a")
	b.end("a")
	b.end("x")
	if changes != 3 || local != 1 || b.active("bob") != 1 || b.active("alice") != 2 {
		t.Fatal("unrelated leg removed")
	}
	b.remote("x|alice", "", "different", false)
	b.dropNode("third")
	if b.active("alice") != 1 || b.users() != 2 {
		t.Fatal("peer failure lost another node's call")
	}
	b.remote("x|alice", "", "second", false)
	b.sweep(time.Now().Add(time.Hour), time.Minute, nil)
	if changes != 0 || local != 0 || b.users() != 0 || len(b.byCall) != 0 || len(b.calls) != 0 {
		t.Fatal("leaked call index or notifications")
	}
}

func TestProxiedCallExactID(t *testing.T) {
	var calls proxiedTable
	for _, id := range []string{"a|o", "a|t", "a|other|o"} {
		calls.put(id, &proxiedCall{since: time.Now()})
	}
	if len(calls.byCallID("a")) != 2 {
		t.Fatal("wrong dialog sides")
	}
	calls.drop("a")
	if len(calls.byCallID("a")) != 0 || len(calls.byCallID("a|other")) != 1 {
		t.Fatal("wrong deletion")
	}
	calls.sweep(time.Now().Add(time.Hour), time.Minute)
	if len(calls.byCallID("a|other")) != 0 {
		t.Fatal("expiration failed")
	}
}
