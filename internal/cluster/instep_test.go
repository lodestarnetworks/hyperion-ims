package cluster

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// TestInStep: a node that has come back is in step with another one when it has
// all that the other had, also while the other goes on changing it.
func TestInStep(t *testing.T) {
	const ns, items = InMemory + "phones", 3000
	root := t.TempDir()
	da, db := filepath.Join(root, "a"), filepath.Join(root, "b")
	if err := Init(da, "uk", "man-1"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "man-1", "manchester"), "pcscf")
	join(t, a, db, "lon-1")
	name := func(i int) string { return fmt.Sprintf("phone %d", i) }
	put := func(i, n int) {
		if _, err := a.Put(ns, name(i), n, time.Time{}); err != nil {
			t.Error(err)
		}
	}
	for i := range items {
		put(i, 0)
	}
	b, _ := start(t, opts(db, "lon-1", "london"), "pcscf")
	inStep := func(namespaces ...string) bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		return b.InStep(ctx, "man-1", namespaces...)
	}
	if inStep(ns) {
		t.Fatal("in step with a node that it is not linked to yet")
	}
	// While the node cannot take anything in, it lacks what the other one has.
	b.nsLock(ns, true).Lock()
	eventually(t, "the link", func() bool { return b.Alive("man-1") })
	for range 20 {
		if inStep(ns) {
			t.Fatal("in step without anything that the other node has")
		}
		time.Sleep(5 * time.Millisecond)
	}
	b.nsLock(ns, false).Unlock()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for n := 1; ; n++ {
			for i := range items {
				select {
				case <-stop:
					return
				case <-time.After(200 * time.Microsecond):
					put(i, n)
				}
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	eventually(t, "the node in step", func() bool {
		if !inStep(ns) {
			return false
		}
		for i := range items {
			if _, ok := b.Get(ns, name(i)); !ok {
				t.Fatalf("in step without %q", name(i))
			}
		}
		return true
	})
	if !inStep(ns) {
		t.Error("it has fallen out of step with the link up")
	}

	// It does not take a silence for an answer.
	a.SetLocal([]string{"pcscf"}, nil, []string{ns}, "")
	if inStep(ns, InMemory+"calls") {
		t.Error("in step in what the other node does not keep")
	}
	a.hmu.Lock()
	delete(a.rpcs, partsRPC)
	a.hmu.Unlock()
	if inStep("another") {
		t.Error("in step with a node of an earlier version, which does not say what it has")
	}
	if b.InStep(t.Context(), "nobody", ns) {
		t.Error("in step with a node that there is not")
	}
	// After a break it has to compare again.
	b.mu.RLock()
	l := b.links["man-1"]
	b.mu.RUnlock()
	l.close("test")
	eventually(t, "a new link", func() bool {
		b.mu.RLock()
		defer b.mu.RUnlock()
		return b.links["man-1"] != nil && b.links["man-1"] != l
	})
	if inStep(ns) {
		t.Error("in step over a new link without asking")
	}
}
