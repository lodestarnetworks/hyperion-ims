package cluster

import (
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestDeleteCurrentGuard(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, "guard", "writer-a"); err != nil {
		t.Fatal(err)
	}
	c, err := New(opts(dir, "writer-a", "test"))
	if err != nil {
		t.Fatal(err)
	}
	put := func(value string, exp time.Time) Item {
		t.Helper()
		it, err := c.Put("dialogs", "reused-key", value, exp)
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	unchanged := func(t *testing.T, want Item) {
		t.Helper()
		if got, ok := c.Get(want.NS, want.Key); !ok || !reflect.DeepEqual(got, want) {
			t.Fatalf("guard changed stored revision: got %+v want %+v", got, want)
		}
	}
	expired := put("expired", time.Now().Add(-time.Hour))
	if c.DeleteCurrent(expired) {
		t.Fatal("expired item consumed")
	}
	unchanged(t, expired)

	until := time.Now().Add(time.Hour)
	old := put("first", until)
	current := put("replacement", until)
	for _, tc := range []struct {
		name string
		edit func(*Item)
	}{
		{"stale", func(i *Item) { *i = old }},
		{"other writer at identical revision", func(i *Item) { i.Node = "writer-b" }},
		{"unknown key", func(i *Item) { i.Key = "missing" }},
		{"unknown namespace", func(i *Item) { i.NS = "elsewhere" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected := current
			tc.edit(&expected)
			if c.DeleteCurrent(expected) {
				t.Fatal("unexpected deletion")
			}
			unchanged(t, current)
		})
	}

	const workers = 32
	start := make(chan struct{})
	results := make(chan bool, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			results <- c.DeleteCurrent(current)
		})
	}
	close(start)
	wg.Wait()
	close(results)
	wins := 0
	for won := range results {
		if won {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("got %d successful claimants, want exactly 1", wins)
	}
	deleted, ok := c.Get(current.NS, current.Key)
	if !ok || !deleted.Del || !deleted.Newer(current) || deleted.Node != c.Name() || len(deleted.Data) != 0 || deleted.Exp <= time.Now().UnixNano() {
		t.Fatalf("expected a newer local tombstone without old data, got %+v", deleted)
	}
	if c.DeleteCurrent(current) || c.DeleteCurrent(deleted) {
		t.Fatal("same revision consumed twice")
	}
	unchanged(t, deleted)
	reused := put("new call", until)
	if c.DeleteCurrent(current) || c.DeleteCurrent(deleted) {
		t.Fatal("an old claim removed a reused key")
	}
	unchanged(t, reused)
}
