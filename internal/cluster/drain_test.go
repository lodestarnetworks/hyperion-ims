package cluster

import (
	"path/filepath"
	"testing"
	"time"
)

func TestQueuedRegistrationBeforeGoodbye(t *testing.T) {
	d := t.TempDir()
	da, db := filepath.Join(d, "first"), filepath.Join(d, "second")
	if err := Init(da, "unit", "first"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "first", "site-a"), "scscf")
	join(t, a, db, "second")
	b, records := start(t, opts(db, "second", "site-b"), "scscf")
	eventually(t, "visible", func() bool { return a.Alive("second") && b.Alive("first") })
	if _, err := a.Put("reg", "last", map[string]string{"contact": "registered"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	a.Stop()
	eventually(t, "departure", func() bool { return !b.Alive("first") })
	if _, ok := records.get("reg/last"); !ok {
		t.Fatal("last registration lost on graceful departure")
	}
}
