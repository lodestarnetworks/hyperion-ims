package cluster

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// Exercise the receive path directly as well as the app's on-disk heal.
// A legacy repair can span several batches. Even a temporary reinstallation
// followed by correction would expose the old phone to an incoming call.
func TestWithdrawalReplayAcrossRepairBatches(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, "withdraw", "receiver"); err != nil {
		t.Fatal(err)
	}
	c, err := New(opts(dir, "receiver", "lab"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	const key = "sip:+447700900101@ims.example.test"
	base := time.Now().Add(-time.Minute).UnixNano()
	record := func(rev int64, writer, contact string) Item {
		it := Item{NS: "reg", Key: key, Rev: base + rev, Node: writer, Exp: time.Now().Add(time.Hour).UnixNano(), Del: contact == ""}
		if !it.Del {
			it.Data, _ = json.Marshal(map[string]string{"contact": contact})
		}
		return it
	}
	old := record(1, "west", "phone-1")
	conflict := record(2, "north", "phone-2")
	tomb := record(3, "east", "")
	fresh := record(4, "south", "phone-3")
	var applied []int64
	c.Handle("reg", func(it Item) { applied = append(applied, it.Rev-base) })
	c.applyItems([]Item{old, tomb})
	delayed := make([]Item, 0, repairBatch+3)
	for range repairBatch - 1 {
		delayed = append(delayed, old)
	}
	delayed = append(delayed, conflict, conflict, tomb, old)
	c.applyItems(delayed)
	got, ok := c.Get("reg", key)
	if !ok || !got.Del || got.Rev != tomb.Rev || !slices.Equal(applied, []int64{1, 3}) {
		t.Fatalf("withdrawal lost or stale contact delivered: revisions %v", applied)
	}
	c.applyItems([]Item{fresh})
	c.applyItems(delayed)
	got, ok = c.Get("reg", key)
	if !ok || got.Del || got.Rev != fresh.Rev || !slices.Equal(applied, []int64{1, 3, 4}) {
		t.Fatalf("delayed deletion displaced fresh contact: revisions %v", applied)
	}
}
