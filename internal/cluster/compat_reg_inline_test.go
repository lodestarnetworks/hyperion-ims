package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// compatLargeRegistration is a registration as the registrar replicates
// it, made large by a very large user profile from the HSS.
func compatLargeRegistration(t *testing.T) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]any{"impu": "sip:+447700900123@ims.example.org", "state": "registered",
		"profile": strings.Repeat("x", 40<<10)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// compatHolds reports whether the checkpoint at path holds the item ns/key.
func compatHolds(t *testing.T, path, ns, key string) bool {
	t.Helper()
	f, _ := readEarlier(t, path)
	for _, it := range f.Items {
		if it.NS == ns && it.Key == key {
			return true
		}
	}
	return false
}

// compatHasFile reports whether the item ns/key has a file of its own.
func compatHasFile(t *testing.T, path, ns, key string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(largeDir(path), largeName(ns, key)))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// TestCompatRegistrationsStayInline (R11-COMPAT-REG-INLINE): programs on
// the node read the registrations from replica.json and count them
// against the registrar's metrics. A registration larger than a
// large item stays in the checkpoint the node writes as it runs, while a
// voicemail item of that size goes to a file of its own, and both load
// back. A registration that an earlier build put in a file of its own
// comes back into the checkpoint.
func TestCompatRegistrationsStayInline(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "replica.json")
	regKey, vmKey := "sip:+447700900123@ims.example.org", "box|1"
	reg := Item{NS: "reg", Key: regKey, Rev: 10, Node: "first", Data: compatLargeRegistration(t), Exp: now.Add(time.Hour).UnixNano()}
	vm := Item{NS: "vma", Key: vmKey, Rev: 11, Node: "first", Data: recording(40 << 10)}
	if len(reg.Data) <= largeItem || len(vm.Data) <= largeItem {
		t.Fatalf("items of %d and %d bytes are not large", len(reg.Data), len(vm.Data))
	}
	s := newStore()
	s.setIfNewer(reg)
	s.setIfNewer(vm)
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	if _, raw := readEarlier(t, path); raw["large"] != true {
		t.Fatalf("the checkpoint does not leave out the large items: %v", raw["large"])
	}
	if !compatHolds(t, path, "reg", regKey) || compatHasFile(t, path, "reg", regKey) {
		t.Fatal("the large registration left replica.json")
	}
	if compatHolds(t, path, "vma", vmKey) || !compatHasFile(t, path, "vma", vmKey) {
		t.Fatal("the large voicemail item stayed in replica.json")
	}
	restored := newStore()
	if n, rev, err := restored.load(path, now); err != nil || n != 2 || rev != 11 {
		t.Fatalf("loaded %d items, rev %d: %v", n, rev, err)
	}
	for _, want := range []Item{reg, vm} {
		got, ok := restored.get(want.NS, want.Key)
		if !ok || got.Rev != want.Rev || string(got.Data) != string(want.Data) {
			t.Fatalf("%s/%s did not load back", want.NS, want.Key)
		}
	}

	// The checkpoint written at the stop holds both, and still no file for
	// the registration.
	if err := restored.save(path, true); err != nil {
		t.Fatal(err)
	}
	if !compatHolds(t, path, "reg", regKey) || !compatHolds(t, path, "vma", vmKey) || compatHasFile(t, path, "reg", regKey) {
		t.Fatal("the full checkpoint lost an item, or wrote the registration a file")
	}

	// A build that kept large registrations in files of their own left
	// one there, out of its checkpoint.
	dir := filepath.Join(t.TempDir(), "earlier")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	earlier := filepath.Join(dir, "replica.json")
	if _, err := writeCheckpoint(earlier, replicaFile{Version: 1, Saved: now, Large: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(largeDir(earlier), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeItemFile(largeDir(earlier), largeName("reg", regKey), reg); err != nil {
		t.Fatal(err)
	}
	moved := newStore()
	if n, _, err := moved.load(earlier, now); err != nil || n != 1 {
		t.Fatalf("loaded %d items: %v", n, err)
	}
	if err := moved.save(earlier, false); err != nil {
		t.Fatal(err)
	}
	if !compatHolds(t, earlier, "reg", regKey) || compatHasFile(t, earlier, "reg", regKey) {
		t.Fatal("the registration did not come back into replica.json")
	}
}
