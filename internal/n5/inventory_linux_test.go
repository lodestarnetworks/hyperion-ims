//go:build linux

package n5

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const inventorySID = "n5-123456789012345678901234"

func inventoryOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func inventoryFixture(t *testing.T) (string, string) {
	t.Helper()
	data := t.TempDir()
	store := filepath.Join(data, "n5-reservations")
	inventoryOK(t, os.Mkdir(store, 0700))
	return data, store
}

func TestN5InventoryMetadataOnly(t *testing.T) {
	data, store := inventoryFixture(t)
	record := filepath.Join(store, inventorySID+".json")
	pending := filepath.Join(store, "."+inventorySID+".json.pending-123")
	// Deliberately not grant JSON. A metadata scan must not decode it.
	const body = "opaque private resource"
	inventoryOK(t, os.WriteFile(record, []byte(body), 0600))
	inventoryOK(t, os.WriteFile(pending, nil, 0600))
	inventoryOK(t, os.WriteFile(filepath.Join(store, "foreign"), []byte("x"), 0600))
	metadata := func(path string) (st unix.Stat_t) {
		t.Helper()
		inventoryOK(t, unix.Lstat(path, &st))
		return st
	}
	// A normal read would advance these old access times under relatime.
	before := make(map[string]unix.Stat_t)
	for _, path := range []string{data, store, record, pending} {
		inventoryOK(t, os.Chtimes(path, time.Unix(10, 0), time.Unix(20, 0)))
		before[path] = metadata(path)
	}
	want := ReservationInventory{Verdict: "unsafe", Records: 1, Temporary: 1, Invalid: 1}
	if got := InspectReservations(data); got.Empty() || got != want {
		t.Fatalf("unexpected mixed inventory: %+v", got)
	}
	for path, st := range before {
		if after := metadata(path); after.Atim != st.Atim || !sameInventory(st, after) {
			t.Fatal("inventory altered metadata")
		}
	}
	got, err := os.ReadFile(record)
	if err != nil || string(got) != body {
		t.Fatal("inventory changed a record")
	}
}

func TestN5InventoryEntryChecks(t *testing.T) {
	const record = inventorySID + ".json"
	for _, tc := range []struct {
		test, name, body string
		mode             os.FileMode
	}{
		{"unknown", "other.json", "x", 0600},
		{"bad session", "n5-invalid.json", "x", 0600},
		{"bad temporary", "." + record + ".pending-x", "x", 0600},
		{"zero", record, "", 0600},
		{"oversize", record, strings.Repeat("x", maxRecord+1), 0600},
		{"loose", record, "x", 0640},
		{"unreadable", record, "x", 0000},
	} {
		t.Run(tc.test, func(t *testing.T) {
			data, store := inventoryFixture(t)
			path := filepath.Join(store, tc.name)
			inventoryOK(t, os.WriteFile(path, []byte(tc.body), 0600))
			inventoryOK(t, os.Chmod(path, tc.mode))
			if got := InspectReservations(data); got != (ReservationInventory{Verdict: "unsafe", Invalid: 1}) {
				t.Fatalf("unexpected inventory: %+v", got)
			}
		})
	}
}

func TestN5InventoryRejectsLinksAndSpecialFiles(t *testing.T) {
	data, store := inventoryFixture(t)
	path := filepath.Join(data, "other")
	inventoryOK(t, os.WriteFile(path, []byte("x"), 0600))
	inventoryOK(t, os.Symlink(path, filepath.Join(store, inventorySID+".json")))
	inventoryOK(t, os.Link(path, filepath.Join(store, "."+inventorySID+".json.pending-1")))
	inventoryOK(t, unix.Mkfifo(filepath.Join(store, "pipe"), 0600))
	inventoryOK(t, os.Mkdir(filepath.Join(store, "directory"), 0700))
	if got := InspectReservations(data); got != (ReservationInventory{Verdict: "unsafe", Invalid: 4}) {
		t.Fatalf("unexpected inventory: %+v", got)
	}
}

func TestN5InventoryEmptyOrUnavailable(t *testing.T) {
	data, store := inventoryFixture(t)
	if !InspectReservations(data).Empty() || (ReservationInventory{}).Empty() {
		t.Fatal("expected a completed empty inventory")
	}
	for _, mode := range []os.FileMode{0750, 0700 | os.ModeSticky, 0000} {
		inventoryOK(t, os.Chmod(store, mode))
		if InspectReservations(data).Empty() {
			t.Fatal("accepted unsafe store permissions")
		}
	}
	inventoryOK(t, os.Chmod(store, 0700))
	alias := filepath.Join(t.TempDir(), "alias")
	inventoryOK(t, os.Symlink(data, alias))
	if InspectReservations(alias).Empty() {
		t.Fatal("followed data directory link")
	}
	inventoryOK(t, os.Rename(store, store+"-moved"))
	if got := InspectReservations(data); got.Verdict != "missing" {
		t.Fatalf("missing store: %+v", got)
	}
	inventoryOK(t, os.Symlink(store+"-moved", store)) // would fail if the probe created it
	if InspectReservations(data).Empty() {
		t.Fatal("followed store link")
	}
}

func TestN5InventoryReplacementAndBound(t *testing.T) {
	data, store := inventoryFixture(t)
	open := func() (*os.File, unix.Stat_t) {
		f, st, problem := inventoryStore(data)
		if problem != "" {
			t.Fatal(problem)
		}
		return f, st
	}
	dir, before := open()
	inventoryOK(t, os.Rename(store, store+"-original"))
	inventoryOK(t, os.Mkdir(store, 0700))
	if got := inspectStore(data, dir, before, maxPendingDeletes); got.Verdict != "changed" {
		t.Fatal("accepted a replacement empty directory")
	}
	dir, before = open()
	inventoryOK(t, os.Chtimes(store, time.Unix(10, 0), time.Unix(20, 0)))
	if got := inspectStore(data, dir, before, maxPendingDeletes); got.Verdict != "changed" {
		t.Fatal("accepted a changed empty directory")
	}
	for _, name := range []string{inventorySID + ".json", "." + inventorySID + ".json.pending-9"} {
		inventoryOK(t, os.WriteFile(filepath.Join(store, name), []byte("x"), 0600))
	}
	dir, before = open()
	if got := inspectStore(data, dir, before, 1); got != (ReservationInventory{Verdict: "over_limit"}) {
		t.Fatal("reported a partial inventory")
	}
}
