package cluster

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// recording is a large item's value: a voicemail recording as replicated.
func recording(n int) json.RawMessage {
	b, _ := json.Marshal(strings.Repeat("A", n))
	return b
}

// earlierCheckpoint is the checkpoint as nodes of earlier versions read it.
type earlierCheckpoint struct {
	Version int       `json:"version"`
	Saved   time.Time `json:"saved"`
	Items   []Item    `json:"items"`
}

func readEarlier(t *testing.T, path string) (earlierCheckpoint, map[string]any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f earlierCheckpoint
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("checkpoint unreadable: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	return f, raw
}

func fileOf(t *testing.T, path, ns, key string) os.FileInfo {
	t.Helper()
	fi, err := os.Stat(filepath.Join(largeDir(path), largeName(ns, key)))
	if err != nil {
		t.Fatalf("no file for %s/%s: %v", ns, key, err)
	}
	return fi
}

// TestCheckpointLeavesLargeItems: the checkpoint written every few seconds
// leaves out the recordings, each written once to a file of its own; a
// restart finds everything; a deleted recording's file goes.
func TestCheckpointLeavesLargeItems(t *testing.T) {
	s := newStore()
	now := time.Now()
	path := filepath.Join(t.TempDir(), "replica.json")
	for i := range 3 {
		s.setIfNewer(Item{NS: "vma", Key: "box|" + strconv.Itoa(i), Rev: int64(10 + i), Node: "first", Data: recording(200 << 10)})
	}
	for i := range 50 {
		s.setIfNewer(Item{NS: "reg", Key: strconv.Itoa(i), Rev: int64(100 + i), Node: "first", Data: json.RawMessage(`{"c":"x"}`), Exp: now.Add(time.Hour).UnixNano()})
	}
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	f, raw := readEarlier(t, path)
	if len(f.Items) != 50 || raw["large"] != true {
		t.Fatalf("checkpoint holds %d items, large %v", len(f.Items), raw["large"])
	}
	if fi, _ := os.Stat(path); fi.Size() > 64<<10 || s.savedBytes.Load() != fi.Size() {
		t.Fatalf("checkpoint of %d bytes (counted %d)", fi.Size(), s.savedBytes.Load())
	}
	first := fileOf(t, path, "vma", "box|0")
	if fi, _ := os.Stat(largeDir(path)); fi.Mode().Perm() != 0o700 || first.Mode().Perm() != 0o600 {
		t.Fatalf("permissions %v %v", fi.Mode(), first.Mode())
	}

	// Registrations change; the recordings are not written again.
	for i := range 50 {
		s.setIfNewer(Item{NS: "reg", Key: strconv.Itoa(i), Rev: int64(200 + i), Node: "first", Data: json.RawMessage(`{"c":"y"}`), Exp: now.Add(time.Hour).UnixNano()})
	}
	s.setIfNewer(Item{NS: "vma", Key: "box|1", Rev: 300, Node: "second", Data: recording(100 << 10)})
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(first, fileOf(t, path, "vma", "box|0")) {
		t.Fatal("an unchanged recording was written again")
	}
	if b, _ := os.ReadFile(filepath.Join(largeDir(path), largeName("vma", "box|1"))); !strings.Contains(string(b), `"second"`) {
		t.Fatal("a changed recording's file was not rewritten")
	}

	restored := newStore()
	n, rev, err := restored.load(path, now)
	if err != nil || n != 53 || rev != 300 {
		t.Fatalf("loaded %d items, rev %d: %v", n, rev, err)
	}
	for _, ns := range []string{"vma", "reg"} {
		if restored.digest(ns, now) != s.digest(ns, now) {
			t.Fatalf("%s differs after a restart", ns)
		}
	}
	// A restart does not write the recordings again either.
	restored.setIfNewer(Item{NS: "reg", Key: "new", Rev: 400, Node: "first", Data: json.RawMessage(`{}`), Exp: now.Add(time.Hour).UnixNano()})
	if err := restored.save(path, false); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(first, fileOf(t, path, "vma", "box|0")) {
		t.Fatal("a recording was written again after a restart")
	}

	// A deleted recording's file goes once the checkpoint holds the
	// deletion, and the recording does not come back.
	restored.setIfNewer(Item{NS: "vma", Key: "box|0", Rev: 500, Node: "first", Del: true, Exp: now.Add(time.Hour).UnixNano()})
	if err := restored.save(path, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(largeDir(path), largeName("vma", "box|0"))); !os.IsNotExist(err) {
		t.Fatalf("a deleted recording's file is kept: %v", err)
	}
	again := newStore()
	if _, _, err := again.load(path, now); err != nil {
		t.Fatal(err)
	}
	if it, ok := again.get("vma", "box|0"); !ok || !it.Del {
		t.Fatal("a deleted recording came back")
	}
	if restored.largeFiles.Load() != 2 {
		t.Fatalf("%d large item files counted", restored.largeFiles.Load())
	}
}

// TestFullCheckpointForEarlierVersions: the checkpoint left when the node
// stops holds every item, in the format nodes of earlier versions read, so
// that the binary of an earlier version finds everything. The large items'
// files are brought up to date with it: the next start writes none again.
func TestFullCheckpointForEarlierVersions(t *testing.T) {
	s := newStore()
	now := time.Now()
	path := filepath.Join(t.TempDir(), "replica.json")
	s.setIfNewer(Item{NS: "vma", Key: "box|1", Rev: 10, Node: "first", Data: recording(100 << 10)})
	s.setIfNewer(Item{NS: "vmg", Key: "box", Rev: 11, Node: "first", Data: recording(50 << 10)})
	s.setIfNewer(Item{NS: "reg", Key: "a", Rev: 12, Node: "first", Data: json.RawMessage(`{"c":"x"}`)})
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	// Changed after the last checkpoint, before the node stops.
	s.setIfNewer(Item{NS: "vmg", Key: "box", Rev: 13, Node: "first", Data: recording(60 << 10)})
	if err := s.save(path, true); err != nil {
		t.Fatal(err)
	}
	f, raw := readEarlier(t, path)
	if len(f.Items) != 3 || f.Version != 1 || raw["large"] != nil || raw["files"] != true {
		t.Fatalf("stop checkpoint holds %d items, version %d, large %v, files %v", len(f.Items), f.Version, raw["large"], raw["files"])
	}
	for _, it := range f.Items {
		want, _ := s.get(it.NS, it.Key)
		if it.Rev != want.Rev || string(it.Data) != string(want.Data) {
			t.Fatalf("%s/%s differs in the stop checkpoint", it.NS, it.Key)
		}
	}
	recordingFile := fileOf(t, path, "vma", "box|1")
	greetingFile := fileOf(t, path, "vmg", "box")
	if b, _ := os.ReadFile(filepath.Join(largeDir(path), largeName("vmg", "box"))); !strings.Contains(string(b), `"r":13,`) {
		t.Fatal("the stop checkpoint left a large item's file behind it")
	}
	restored := newStore()
	if n, _, err := restored.load(path, now); err != nil || n != 3 || restored.digest("vma", now) != s.digest("vma", now) || restored.digest("vmg", now) != s.digest("vmg", now) {
		t.Fatalf("loaded %d: %v", n, err)
	}
	restored.setIfNewer(Item{NS: "reg", Key: "b", Rev: 20, Node: "first", Data: json.RawMessage(`{}`)})
	if err := restored.save(path, false); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(recordingFile, fileOf(t, path, "vma", "box|1")) || !os.SameFile(greetingFile, fileOf(t, path, "vmg", "box")) {
		t.Fatal("large items written again after a clean restart")
	}
	again := newStore()
	if _, _, err := again.load(path, now); err != nil || again.digest("vmg", now) != s.digest("vmg", now) {
		t.Fatalf("after a clean restart and a checkpoint: %v", err)
	}
}

// TestLargeFilesAfterEarlierVersion: after a node of an earlier version
// ran on the data directory (a rollback, then this version again), its
// checkpoint has the last word on the files it left there: the recording
// it deleted (its deletion since forgotten) stays deleted, the one it
// still holds is kept. A file written after such a checkpoint (the first
// checkpoint after a start, cut short) is loaded.
func TestLargeFilesAfterEarlierVersion(t *testing.T) {
	s := newStore()
	now := time.Now()
	dir := t.TempDir()
	path := filepath.Join(dir, "replica.json")
	s.setIfNewer(Item{NS: "vma", Key: "box|gone", Rev: 10, Node: "first", Data: recording(100 << 10)})
	s.setIfNewer(Item{NS: "vma", Key: "box|kept", Rev: 11, Node: "first", Data: recording(100 << 10)})
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	for _, k := range []string{"box|gone", "box|kept"} {
		if err := os.Chtimes(filepath.Join(largeDir(path), largeName("vma", k)), old, old); err != nil {
			t.Fatal(err)
		}
	}
	kept, _ := s.get("vma", "box|kept")
	b, _ := json.Marshal(earlierCheckpoint{Version: 1, Saved: time.Now().UTC().Add(-time.Minute), Items: []Item{kept,
		{NS: "reg", Key: "a", Rev: 20, Node: "first", Data: json.RawMessage(`{}`)}}})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// A recording made after that checkpoint, whose own checkpoint was
	// never written.
	late := Item{NS: "vma", Key: "box|late", Rev: 30, Node: "first", Data: recording(100 << 10)}
	if err := writeItemFile(largeDir(path), largeName(late.NS, late.Key), late); err != nil {
		t.Fatal(err)
	}
	restored := newStore()
	if _, _, err := restored.load(path, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := restored.get("vma", "box|gone"); ok {
		t.Fatal("a recording deleted while an earlier version ran came back")
	}
	for _, k := range []string{"box|kept", "box|late"} {
		if _, ok := restored.get("vma", k); !ok {
			t.Fatalf("%s lost", k)
		}
	}
	restored.setIfNewer(Item{NS: "reg", Key: "b", Rev: 40, Node: "first", Data: json.RawMessage(`{}`)})
	if err := restored.save(path, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(largeDir(path), largeName("vma", "box|gone"))); !os.IsNotExist(err) {
		t.Fatalf("the deleted recording's file is kept: %v", err)
	}
}

// TestLargeFilesUnwritable: when the recordings cannot have files of their
// own, the checkpoint holds them, as before, and the failure is reported.
func TestLargeFilesUnwritable(t *testing.T) {
	s := newStore()
	now := time.Now()
	dir := t.TempDir()
	path := filepath.Join(dir, "replica.json")
	if err := os.WriteFile(largeDir(path), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.setIfNewer(Item{NS: "vma", Key: "box|1", Rev: 10, Node: "first", Data: recording(100 << 10)})
	s.setIfNewer(Item{NS: "reg", Key: "a", Rev: 11, Node: "first", Data: json.RawMessage(`{}`)})
	if err := s.save(path, false); err == nil {
		t.Fatal("the failure was not reported")
	}
	f, raw := readEarlier(t, path)
	if len(f.Items) != 2 || raw["large"] != nil {
		t.Fatalf("checkpoint holds %d items, large %v", len(f.Items), raw["large"])
	}
	restored := newStore()
	if n, _, err := restored.load(path, now); err != nil || n != 2 {
		t.Fatalf("loaded %d: %v", n, err)
	}
}

// TestCheckpointEncoding: the checkpoint written item by item reads back
// as the one encoded at once.
func TestCheckpointEncoding(t *testing.T) {
	items := []Item{
		{NS: "reg", Key: "a<b>&", Rev: 1, Node: "first", Data: json.RawMessage(`{"c" : "x"}`)},
		{NS: "reg", Key: "b", Rev: 2, Node: "second", Del: true, Exp: 99},
	}
	for _, list := range [][]Item{nil, items[:1], items} {
		path := filepath.Join(t.TempDir(), "replica.json")
		if _, err := writeCheckpoint(path, replicaFile{Version: 1, Saved: time.Now().UTC(), Large: true}, list); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(path)
		var got replicaFile
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		want := replicaFile{Version: 1, Saved: got.Saved, Large: true, Items: list}
		if list == nil {
			want.Items = []Item{}
		}
		wb, _ := json.Marshal(want)
		gb, _ := json.Marshal(got)
		if string(wb) != string(gb) || got.Saved.IsZero() {
			t.Fatalf("got %s, want %s", gb, wb)
		}
	}
}

// TestCheckpointCostWithRecordings: with recordings held (as measured by
// the review, 960 kB each), a checkpoint after registrations changed
// neither encodes nor writes them again.
func TestCheckpointCostWithRecordings(t *testing.T) {
	s := newStore()
	now := time.Now()
	wav, _ := json.Marshal(make([]byte, 960_000))
	for i := range 40 {
		s.setIfNewer(Item{NS: "vma", Key: "box|" + strconv.Itoa(i), Rev: int64(i + 1), Node: "a", Data: wav})
	}
	reg := json.RawMessage(`{"contact":"` + strings.Repeat("x", 2000) + `"}`)
	put := func(rev int64) {
		for i := range 1000 {
			s.setIfNewer(Item{NS: "reg", Key: "sip:user" + strconv.Itoa(i), Rev: rev + int64(i), Node: "a", Data: reg, Exp: now.Add(time.Hour).UnixNano()})
		}
	}
	put(1000)
	path := filepath.Join(t.TempDir(), "replica.json")
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	put(10000)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	recordings := int64(40 * len(wav))
	if alloc := int64(after.TotalAlloc - before.TotalAlloc); alloc > recordings/4 {
		t.Fatalf("a checkpoint allocated %d MiB, with %d MiB of recordings unchanged", alloc>>20, recordings>>20)
	}
	if n := s.savedBytes.Load(); n > recordings/16 {
		t.Fatalf("a checkpoint wrote %d kB, with %d MiB of recordings unchanged", n>>10, recordings>>20)
	}
}

// periodicCheckpoint leaves the checkpoint a node writes as it runs (the
// large items in files of their own), as a crash or a kill leaves it: two
// recordings and three registrations.
func periodicCheckpoint(t *testing.T, path string, now time.Time) *store {
	t.Helper()
	s := newStore()
	s.setIfNewer(Item{NS: "vma", Key: "box|1", Rev: 10, Node: "first", Data: recording(100 << 10)})
	s.setIfNewer(Item{NS: "vmg", Key: "box|1", Rev: 11, Node: "second", Data: recording(64 << 10)})
	for i := range 3 {
		s.setIfNewer(Item{NS: "reg", Key: strconv.Itoa(i), Rev: int64(20 + i), Node: "first", Data: json.RawMessage(`{}`), Exp: now.Add(time.Hour).UnixNano()})
	}
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	if f, raw := readEarlier(t, path); len(f.Items) != 3 || raw["large"] != true {
		t.Fatalf("checkpoint holds %d items, large %v", len(f.Items), raw["large"])
	}
	return s
}

// TestCorruptCheckpointKeepsLargeFiles: a checkpoint that cannot be read
// is reported, the recordings are still read from their own files, and the
// next checkpoint keeps them.
func TestCorruptCheckpointKeepsLargeFiles(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "replica.json")
	s := periodicCheckpoint(t, path, now)
	if err := os.WriteFile(path, []byte(`{"version":1,"items":[{"ns":`), 0o600); err != nil {
		t.Fatal(err)
	}
	restored := newStore()
	n, rev, err := restored.load(path, now)
	if err == nil {
		t.Fatal("the damaged checkpoint was not reported")
	}
	if n != 2 || rev != 11 {
		t.Fatalf("loaded %d items, rev %d, from the recordings' files", n, rev)
	}
	for _, ns := range []string{"vma", "vmg"} {
		if restored.digest(ns, now) != s.digest(ns, now) {
			t.Fatalf("%s not read from its files", ns)
		}
	}
	restored.setIfNewer(Item{NS: "reg", Key: "new", Rev: 30, Node: "first", Data: json.RawMessage(`{}`), Exp: now.Add(time.Hour).UnixNano()})
	if err := restored.save(path, false); err != nil {
		t.Fatal(err)
	}
	fileOf(t, path, "vma", "box|1")
	fileOf(t, path, "vmg", "box|1")
	again := newStore()
	if n, _, err := again.load(path, now); err != nil || n != 3 {
		t.Fatalf("after the next checkpoint: loaded %d: %v", n, err)
	}
}

// TestUnreadableLargeFileKept: a recording's file that cannot be read is
// reported and left as it is, not removed with the stale ones.
func TestUnreadableLargeFileKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	now := time.Now()
	path := filepath.Join(t.TempDir(), "replica.json")
	periodicCheckpoint(t, path, now)
	locked := filepath.Join(largeDir(path), largeName("vma", "box|1"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	restored := newStore()
	n, _, err := restored.load(path, now)
	if err == nil || !strings.Contains(err.Error(), largeName("vma", "box|1")) {
		t.Fatalf("the unreadable file was not reported: %v", err)
	}
	if n != 4 {
		t.Fatalf("loaded %d items", n)
	}
	restored.setIfNewer(Item{NS: "reg", Key: "new", Rev: 30, Node: "first", Data: json.RawMessage(`{}`), Exp: now.Add(time.Hour).UnixNano()})
	if err := restored.save(path, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(locked); err != nil {
		t.Fatalf("the unreadable file was removed: %v", err)
	}
}

// watchSyncs records the directories synced under root, failing those in
// fail.
func watchSyncs(t *testing.T, root string) (synced func() []string, fail func(dir string, on bool)) {
	t.Helper()
	var mu sync.Mutex
	var dirs []string
	failing := map[string]bool{}
	orig := syncDir
	syncDir = func(dir string) error {
		mu.Lock()
		if strings.HasPrefix(dir, root) {
			dirs = append(dirs, dir)
		}
		bad := failing[dir]
		mu.Unlock()
		if bad {
			return errors.New("injected EIO")
		}
		return orig(dir)
	}
	t.Cleanup(func() { syncDir = orig })
	return func() []string {
			mu.Lock()
			defer mu.Unlock()
			out := slices.Clone(dirs)
			dirs = nil
			return out
		}, func(dir string, on bool) {
			mu.Lock()
			failing[dir] = on
			mu.Unlock()
		}
}

// TestLargeDirSynced: the recordings' directory is synced before a
// checkpoint that relies on its files whenever a file went in or out since
// it was last synced, by this checkpoint or one that failed before it, and
// after files are removed.
func TestLargeDirSynced(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	path := filepath.Join(dir, "replica.json")
	ld := largeDir(path)
	synced, fail := watchSyncs(t, dir)
	s := newStore()
	s.setIfNewer(Item{NS: "vma", Key: "box|1", Rev: 10, Node: "first", Data: recording(100 << 10)})
	fail(ld, true)
	if err := s.save(path, false); err == nil {
		t.Fatal("the failed sync was not reported")
	}
	if f, raw := readEarlier(t, path); len(f.Items) != 1 || raw["large"] != nil {
		t.Fatal("a checkpoint relied on files not synced")
	}
	fail(ld, false)
	synced()
	// Nothing new to write: the file put there before is synced all the
	// same, before the checkpoint that relies on it.
	s.setIfNewer(Item{NS: "reg", Key: "a", Rev: 20, Node: "first", Data: json.RawMessage(`{}`), Exp: now.Add(time.Hour).UnixNano()})
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	if got := synced(); !slices.Equal(got, []string{ld, dir}) {
		t.Fatalf("synced %v", got)
	}
	if _, raw := readEarlier(t, path); raw["large"] != true {
		t.Fatal("the checkpoint holds the recording still")
	}
	// Synced once: the next checkpoint does not sync it again.
	s.setIfNewer(Item{NS: "reg", Key: "a", Rev: 21, Node: "first", Data: json.RawMessage(`{}`), Exp: now.Add(time.Hour).UnixNano()})
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	if got := synced(); !slices.Equal(got, []string{dir}) {
		t.Fatalf("synced %v", got)
	}
	// A removed file is synced away.
	s.setIfNewer(Item{NS: "vma", Key: "box|1", Rev: 30, Node: "first", Del: true, Exp: now.Add(time.Hour).UnixNano()})
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	if got := synced(); !slices.Equal(got, []string{dir, ld}) {
		t.Fatalf("synced %v after a removal", got)
	}
}

// TestWriteFullCheckpoint: after a crash (no full checkpoint at the stop),
// the offline command leaves a checkpoint that nodes of earlier versions
// read whole, recordings included; it refuses a checkpoint it cannot read,
// and a directory without replicated state.
func TestWriteFullCheckpoint(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	path := filepath.Join(dir, "replica.json")
	s := periodicCheckpoint(t, path, now)
	out, err := WriteFullCheckpoint(dir)
	if err != nil {
		t.Fatal(err)
	}
	if out.Items != 5 || out.Large != 2 || len(out.Problems) != 0 || out.Path != path {
		t.Fatalf("wrote %+v", out)
	}
	f, raw := readEarlier(t, path)
	if len(f.Items) != 5 || raw["files"] != true || raw["large"] != nil {
		t.Fatalf("checkpoint holds %d items, files %v, large %v", len(f.Items), raw["files"], raw["large"])
	}
	earlier := newStore()
	for _, it := range f.Items {
		earlier.setIfNewer(it)
	}
	for _, ns := range []string{"vma", "vmg", "reg"} {
		if earlier.digest(ns, now) != s.digest(ns, now) {
			t.Fatalf("%s differs as an earlier version reads it", ns)
		}
	}
	// The new version starts from it as well.
	restored := newStore()
	if n, _, err := restored.load(path, now); err != nil || n != 5 {
		t.Fatalf("loaded %d: %v", n, err)
	}

	damaged := []byte(`{"version":1,"items":[`)
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFullCheckpoint(dir); err == nil {
		t.Fatal("a damaged checkpoint replaced")
	}
	if b, _ := os.ReadFile(path); string(b) != string(damaged) {
		t.Fatal("the damaged checkpoint was rewritten")
	}
	if _, err := WriteFullCheckpoint(t.TempDir()); err == nil {
		t.Fatal("a checkpoint written where there was no replicated state")
	}
}

// TestInMemoryNeverSaved: what is kept in memory only reaches no checkpoint,
// large or small, periodic or at the stop, and does not have one written.
func TestInMemoryNeverSaved(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "replica.json")
	s := newStore()
	s.setIfNewer(Item{NS: "reg", Key: "a", Rev: 1, Node: "first", Data: json.RawMessage(`{}`)})
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	const ns = InMemory + "phones"
	s.setIfNewer(Item{NS: ns, Key: "small", Rev: 2, Node: "first", Data: json.RawMessage(`"secret"`), Exp: now.Add(time.Second).UnixNano()})
	s.setIfNewer(Item{NS: ns, Key: "large", Rev: 3, Node: "first", Data: recording(2 * largeItem)})
	s.setIfNewer(Item{NS: ns, Key: "gone", Rev: 4, Node: "first", Del: true})
	s.forget(ns, "gone")
	if n := s.purge(now.Add(time.Minute)); n != 1 || s.dirty {
		t.Fatalf("%d expired, a checkpoint due: %v", n, s.dirty)
	}
	s.setIfNewer(Item{NS: ns, Key: "small", Rev: 5, Node: "first", Data: json.RawMessage(`"secret"`)})
	for _, full := range []bool{false, true} {
		s.setIfNewer(Item{NS: "reg", Key: "b", Rev: time.Now().UnixNano(), Node: "first", Data: json.RawMessage(`{}`)})
		if err := s.save(path, full); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), InMemory) || strings.Contains(string(b), "secret") {
			t.Fatalf("full %v: the checkpoint holds %s (%v)", full, b, err)
		}
		if f, _ := readEarlier(t, path); len(f.Items) != 2 {
			t.Fatalf("full %v: %d items in the checkpoint", full, len(f.Items))
		}
		if files, _ := os.ReadDir(largeDir(path)); len(files) != 0 {
			t.Fatalf("full %v: a file for a large item", full)
		}
	}
	if s.counts()[ns] != 2 {
		t.Fatalf("%d items in memory", s.counts()[ns])
	}
}
