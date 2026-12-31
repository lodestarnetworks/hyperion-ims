package cluster

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Item is one replicated value. Items are compared by revision (a hybrid
// logical clock) and then by the node that wrote them: the greater wins,
// so every node converges on the same value whatever order changes arrive
// in.
type Item struct {
	NS   string          `json:"ns"`
	Key  string          `json:"k"`
	Rev  int64           `json:"r"`
	Node string          `json:"n"`
	Del  bool            `json:"d,omitempty"`
	Exp  int64           `json:"e,omitempty"` // unix ns after which the item is dropped (0: kept)
	Data json.RawMessage `json:"v,omitempty"`
}

// Newer reports whether a supersedes b.
func (a Item) Newer(b Item) bool {
	if a.Rev != b.Rev {
		return a.Rev > b.Rev
	}
	return a.Node > b.Node
}

// Expired reports whether the item's time is over.
func (a Item) Expired(now time.Time) bool { return a.Exp != 0 && a.Exp < now.UnixNano() }

// Ver is an item's version, exchanged to find differences.
type Ver struct {
	Key  string `json:"k"`
	Rev  int64  `json:"r"`
	Node string `json:"n"`
	Del  bool   `json:"d,omitempty"`
}

func (v Ver) newer(b Ver) bool {
	if v.Rev != b.Rev {
		return v.Rev > b.Rev
	}
	return v.Node > b.Node
}

// hlc is a hybrid logical clock: wall-clock nanoseconds that never go
// backwards and always move past any revision seen from another node.
type hlc struct {
	mu   sync.Mutex
	last int64
}

func (c *hlc) now() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := time.Now().UnixNano()
	if n <= c.last {
		n = c.last + 1
	}
	c.last = n
	return n
}

func (c *hlc) observe(r int64) {
	c.mu.Lock()
	if r > c.last {
		c.last = r
	}
	c.mu.Unlock()
}

// The same fixed buckets index both ordinary reads and selective repair.
// This avoids a second copy of the keys. Empty buckets allocate no map.
const bucketCount = 256
const digestSize = 16

type bucket struct {
	items   map[string]Item
	nextExp int64 // lower bound on the earliest expiry, zero if none
	cached  bool
	sum     [digestSize]byte
}

type namespace struct {
	buckets    [bucketCount]bucket
	size, live int // live excludes tombstones, as in Status
}

func bucketOf(key string) byte { return sha256.Sum256([]byte(key))[0] }

func (b *bucket) noteExpiry(exp int64) {
	if exp != 0 && (b.nextExp == 0 || exp < b.nextExp) {
		b.nextExp = exp
	}
}

type store struct {
	mu     sync.RWMutex
	ns     map[string]*namespace
	dirty  bool
	saveMu sync.Mutex
	// files is the version of each large item's file beside the
	// checkpoint, by file name (guarded by saveMu).
	files map[string]fileVer
	// dirDirty is set while a file was renamed into or removed from the
	// large items' directory since it was last synced (guarded by saveMu).
	dirDirty bool
	// What the last checkpoint wrote and took, for Status.
	savedBytes, savedMillis atomic.Int64
	largeFiles              atomic.Int64
}

// fileVer is the version of an item in a file of its own.
type fileVer struct {
	Rev  int64
	Node string
}

func newStore() *store { return &store{ns: map[string]*namespace{}} }

func (s *store) get(ns, key string) (Item, bool) {
	i := bucketOf(key)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if n := s.ns[ns]; n != nil {
		it, ok := n.buckets[i].items[key]
		return it, ok
	}
	return Item{}, false
}

// setIfNewer stores it when it supersedes what is held.
func (s *store) setIfNewer(it Item) bool {
	i := bucketOf(it.Key)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.ns[it.NS]
	if n == nil {
		n = &namespace{}
		s.ns[it.NS] = n
	}
	b := &n.buckets[i]
	if b.items == nil {
		b.items = make(map[string]Item)
	}
	if cur, ok := b.items[it.Key]; ok {
		if !it.Newer(cur) {
			return false
		}
		if !cur.Del {
			n.live--
		}
	} else {
		n.size++
	}
	if !it.Del {
		n.live++
	}
	b.items[it.Key] = it
	b.noteExpiry(it.Exp)
	b.cached = false
	s.dirty = s.dirty || !inMemory(it.NS)
	return true
}

func (n *namespace) appendItems(out []Item, indexes []byte) []Item {
	if indexes == nil {
		for i := range n.buckets {
			for _, it := range n.buckets[i].items {
				out = append(out, it)
			}
		}
	} else {
		for _, i := range indexes {
			for _, it := range n.buckets[i].items {
				out = append(out, it)
			}
		}
	}
	return out
}

func (s *store) items(ns string) []Item { return s.itemsIn(ns, nil) }

func (s *store) itemsIn(ns string, indexes []byte) []Item {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := s.ns[ns]
	if n == nil {
		return nil
	}
	count := n.size
	if indexes != nil {
		count = 0
		for _, i := range indexes {
			count += len(n.buckets[i].items)
		}
	}
	return n.appendItems(make([]Item, 0, count), indexes)
}

func (s *store) namespaces() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.ns))
	for n := range s.ns {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (s *store) count(ns string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if n := s.ns[ns]; n != nil {
		return n.live
	}
	return 0
}

func (s *store) counts() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]int, len(s.ns))
	for k, n := range s.ns {
		out[k] = n.live
	}
	return out
}

func (b *bucket) versions(out []Ver, now time.Time) []Ver {
	for _, it := range b.items {
		if !it.Expired(now) {
			out = append(out, Ver{Key: it.Key, Rev: it.Rev, Node: it.Node, Del: it.Del})
		}
	}
	return out
}

func byKey(a, b Ver) int { return strings.Compare(a.Key, b.Key) }

// versions lists a namespace's unexpired versions, sorted by key for old peers.
func (s *store) versions(ns string, now time.Time) []Ver {
	s.mu.RLock()
	var out []Ver
	if n := s.ns[ns]; n != nil {
		out = make([]Ver, 0, n.size)
		for i := range n.buckets {
			out = n.buckets[i].versions(out, now)
		}
	}
	s.mu.RUnlock()
	slices.SortFunc(out, byKey)
	return out
}

// hashVersions preserves the original byte stream including base-36 revisions.
func hashVersions(versions []Ver) [digestSize]byte {
	h := sha256.New()
	var buf [32]byte
	for _, v := range versions {
		h.Write([]byte(v.Key))
		h.Write([]byte{0})
		h.Write(strconv.AppendInt(buf[:0], v.Rev, 36))
		h.Write([]byte{0})
		h.Write([]byte(v.Node))
		if v.Del {
			h.Write([]byte{1})
		}
		h.Write([]byte{0xff})
	}
	return [digestSize]byte(h.Sum(buf[:0])[:digestSize])
}

func (s *store) digest(ns string, now time.Time) string {
	sum := hashVersions(s.versions(ns, now))
	return hex.EncodeToString(sum[:])
}

// bucketSums returns independent checksums of unexpired versions. A changed
// leaf is recomputed under the lock for just that leaf. Changes during a
// pass are also pushed through the ordinary update queue.
func (s *store) bucketSums(ns string, now time.Time) []byte {
	sums := make([]byte, bucketCount*digestSize)
	s.mu.RLock()
	n := s.ns[ns]
	if n == nil {
		s.mu.RUnlock()
		return sums
	}
	var scratch []Ver
	for i := range n.buckets {
		b := &n.buckets[i]
		if len(b.items) == 0 {
			continue
		}
		if !b.valid(now) {
			s.mu.RUnlock()
			s.mu.Lock()
			if !b.valid(now) {
				scratch = b.versions(scratch[:0], now)
				slices.SortFunc(scratch, byKey)
				b.sum = [digestSize]byte{}
				if len(scratch) > 0 {
					b.sum = hashVersions(scratch)
				}
				b.cached = b.nextExp == 0 || b.nextExp >= now.UnixNano()
			}
			copy(sums[i*digestSize:], b.sum[:])
			s.mu.Unlock()
			s.mu.RLock()
			continue
		}
		copy(sums[i*digestSize:], b.sum[:])
	}
	s.mu.RUnlock()
	return sums
}

func (b *bucket) valid(now time.Time) bool {
	return b.cached && (b.nextExp == 0 || b.nextExp >= now.UnixNano())
}

func (s *store) bucketRoot(ns string, now time.Time) string {
	hash := sha256.Sum256(s.bucketSums(ns, now))
	return hex.EncodeToString(hash[:digestSize])
}

func (n *namespace) remove(b *bucket, it Item) {
	delete(b.items, it.Key)
	b.cached = false
	n.size--
	if !it.Del {
		n.live--
	}
}

// Only buckets with an elapsed expiry can have work on a heartbeat.
func (s *store) purge(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for ns, n := range s.ns {
		for i := range n.buckets {
			b := &n.buckets[i]
			if b.nextExp == 0 || b.nextExp >= now.UnixNano() {
				continue
			}
			b.nextExp = 0
			for _, it := range b.items {
				if it.Expired(now) {
					n.remove(b, it)
					removed++
					s.dirty = s.dirty || !inMemory(ns)
				} else {
					b.noteExpiry(it.Exp)
				}
			}
		}
	}
	return removed
}

func (s *store) forget(ns, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.ns[ns]; n != nil {
		b := &n.buckets[bucketOf(key)]
		if it, ok := b.items[key]; ok {
			n.remove(b, it)
			s.dirty = s.dirty || !inMemory(ns)
		}
	}
}

type replicaFile struct {
	Version int       `json:"version"`
	Saved   time.Time `json:"saved"`
	// Large is set on a checkpoint that leaves out the large items, kept
	// in files of their own; Files on one that holds them, their files
	// being up to date with it. Nodes of earlier versions ignore both, and
	// write checkpoints without them.
	Large bool   `json:"large,omitempty"`
	Files bool   `json:"files,omitempty"`
	Items []Item `json:"items"`
}

// Large items (voicemail, greetings, fax documents) are not rewritten with
// every checkpoint, which registrations change every few seconds: each is
// kept in a file of its own beside the checkpoint, written once for each
// version and removed once the checkpoint no longer needs it. The
// checkpoint left when the node stops (full) holds every item, large ones
// included, as nodes of earlier versions read only that file; the next
// start reads the large items from it, not from their files.
const largeItem = 32 << 10

// keptInline are the namespaces whose items every checkpoint holds,
// whatever their size: the registrar's ("reg", app.NSReg). Programs on
// the node read the registrations from the checkpoint and count them
// against the registrar's metrics, and a registration is large only with
// a very large user profile from the HSS. Its own file would save
// nothing: a registration changes with every refresh.
var keptInline = map[string]bool{"reg": true}

func isLarge(it Item) bool { return !it.Del && len(it.Data) > largeItem && !keptInline[it.NS] }

// InMemory begins the names of the namespaces that never reach the disk: no
// checkpoint holds them, and a node that starts again has them from the others.
const InMemory = "mem/"

func inMemory(ns string) bool { return strings.HasPrefix(ns, InMemory) }

// largeDir is where the large items' files are, beside the checkpoint.
func largeDir(path string) string { return filepath.Join(filepath.Dir(path), "replica.large") }

// largeName is the file name of an item's own file.
func largeName(ns, key string) string {
	h := sha256.Sum256([]byte(ns + "\x00" + key))
	return hex.EncodeToString(h[:16]) + ".json"
}

// saved is what a checkpoint wrote.
type saved struct {
	// items it holds, large ones among them.
	items, large int
	// complete: it holds every item, large ones included, as nodes of
	// earlier versions need.
	complete bool
}

// FullCheckpoint is what WriteFullCheckpoint wrote.
type FullCheckpoint struct {
	Path string
	// Items in the checkpoint, large ones among them.
	Items, Large int
	// Problems are large items' files that could not be read: those items
	// are not in the checkpoint, and come back from the other nodes.
	Problems []string
}

// WriteFullCheckpoint rewrites the checkpoint of replicated state in the
// cluster directory dir so that it holds every item, large ones included,
// as nodes of earlier versions need: they read only that file, while the
// checkpoints written as the node runs leave the large items in files of
// their own (only Stop writes them in full, and a node that crashed or was
// killed did not). The node must be stopped. A checkpoint that cannot be
// read is not replaced.
func WriteFullCheckpoint(dir string) (FullCheckpoint, error) {
	path := filepath.Join(dir, "replica.json")
	out := FullCheckpoint{Path: path}
	_, ckErr := os.Stat(path)
	_, dirErr := os.Stat(largeDir(path))
	if errors.Is(ckErr, os.ErrNotExist) && errors.Is(dirErr, os.ErrNotExist) {
		return out, fmt.Errorf("no replicated state in %s", dir)
	}
	s := newStore()
	l, err := s.read(path, time.Now())
	if err != nil {
		return out, fmt.Errorf("%w (not replaced: move it aside to write one from the large items' files alone)", err)
	}
	for _, p := range l.problems {
		out.Problems = append(out.Problems, p.Error())
	}
	sv, err := s.checkpoint(path, true)
	out.Items, out.Large = sv.items, sv.large
	if err != nil && !sv.complete {
		return out, err
	}
	if err != nil {
		// The checkpoint holds every item all the same.
		out.Problems = append(out.Problems, err.Error())
	}
	return out, nil
}

// Serialize checkpoints, not mutations. A failed attempt must be retried
// even if no further registrations arrive before the next checkpoint.
// Large items go to their own files, written only when changed; without
// full, the checkpoint leaves them out, with full it holds them too.
func (s *store) save(path string, full bool) error {
	_, err := s.checkpoint(path, full)
	return err
}

// checkpoint saves, and tells what the checkpoint holds.
func (s *store) checkpoint(path string, full bool) (out saved, err error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	started := time.Now()
	s.mu.Lock()
	if !s.dirty && !full {
		s.mu.Unlock()
		return out, nil
	}
	size := 0
	for ns, n := range s.ns {
		if !inMemory(ns) {
			size += n.size
		}
	}
	items := make([]Item, 0, size)
	var large []Item
	for ns, n := range s.ns {
		if inMemory(ns) {
			continue
		}
		for i := range n.buckets {
			for _, it := range n.buckets[i].items {
				if isLarge(it) {
					large = append(large, it)
				} else {
					items = append(items, it)
				}
			}
		}
	}
	s.dirty = false
	s.mu.Unlock()
	defer func() {
		if err != nil {
			s.mu.Lock()
			s.dirty = true
			s.mu.Unlock()
		}
	}()
	largeErr := s.writeLarge(path, large)
	if full || largeErr != nil {
		// This checkpoint holds the large items too.
		items = append(items, large...)
		out.large = len(large)
	}
	f := replicaFile{Version: 1, Saved: time.Now().UTC(), Large: !full && largeErr == nil, Files: full && largeErr == nil}
	written, err := writeCheckpoint(path, f, items)
	if err != nil {
		return saved{}, err
	}
	out.items, out.complete = len(items), !f.Large
	if largeErr == nil {
		s.dropLarge(path, large)
	}
	s.savedBytes.Store(written)
	s.savedMillis.Store(time.Since(started).Milliseconds())
	s.largeFiles.Store(int64(len(s.files)))
	if largeErr != nil {
		return out, fmt.Errorf("large items not saved in files of their own: %w", largeErr)
	}
	return out, nil
}

// writeLarge writes the files of the large items that changed since their
// files were written. A checkpoint that leaves the large items out relies
// on their files: the directory is synced before it is written whenever a
// file was put there or removed since the last sync, by this pass or an
// earlier one that failed.
func (s *store) writeLarge(path string, large []Item) error {
	dir := largeDir(path)
	made := false
	for _, it := range large {
		name := largeName(it.NS, it.Key)
		if v, ok := s.files[name]; ok && v == (fileVer{it.Rev, it.Node}) {
			continue
		}
		if !made {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			made = true
		}
		if err := writeItemFile(dir, name, it); err != nil {
			return err
		}
		s.dirDirty = true
		if s.files == nil {
			s.files = map[string]fileVer{}
		}
		s.files[name] = fileVer{it.Rev, it.Node}
	}
	return s.syncLarge(dir)
}

// syncLarge syncs the large items' directory if a file was put there or
// removed since it was last synced.
func (s *store) syncLarge(dir string) error {
	if !s.dirDirty {
		return nil
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	s.dirDirty = false
	return nil
}

// dropLarge removes the files of items no longer large or held, once the
// checkpoint holds what replaced them. A file that cannot be removed is
// tried again at the next checkpoint. The removals are synced, else a
// file could come back after a power cut, with an item deleted since.
func (s *store) dropLarge(path string, large []Item) {
	needed := make(map[string]bool, len(large))
	for _, it := range large {
		needed[largeName(it.NS, it.Key)] = true
	}
	for name := range s.files {
		if needed[name] {
			continue
		}
		err := os.Remove(filepath.Join(largeDir(path), name))
		if err == nil {
			s.dirDirty = true
		}
		if err == nil || errors.Is(err, os.ErrNotExist) {
			delete(s.files, name)
		}
	}
	// On failure the next checkpoint syncs the directory before it is
	// written.
	_ = s.syncLarge(largeDir(path))
}

// writeCheckpoint replaces the checkpoint file with f holding items,
// durably.
func writeCheckpoint(path string, f replicaFile, items []Item) (int64, error) {
	dir := filepath.Dir(path)
	fh, err := os.CreateTemp(dir, ".replica-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(fh.Name())
	cw := &countingWriter{w: fh}
	bw := bufio.NewWriterSize(cw, 1<<20)
	err = encodeCheckpoint(bw, f, items)
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = fh.Sync()
	}
	if closeErr := fh.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return 0, err
	}
	if err := os.Rename(fh.Name(), path); err != nil {
		return 0, err
	}
	return cw.n, syncDir(dir)
}

// encodeCheckpoint writes the replicaFile f with items one item at a time,
// rather than building the whole file in memory first.
func encodeCheckpoint(w *bufio.Writer, f replicaFile, items []Item) error {
	f.Items = nil
	head, err := json.Marshal(f)
	if err != nil {
		return err
	}
	// {"version":1,...,"items":null} without its last value.
	head = head[:len(head)-len(`null}`)]
	if _, err := w.Write(head); err != nil {
		return err
	}
	if _, err := w.WriteString("["); err != nil {
		return err
	}
	for i := range items {
		if i > 0 {
			if err := w.WriteByte(','); err != nil {
				return err
			}
		}
		b, err := json.Marshal(&items[i])
		if err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	_, err = w.WriteString("]}\n")
	return err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// writeItemFile writes an item's own file, durably once dir is synced.
func writeItemFile(dir, name string, it Item) error {
	b, err := json.Marshal(&it)
	if err != nil {
		return err
	}
	fh, err := os.CreateTemp(dir, ".large-*")
	if err != nil {
		return err
	}
	defer os.Remove(fh.Name())
	_, err = fh.Write(b)
	if err == nil {
		err = fh.Sync()
	}
	if closeErr := fh.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(fh.Name(), filepath.Join(dir, name))
}

// syncDir makes the names in dir durable (tests watch it).
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// load reads the checkpoint at path and the large items' files beside it.
// It returns how many items it took and their highest revision, with
// those it took when it also returns an error: when the checkpoint cannot
// be read, the large items are still read from their files (each holds a
// whole item, so last-writer-wins applies), and a file that cannot be
// read is left as it is.
func (s *store) load(path string, now time.Time) (int, int64, error) {
	l, err := s.read(path, now)
	return l.items, l.maxRev, errors.Join(append([]error{err}, l.problems...)...)
}

// loaded is what read took.
type loaded struct {
	items  int
	maxRev int64
	// problems: large items' files that could not be read (left as they
	// are).
	problems []error
}

// read is load, with the error reading the checkpoint apart from the
// problems with the large items' files.
func (s *store) read(path string, now time.Time) (loaded, error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	var f replicaFile
	var problems []error
	var ckErr error
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		ckErr = err
	}
	if err == nil {
		if err := json.Unmarshal(b, &f); err != nil {
			ckErr = fmt.Errorf("%s: %w", path, err)
			f = replicaFile{}
		}
	}
	n := 0
	var maxRev int64
	add := func(it Item) {
		if it.Expired(now) {
			return
		}
		if s.setIfNewer(it) {
			n++
		}
		if it.Rev > maxRev {
			maxRev = it.Rev
		}
	}
	for _, it := range f.Items {
		add(it)
	}
	if f.Files {
		// The large items were read from the checkpoint, and their files
		// hold the same versions.
		problems = append(problems, s.noteLarge(path, nil)...)
		for _, it := range f.Items {
			if !isLarge(it) {
				continue
			}
			name := largeName(it.NS, it.Key)
			if _, ok := s.files[name]; ok {
				s.files[name] = fileVer{it.Rev, it.Node}
			}
		}
		return loaded{n, maxRev, problems}, ckErr
	}
	problems = append(problems, s.noteLarge(path, func(it Item, written time.Time) bool {
		// A checkpoint that holds its large items without vouching for
		// their files (written by a node of an earlier version, or when
		// the files could not be written) has the last word on files
		// older than itself: a file of an item it does not know is that
		// of an item deleted since.
		if !f.Large && written.Before(f.Saved) {
			if _, ok := s.get(it.NS, it.Key); !ok {
				return false
			}
		}
		add(it)
		return true
	})...)
	return loaded{n, maxRev, problems}, ckErr
}

// noteLarge records the large items' files beside the checkpoint, and
// loads those load takes. A file read but not loaded (stale, or not an
// item's file) is recorded with no version: the next checkpoint rewrites
// it or removes it. A file that cannot be read is not recorded, so it is
// left as it is, and reported.
func (s *store) noteLarge(path string, load func(it Item, written time.Time) bool) []error {
	dir := largeDir(path)
	var problems []error
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
		problems = append(problems, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".large-") {
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		if !strings.HasSuffix(name, ".json") || !e.Type().IsRegular() {
			continue
		}
		if s.files == nil {
			s.files = map[string]fileVer{}
		}
		if load == nil {
			s.files[name] = fileVer{}
			continue
		}
		info, err := e.Info()
		if err != nil {
			problems = append(problems, err)
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			problems = append(problems, err)
			continue
		}
		s.files[name] = fileVer{}
		var it Item
		if json.Unmarshal(raw, &it) != nil || largeName(it.NS, it.Key) != name {
			continue
		}
		if load(it, info.ModTime()) {
			s.files[name] = fileVer{it.Rev, it.Node}
		}
	}
	s.largeFiles.Store(int64(len(s.files)))
	return problems
}
