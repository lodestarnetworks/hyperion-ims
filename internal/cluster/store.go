package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	s.dirty = true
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
	for _, n := range s.ns {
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
				} else {
					b.noteExpiry(it.Exp)
				}
			}
		}
	}
	if removed != 0 {
		s.dirty = true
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
			s.dirty = true
		}
	}
}

type replicaFile struct {
	Version int       `json:"version"`
	Saved   time.Time `json:"saved"`
	Items   []Item    `json:"items"`
}

// Serialize checkpoints, not mutations. A failed attempt must be retried
// even if no further registrations arrive before the next checkpoint.
func (s *store) save(path string, force bool) (err error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	if !s.dirty && !force {
		s.mu.Unlock()
		return nil
	}
	size := 0
	for _, n := range s.ns {
		size += n.size
	}
	f := replicaFile{Version: 1, Saved: time.Now().UTC(), Items: make([]Item, 0, size)}
	for _, n := range s.ns {
		f.Items = n.appendItems(f.Items, nil)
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
	dir := filepath.Dir(path)
	fh, err := os.CreateTemp(dir, ".replica-*")
	if err != nil {
		return err
	}
	defer os.Remove(fh.Name())
	if err = json.NewEncoder(fh).Encode(&f); err == nil {
		err = fh.Sync()
	}
	if closeErr := fh.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(fh.Name(), path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func (s *store) load(path string, now time.Time) (int, int64, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	var f replicaFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, 0, err
	}
	n := 0
	var maxRev int64
	for _, it := range f.Items {
		if it.Expired(now) {
			continue
		}
		if s.setIfNewer(it) {
			n++
		}
		if it.Rev > maxRev {
			maxRev = it.Rev
		}
	}
	return n, maxRev, nil
}
