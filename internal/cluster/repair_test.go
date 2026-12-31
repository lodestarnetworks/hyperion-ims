package cluster

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestLegacyDigestAndExpiry(t *testing.T) {
	s := newStore()
	now := time.Unix(1000, 0)
	empty := s.bucketRoot("test", now)
	it := Item{NS: "test", Key: "alpha", Node: "first", Rev: 35, Exp: now.UnixNano()}
	s.setIfNewer(it)
	s.setIfNewer(Item{NS: "test", Key: "beta", Node: "second", Rev: 36, Del: true, Exp: now.UnixNano()})
	// Old framing uses sorted keys, base-36 revisions and the deletion byte.
	if got := s.digest("test", now); got != "4a5cb553659cf392e2ea6ca8624a6da1" {
		t.Fatalf("legacy digest changed: %s", got)
	}
	at := s.bucketRoot("test", now)
	if at == empty || s.counts()["test"] != 1 {
		t.Fatal("live entry missing at expiry boundary")
	}
	later := now.Add(time.Nanosecond)
	if s.bucketRoot("test", later) != empty || s.bucketRoot("test", now) != at {
		t.Fatal("cached root failed on expiry or clock adjustment")
	}
	it.Exp = now.Add(time.Hour).UnixNano()
	it.Rev++
	s.setIfNewer(it)
	if s.purge(later) != 1 || s.counts()["test"] != 1 {
		t.Fatal("renewal lost at old expiry")
	}
	if s.bucketRoot("test", later) == empty {
		t.Fatal("no live root after renewal")
	}
	it.Rev++
	it.Del = true
	s.setIfNewer(it)
	if s.counts()["test"] != 0 || s.bucketRoot("test", later) == empty {
		t.Fatal("tombstone must participate until retention elapses")
	}
	s.forget("test", it.Key)
	if s.bucketRoot("test", later) != empty || len(s.items("test")) != 0 {
		t.Fatal("forget left stale state")
	}
}

func TestPartitionRepair(t *testing.T) {
	for _, selective := range []bool{true, false} {
		t.Run(fmt.Sprint("selective=", selective), func(t *testing.T) {
			a, b := shardPair()
			a.selective, b.selective = selective, selective
			fillShard(a, b, 10000)
			now := time.Now()
			// Simulate a partition with conflicting writes, a deletion, expiry,
			// and independent namespaces at either peer.
			for _, l := range []*link{a, b} {
				l.c.st.setIfNewer(Item{NS: "bind", Key: "node|phone2", Rev: 30000, Node: l.c.self.Name, Data: json.RawMessage("1")})
				l.c.st.setIfNewer(Item{NS: l.c.self.Name, Key: "only", Rev: 31000, Node: l.c.self.Name})
			}
			a.c.st.setIfNewer(Item{NS: "bind", Key: "node|phone1", Node: "first", Rev: 40000, Del: true, Exp: now.Add(time.Hour).UnixNano()})
			b.c.st.setIfNewer(Item{NS: "bind", Key: "expired", Node: "second", Rev: 50000, Exp: now.Add(-time.Hour).UnixNano()})
			a.c.st.forget("bind", "node|phone3")
			b.c.st.forget("bind", "node|phone4")
			// Explicit repair must work in either direction and terminate.
			b.c.Sync()
			size := pumpPair(t, a, b)
			if selective && size >= 100000 {
				t.Fatalf("small delta unexpectedly large: %d bytes", size)
			}
			for _, l := range []*link{a, b} {
				for _, ns := range []string{"first", "second"} {
					if _, ok := l.c.Get(ns, "only"); !ok {
						t.Fatalf("missing %s", ns)
					}
				}
				if got, _ := l.c.Get("bind", "node|phone2"); got.Node != "second" {
					t.Fatal("tie-break changed")
				}
				if got, _ := l.c.Get("bind", "node|phone1"); !got.Del {
					t.Fatal("deletion lost")
				}
				if len(l.c.st.versions("bind", now)) != 10000 {
					t.Fatal("lost a live value")
				}
			}
			if a.c.st.digest("bind", now) != b.c.st.digest("bind", now) {
				t.Fatal("divergent replicas")
			}
			if _, ok := a.c.Get("bind", "expired"); ok {
				t.Fatal("expired record propagated")
			}
			a.c.Sync()
			if n := pumpPair(t, a, b); n > 500 {
				t.Fatalf("repair did not converge: %d bytes", n)
			}
		})
	}
}

func TestSelectiveBoundaries(t *testing.T) {
	a, b := shardPair()
	a.c.self.Wants = []string{"bind", "local"}
	b.c.members["first"].Wants = a.c.self.Wants
	b.c.self.Wants = []string{"bind"}
	a.c.members["second"].Wants = b.c.self.Wants
	a.c.st.setIfNewer(Item{NS: "local", Key: "only", Rev: 1})
	a.c.st.setIfNewer(Item{NS: "bind", Key: "one", Rev: 2})
	a.c.Sync()
	pumpPair(t, a, b)
	if _, ok := b.c.Get("local", "only"); ok {
		t.Fatal("unwanted namespace crossed link")
	}
	if _, ok := b.c.Get("bind", "one"); !ok {
		t.Fatal("common namespace missing")
	}
	// A partial version list with omitted, duplicate, or mismatched indexes
	// must never be taken for a full empty namespace.
	for _, indexes := range [][]byte{nil, {1, 1}, {bucketOf("one") ^ 1}} {
		a.c.dispatch(a, &Frame{T: "vers1", Buckets: map[string][]byte{"bind": indexes}, Vers: map[string][]Ver{"bind": {{Key: "one", Rev: 100}}}})
	}
	if len(a.out) != 0 {
		t.Fatal("accepted malformed partial list")
	}
	a.selective = false
	a.c.dispatch(a, &Frame{T: "root1"})
	if len(a.out) != 0 {
		t.Fatal("selective frames not negotiated")
	}
}

func TestCheckpointRetry(t *testing.T) {
	s := newStore()
	now := time.Now()
	s.setIfNewer(Item{NS: "bind", Key: "kept", Rev: 41, Node: "first", Del: true, Exp: now.Add(time.Hour).UnixNano()})
	s.setIfNewer(Item{NS: "bind", Key: "old", Rev: 42, Node: "first", Exp: now.Add(-time.Hour).UnixNano()})
	dir := t.TempDir()
	path := filepath.Join(dir, "replica.json")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.save(path, false); err == nil {
		t.Fatal("expected failed rename")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("stale checkpoint temp files: %v %v", files, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("checkpoint permissions: %v %v", info, err)
	}
	restored := newStore()
	n, rev, err := restored.load(path, now)
	if err != nil || n != 1 || rev != 41 {
		t.Fatalf("checkpoint not retried: %d %d %v", n, rev, err)
	}
	if it, ok := restored.get("bind", "kept"); !ok || !it.Del {
		t.Fatal("lost tombstone")
	}
	if restored.bucketRoot("bind", now) != s.bucketRoot("bind", now) {
		t.Fatal("restart did not reconstruct root")
	}
}

func TestConcurrentRepairAndCheckpoint(t *testing.T) {
	s := newStore()
	path := filepath.Join(t.TempDir(), "replica.json")
	now := time.Now()
	var wg sync.WaitGroup
	for j := range 4 {
		wg.Go(func() {
			for i := range 1000 {
				k := strconv.Itoa((i + j) % 100)
				s.setIfNewer(Item{NS: "reg", Key: k, Node: "first", Rev: int64(i + 1), Exp: now.Add(time.Hour).UnixNano()})
				if i%100 == 0 {
					s.bucketRoot("reg", now)
					if err := s.save(path, false); err != nil {
						t.Error(err)
					}
					s.purge(now)
				}
			}
		})
	}
	wg.Wait()
	if err := s.save(path, false); err != nil {
		t.Fatal(err)
	}
	restored := newStore()
	if n, _, err := restored.load(path, now); err != nil || n != 100 || restored.digest("reg", now) != s.digest("reg", now) || restored.bucketRoot("reg", now) != s.bucketRoot("reg", now) {
		t.Fatalf("checkpoint mismatch after concurrent writes: %v", err)
	}
}

func TestReplacedLinkGoodbyeIgnored(t *testing.T) {
	current, _ := shardPair()
	c := current.c
	c.members[current.name].State = "alive"
	old := &link{c: c, name: current.name}
	c.dispatch(old, &Frame{T: "bye"})
	if !c.Alive(current.name) || c.links[current.name] != current {
		t.Fatal("old departure removed the reconnected peer")
	}
}

func TestOldHelloFallback(t *testing.T) {
	root := t.TempDir()
	da, db := filepath.Join(root, "a"), filepath.Join(root, "b")
	if err := Init(da, "unit", "first"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "first", "a"))
	join(t, a, db, "second")
	old, err := New(opts(db, "second", "b"))
	if err != nil {
		t.Fatal(err)
	}
	a.st.setIfNewer(Item{NS: "reg", Key: "phone", Node: "first", Rev: 1})
	conn, err := (&tlsDialer{timeout: time.Second * 5}).dial(t.Context(), a.Addr(), old.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	m := old.selfCopy()
	// A rolling-upgrade peer sends hello without sync1.
	if err := writeFrame(conn, &Frame{T: "hello", Member: &m}); err != nil {
		t.Fatal(err)
	}
	for {
		frame, err := readFrame(conn)
		if err != nil {
			t.Fatal(err)
		}
		switch frame.T {
		case "hello", "members", "ping":
		case "digest":
			if frame.Digest["reg"] != a.st.digest("reg", time.Now()) {
				t.Fatal("old digest mismatch")
			}
			if err := writeFrame(conn, &Frame{T: "vers", Vers: map[string][]Ver{"reg": {}}}); err != nil {
				t.Fatal(err)
			}
		case "items":
			if len(frame.Items) != 1 || frame.Items[0].Key != "phone" {
				t.Fatal("missing repair to legacy peer")
			}
			return
		default:
			t.Fatalf("unexpected frame on old link: %s", frame.T)
		}
	}
}
