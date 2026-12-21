package cluster

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func shardPair() (*link, *link) {
	node := func(name, other string) *link {
		c := &Cluster{self: Member{Name: name}, members: map[string]*Member{other: {Name: other}}, st: newStore(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		l := &link{c: c, selective: true, name: other, out: make(chan *Frame, 4096), quit: make(chan struct{})}
		c.links = map[string]*link{other: l}
		return l
	}
	return node("first", "second"), node("second", "first")
}

func fillShard(a, b *link, n int) {
	value := json.RawMessage(`{"binding":"` + strings.Repeat("x", 490) + `"}`)
	exp := time.Now().Add(time.Hour).UnixNano()
	for i := range n {
		item := Item{NS: "bind", Key: "node|phone" + strconv.Itoa(i), Rev: int64(i + 1), Node: "first", Data: value, Exp: exp}
		a.c.st.setIfNewer(item)
		b.c.st.setIfNewer(item)
	}
}

// Deliver frames through the same JSON encoding as the TLS transport. The
// link queues make both the number of frames and the wire bytes measurable.
func pumpPair(t testing.TB, a, b *link) int {
	t.Helper()
	size := 0
	for i := 0; i < 10000; i++ {
		src, dst := a, b
		if len(src.out) == 0 {
			src, dst = b, a
			if len(src.out) == 0 {
				return size
			}
		}
		raw, err := json.Marshal(<-src.out)
		if err != nil {
			t.Fatal(err)
		}
		size += len(raw) + 4
		var frame Frame
		if err := json.Unmarshal(raw, &frame); err != nil {
			t.Fatal(err)
		}
		dst.c.dispatch(dst, &frame)
	}
	t.Fatal("replicas did not settle")
	return 0
}

func BenchmarkClusterAntiEntropy25K(b *testing.B) {
	for _, churn := range []bool{false, true} {
		name := "Unchanged"
		if churn {
			name = "OneUpdate"
		}
		b.Run(name, func(b *testing.B) {
			a, z := shardPair()
			fillShard(a, z, 25000)
			a.c.sendDigest(a)
			pumpPair(b, a, z)
			item, _ := a.c.st.get("bind", "node|phone1")
			item.Rev = 30000
			total := 0
			b.ReportAllocs()
			for b.Loop() {
				if churn {
					item.Rev++
					a.c.st.setIfNewer(item)
				}
				a.c.sendDigest(a)
				total += pumpPair(b, a, z)
			}
			b.ReportMetric(float64(total)/float64(b.N), "wire-B/op")
			if got, _ := z.c.st.get("bind", item.Key); churn && got.Rev != item.Rev {
				b.Fatal("revision missed")
			}
		})
	}
}

func BenchmarkClusterPurge25K(b *testing.B) {
	a, z := shardPair()
	fillShard(a, z, 25000)
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		if a.c.st.purge(now) != 0 {
			b.Fatal("premature expiry")
		}
	}
}

func BenchmarkClusterCheckpoint25K(b *testing.B) {
	a, z := shardPair()
	fillShard(a, z, 25000)
	path := filepath.Join(b.TempDir(), "replica.json")
	b.ReportAllocs()
	for b.Loop() {
		if err := a.c.st.save(path, true); err != nil {
			b.Fatal(err)
		}
	}
}

// TestClusterShardRecovery25K is an opt-in isolated TLS exercise. It uses
// cluster records rather than a SIP registrar, so also exercise the actual
// subscriber store before sizing a deployment.
func TestClusterShardRecovery25K(t *testing.T) {
	if os.Getenv("HYPERION_CLUSTER_BENCH") != "1" {
		t.Skip("opt-in: HYPERION_CLUSTER_BENCH=1")
	}
	root := t.TempDir()
	da, db := filepath.Join(root, "a"), filepath.Join(root, "b")
	// The first node holds the data. Its name sorts after the empty node,
	// so the empty peer has to initiate the cold repair.
	if err := Init(da, "unit", "second"); err != nil {
		t.Fatal(err)
	}
	options := func(dir, node string) Options {
		o := opts(dir, node, "synthetic")
		o.Heartbeat = 100 * time.Millisecond
		o.DeadAfter = 5 * time.Second
		o.AntiEntropy = time.Minute // link-up alone must be sufficient
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		return o
	}
	a, _ := start(t, options(da, "second"), "accounts")
	join(t, a, db, "first")
	payload := json.RawMessage(`{"contact":"` + strings.Repeat("x", 490) + `"}`)
	expiry := time.Now().Add(time.Hour)
	const n = 25000
	key := func(i int) string { return "node|phone" + strconv.Itoa(i) }
	for i := range n {
		if _, err := a.Put("bind", key(i), payload, expiry); err != nil {
			t.Fatal(err)
		}
	}
	a.flushQueue()
	startAt := time.Now()
	b, _ := start(t, options(db, "first"), "accounts")
	eventually(t, "full cold replication", func() bool { return b.st.counts()["bind"] == n })
	cold := time.Since(startAt)
	b.mu.RLock()
	l := b.links["second"]
	b.mu.RUnlock()
	if l == nil || !l.selective {
		t.Fatal("selective repair not negotiated")
	}
	check := func(peer *Cluster) {
		now := time.Now()
		if peer.st.digest("bind", now) != a.st.digest("bind", now) {
			t.Fatal("legacy digests disagree")
		}
		if !peer.Alive("second") || !a.Alive("first") {
			t.Fatal("replica not connected")
		}
	}
	check(b)
	// Churn in both directions without any periodic repair pass.
	startAt = time.Now()
	for i := range 5000 {
		src := a
		if i%2 != 0 {
			src = b
		}
		if _, err := src.Put("bind", key(i), payload, expiry); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "two-way incremental replication", func() bool {
		return b.applied.Load() >= n+2500 && a.applied.Load() >= 2500
	})
	churn := time.Since(startAt)
	check(b)
	b.Stop()
	eventually(t, "clean departure", func() bool { return !a.Alive("first") })
	for i := range 1000 {
		a.Delete("bind", key(i))
	}
	for i := 1000; i < 2000; i++ {
		if _, err := a.Put("bind", key(i), payload, expiry); err != nil {
			t.Fatal(err)
		}
	}
	a.flushQueue()
	startAt = time.Now()
	back, _ := start(t, options(db, "first"), "accounts")
	eventually(t, "recovery from local checkpoint", func() bool {
		return back.applied.Load() >= 2000 && back.st.counts()["bind"] == n-1000
	})
	restart := time.Since(startAt)
	check(back)
	t.Logf("TLS isolated synthetic bindings=%d payload_bytes=%d cold=%s two_way_5000_updates=%s restart_after_1000_deletes_and_1000_renewals=%s applied_on_restart=%d", n, len(payload), cold, churn, restart, back.applied.Load())
}
