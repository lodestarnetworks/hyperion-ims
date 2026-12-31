package cluster

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Run in a quiet, isolated network namespace. lo counts IP traffic,
// including TLS, retries and heartbeat traffic, once in the TX direction.
func meshBytes(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 10 && f[0] == "lo:" {
			n, err := strconv.ParseUint(f[9], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatal("no loopback device")
	return 0
}

func meshCPU(t *testing.T) time.Duration {
	t.Helper()
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// TestClusterRegionalMesh counts real mutual TLS traffic between in-process
// nodes. The sample is a burst of synthetic records, not SIP registrations.
// The recovery step deliberately removes keys at one replica, then uses
// the normal selective repair protocol. It does not model a WAN partition.
func TestClusterRegionalMesh(t *testing.T) {
	if os.Getenv("HYPERION_CLUSTER_BENCH") != "1" {
		t.Skip("opt-in: HYPERION_CLUSTER_BENCH=1")
	}
	for _, n := range []int{3, 6, 12} {
		for _, replicas := range []int{0, 2} {
			t.Run(fmt.Sprintf("%d_nodes/shadow_%d", n, replicas), func(t *testing.T) { qualifyMesh(t, n, replicas) })
		}
	}
}

func qualifyMesh(t *testing.T, count, replicas int) {
	root := t.TempDir()
	const updates = 1200
	const missing = 64
	const heartbeat = 100 * time.Millisecond
	nodes := make([]*Cluster, count)
	var mu sync.Mutex
	var latencies []time.Duration
	for i := range count {
		name := fmt.Sprintf("core-%02d", i)
		dir := filepath.Join(root, name)
		if i == 0 {
			if err := Init(dir, "lab", name); err != nil {
				t.Fatal(err)
			}
		} else {
			join(t, nodes[0], dir, name)
		}
		o := opts(dir, name, fmt.Sprintf("site-%d", i%3))
		o.Heartbeat, o.DeadAfter, o.AntiEntropy = heartbeat, 5*time.Second, time.Minute
		o.ShadowReplicas = replicas
		o.Log = slog.New(slog.DiscardHandler)
		c, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		nodes[i] = c
		c.SetLocal([]string{"scscf"}, nil, []string{"reg"}, "")
		c.SetStats(func() map[string]int64 { return map[string]int64{"sample_ns": time.Now().UnixNano()} })
		c.Handle("reg", func(it Item) {
			mu.Lock()
			latencies = append(latencies, time.Since(time.Unix(0, it.Rev)))
			mu.Unlock()
		})
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Stop)
	}
	// Require a fresh heartbeat on each authenticated link before measurement.
	joined := time.Now().UnixNano()
	ready := func(c *Cluster) bool {
		c.mu.RLock()
		defer c.mu.RUnlock()
		if len(c.links) != count-1 {
			return false
		}
		for name, l := range c.links {
			m := c.members[name]
			if !l.selective || m == nil || m.State != "alive" || m.Stats["sample_ns"] <= joined {
				return false
			}
		}
		return true
	}
	eventually(t, "full mesh of live selective links", func() bool {
		for _, c := range nodes {
			if !ready(c) {
				return false
			}
		}
		return true
	})
	key := func(i int) string { return fmt.Sprintf("sip:sample%06d@example.test", i) }
	payload := json.RawMessage(`{"contact":"` + strings.Repeat("x", 490) + `"}`)
	exp := time.Now().Add(time.Hour)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	tx := meshBytes(t)
	cpu := meshCPU(t)
	started := time.Now()
	for i := range updates {
		if _, err := nodes[i%count].Put("reg", key(i), payload, exp); err != nil {
			t.Fatal(err)
		}
	}
	// Sample the oldest still queued local publication. This lower bound
	// excludes the network and receiver. Revision times use the same clock.
	var queueAge time.Duration
	for {
		for _, c := range nodes {
			c.qmu.Lock()
			if len(c.queue) > 0 {
				queueAge = max(queueAge, time.Since(time.Unix(0, c.queue[0].Rev)))
			}
			c.qmu.Unlock()
		}
		mu.Lock()
		got := len(latencies)
		mu.Unlock()
		if got >= updates*(count-1) {
			break
		}
		if time.Since(started) > 10*time.Second {
			t.Fatalf("only %d remote deliveries", got)
		}
		time.Sleep(time.Millisecond)
	}
	for _, c := range nodes {
		c.flushQueue() // wait for the comparison after the last published batch
	}
	elapsed := time.Since(started)
	cpu = meshCPU(t) - cpu
	tx = meshBytes(t) - tx
	runtime.ReadMemStats(&after)
	mu.Lock()
	samples := slices.Clone(latencies)
	mu.Unlock()
	slices.Sort(samples)
	if len(samples) != updates*(count-1) {
		t.Fatalf("unexpected remote deliveries: %d", len(samples))
	}
	var projected, different uint64
	var age time.Duration
	for _, c := range nodes {
		if !ready(c) {
			t.Fatal("link lost during burst")
		}
		st := c.Status()
		if replicas == 0 {
			if st.ShadowPlacement != nil {
				t.Fatal("unexpected shadow on default mesh")
			}
		} else {
			s := st.ShadowPlacement
			if s == nil || s.Sites != 3 || s.Candidates != count || s.Publications != updates/uint64(count) || s.MeshRecipients != s.Publications*uint64(count-1) || s.Shortfall != 0 || s.ProjectedRecipients < s.Publications*2 || s.ProjectedRecipients > s.Publications*3 {
				t.Fatalf("incorrect placement counters: %+v", s)
			}
			projected += s.ProjectedRecipients
			different += s.DifferentPrimary
		}
		for _, m := range st.Members {
			if !m.Self {
				age = max(age, time.Since(time.Unix(0, m.Stats["sample_ns"])))
			}
		}
	}
	// Force repair from multiple peers, including an older live value
	// overwritten by a withdrawal. The old value must not win on any node.
	victim := nodes[count-1]
	old, ok := victim.Get("reg", key(0))
	if !ok {
		t.Fatal("missing original")
	}
	nodes[0].Delete("reg", key(0))
	eventually(t, "withdrawal", func() bool {
		for _, c := range nodes {
			if it, ok := c.Get("reg", key(0)); !ok || !it.Del {
				return false
			}
		}
		return true
	})
	for i := range missing {
		victim.Drop("reg", key(i))
	}
	if !victim.st.setIfNewer(old) {
		t.Fatal("could not inject stale value")
	}
	repair := time.Now()
	victim.Sync()
	for {
		if it, ok := victim.Get("reg", key(0)); ok && it.Del && victim.st.counts()["reg"] == updates-1 {
			break
		}
		if time.Since(repair) > 10*time.Second {
			t.Fatal("missing recovery or withdrawal")
		}
		time.Sleep(time.Millisecond)
	}
	recovered := time.Since(repair)
	now := time.Now()
	want := nodes[0].st.digest("reg", now)
	for _, c := range nodes {
		withdrawn, ok := c.Get("reg", key(0))
		if !ok || !withdrawn.Del || c.st.digest("reg", now) != want || c.applyDrops.Load() != 0 || !ready(c) {
			t.Fatalf("%s did not converge, lost its link or dropped frames", c.Name())
		}
	}
	t.Logf("nodes=%d replicas=%d projected_recipients=%d different_primary=%d sites=3 links=%d updates=%d payload_B=%d remote_applies=%d fanout=%d burst_ms=%.2f tx_B=%d cpu_ms=%.2f alloc_B=%d heap_end_B=%d sampled_queue_max_us=%d publish_apply_p95_us=%d heartbeat_age_max_us=%d repair_%d_us=%d drops=0",
		count, replicas, projected, different, count*(count-1)/2, updates, len(payload), len(samples), count-1, elapsed.Seconds()*1000, tx, cpu.Seconds()*1000, after.TotalAlloc-before.TotalAlloc, after.HeapAlloc, queueAge.Microseconds(), samples[(len(samples)*95-1)/100].Microseconds(), age.Microseconds(), missing, recovered.Microseconds())
}
