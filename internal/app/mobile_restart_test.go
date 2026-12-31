package app

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
)

// Run the election against the actual peer links and two private data
// directories. Only the address operations are simulated. Start both
// members before allowing either to vote.
func restartEdge(t *testing.T, c *config.Config, join *cluster.Cluster) *App {
	t.Helper()
	(&fakeInterface{}).install(t)
	log := slog.New(slog.DiscardHandler)
	a := &App{Log: log, Env: core.NewEnv(c, log, nil, events.NewBus(64), nil), float: newFloating(c)}
	a.P = pcscf.New(a.Env, diameter.NewNode(diameter.Config{Logger: log}), nil)
	if err := a.shareEdge(c); err != nil {
		t.Fatal(err)
	}
	if err := a.beginMobileRestart(c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(c.Data.Dir, "pcscf-ues.json")
	a.P.Start(path)
	opt := cluster.Options{Dir: c.ClusterDir(), Node: c.Node.Name, Listen: "127.0.0.1:0", Heartbeat: 50 * time.Millisecond, DeadAfter: 2 * time.Second, Log: log}
	if join != nil {
		opt.Peers = []string{join.Addr()}
	}
	cl, err := cluster.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	a.Cluster = cl
	cl.SetLocal([]string{"pcscf"}, nil, []string{a.edge.phones.ns, a.edge.calls.ns, NSMedia}, "")
	a.edge.start(cl)
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.stopFailover(); cl.Stop(); a.P.Stop(path) })
	f := a.float
	f.carries(a.edge.at)
	if a.edge.other.IsValid() {
		f.copies[a.edge.other] = f.copies[a.edge.at]
	}
	f.deadAfter = opt.DeadAfter
	f.ready = time.Now()
	f.publish(cl)
	return a
}

func restartBytes(t *testing.T, c *config.Config, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(c.Data.Dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func seedRestart(t *testing.T, dual bool, phones ...string) (*config.Config, *config.Config) {
	t.Helper()
	dirs := []string{t.TempDir(), t.TempDir()}
	var owner, observer *config.Config
	// Create a cluster and synthetic disk fixtures. Put an obsolete positive
	// registration on the preferred member. Only the first pair of receipts
	// is prebuilt. The repeated restart uses the actual shutdown path.
	t.Run("seed", func(t *testing.T) {
		setup := func(index, prio int) func(*config.Config) {
			return func(c *config.Config) {
				c.Data.Dir = dirs[index]
				if dual {
					pairedConfig(c)
				}
				for i := range c.Cluster.Floating {
					c.Cluster.Floating[i].Priority = prio
				}
			}
		}
		a := configuredEdge(t, "edge-a", nil, setup(0, 200), "withdrawn@ims.test")
		b := configuredEdge(t, "edge-b", a.Cluster, setup(1, 100), phones...)
		owner, observer = b.Env.Cfg().Clone(), a.Env.Cfg().Clone()
		owner.Cluster.MobileRestartPeer, observer.Cluster.MobileRestartPeer = "edge-a", "edge-b"
		for _, x := range []struct {
			a    *App
			c    *config.Config
			kind string
		}{{a, observer, "witness"}, {b, owner, "owner"}} {
			secret, err := cluster.ReadSecret(x.c.ClusterDir())
			if err != nil {
				t.Fatal(err)
			}
			key, err := clusterKey(secret, "hyperion/cluster/mobile-restart/v1")
			if err != nil {
				t.Fatal(err)
			}
			r := mobileRestart{self: x.c.Node.Name, peer: x.c.Cluster.MobileRestartPeer, key: key, edge: x.a.edge}
			var body []byte
			if x.kind == "owner" {
				body = restartBytes(t, x.c, "pcscf-ues.json")
			}
			p := r.receipt(x.kind, strings.Repeat("7", 32), body)
			data, _ := json.Marshal(p)
			if err := os.WriteFile(filepath.Join(x.c.ClusterDir(), restartIdentity), data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(x.c.Data.Dir, restartFile), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	return owner, observer
}

func TestMobileRestartTogether(t *testing.T) {
	const first, second, stale = "first@ims.test", "second@ims.test", "withdrawn@ims.test"
	for _, tc := range []struct {
		name   string
		dual   bool
		phones []string
	}{
		{"peer_has_both", false, []string{first, second}},
		{"dual_peer_has_both", true, []string{first, second}},
		{"withdrawn_last_phone", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, observer := seedRestart(t, tc.dual, tc.phones...)
			for _, name := range []string{"restart", "repeat"} {
				if !t.Run(name, func(t *testing.T) {
					// Cleanup runs in reverse order. Stop the observer first.
					b := restartEdge(t, owner, nil)
					a := restartEdge(t, observer, b.Cluster)
					if !a.P.PhonesAway() || !b.P.PhonesAway() || a.P.StandbyPhones() != 0 || b.P.StandbyPhones() != len(tc.phones) {
						t.Fatal("unexpected phone table before any election")
					}
					if len(restartBytes(t, owner, restartFile)) != 0 || len(restartBytes(t, observer, restartFile)) != 0 {
						t.Fatal("old receipts reusable")
					}
					eventuallyApp(t, "one owner and matching live witness", func() bool {
						a.elect(a.Cluster)
						b.elect(b.Cluster)
						if a.float.holds(a.edge.at) {
							t.Fatal("preferred member took an unverified disk copy")
						}
						return b.float.holds(b.edge.at) && a.edge.restart.witness == b.edge.restart.running && !b.P.PhonesUntold() && a.P.StandbyPhones() == len(tc.phones)
					})
					actual, _ := b.P.Count()
					if actual != len(tc.phones) || len(b.P.UEs(stale)) != 0 || !a.P.PhonesAway() || tc.dual && !b.float.holds(b.edge.other) {
						t.Fatal("wrong ownership or registration count")
					}
					for _, id := range tc.phones {
						if len(b.P.UEs(id)) != 1 {
							t.Fatal("valid registration lost")
						}
					}
					t.Logf("RESTART dual=%t serving=%d liveCopies=%d obsolete=0", tc.dual, actual, a.P.StandbyPhones())
				}) {
					return
				}
				var before, after restartReceipt
				if json.Unmarshal(restartBytes(t, owner, restartFile), &before) != nil || json.Unmarshal(restartBytes(t, observer, restartFile), &after) != nil || before.Kind != "owner" || after.Kind != "witness" || before.Turn != after.Turn || !validTurn(before.Turn) || before.Turn == strings.Repeat("7", 32) {
					t.Fatal("clean stop did not produce a new matched pair")
				}
				if string(restartBytes(t, observer, "pcscf-ues.json")) != "null" {
					t.Fatal("standby wrote phone copies")
				}
			}
		})
	}
}

func TestMobileRestartVote(t *testing.T) {
	now := time.Now()
	turn := strings.Repeat("a", 32)
	makeOwner := func() *mobileRestart {
		return &mobileRestart{edge: &edgePhones{at: netip.MustParseAddr(edgeVIP)}, self: "edge-b", peer: "edge-a", offer: turn}
	}
	for _, reason := range []string{"matching", "missing", "different", "one-way", "indirect", "late", "stopped", "prior hold", "preempt", "bad rank", "unpaired", "third claimant", "unready", "stale echo", "holder"} {
		t.Run(reason, func(t *testing.T) {
			r := makeOwner()
			peer := member("edge-a", false, false, failover.LastRank)
			peer.DirectClaims = true
			c := &peer.Floating[0]
			c.Restart = "wait.edge-b." + turn
			echo := failover.Claim{Address: edgeVIP, Restart: r.signal()}
			peer.Hears = map[string]cluster.Heard{"edge-b": {Floating: []failover.Claim{echo}}}
			var others []cluster.Member
			switch reason {
			case "missing":
				peer = cluster.Member{}
			case "different":
				c.Restart = "wait.edge-b." + strings.Repeat("b", 32)
			case "indirect":
				peer.DirectClaims = false
			case "one-way":
				peer.Hears = nil
			case "late":
				peer.Late = true
			case "stopped":
				peer.State = "left"
			case "prior hold":
				c.Since = 1
			case "preempt":
				c.Preempt = true
			case "bad rank":
				c.Priority = 200
			case "unpaired":
				c.Together = paired6
			case "third claimant":
				others = append(others, member("edge-c", false, false, 1))
			case "unready":
				c.Waiting = true
			case "stale echo":
				peer.Hears["edge-b"].Floating[0].Restart = "offer.edge-a." + strings.Repeat("c", 32)
			case "holder":
				c.Held = true
			}
			others = append(others, peer)
			wait, forget, _ := r.vote(others, false, now, now, time.Second)
			if (reason == "matching") != (!wait && !forget) {
				t.Fatal("incorrect decision")
			}
			if wait {
				wait, forget, _ = r.vote(others, false, now, now.Add(time.Second), time.Second)
				if wait || !forget || r.offer != "" {
					t.Fatal("expiry did not discard disk copy and end wait")
				}
			}
		})
	}
	r := makeOwner()
	r.offer, r.yielding = "", turn
	for i := 0; i <= 2; i++ {
		wait, _, _ := r.vote(nil, false, now, now.Add(time.Duration(i)*time.Second), time.Second)
		if wait != (i < 2) || (r.signal() != "") != (i == 0) {
			t.Fatal("standby competed before its last promise expired")
		}
	}
}

func TestMobileRestartReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), restartFile)
	fresh := func() *mobileRestart {
		return &mobileRestart{edge: &edgePhones{a: &App{Log: slog.New(slog.DiscardHandler)}, at: netip.MustParseAddr(edgeVIP)}, self: "edge-b", peer: "edge-a", path: path}
	}
	r := fresh()
	b := []byte("private registration snapshot")
	r.take()
	r.leave(true)
	r.finish(b)
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "private") || strings.Contains(string(data), "edge") {
		t.Fatal("receipt missing or contains source data")
	}
	for _, tc := range []string{"correct", "changed", "new key", "different peer", "different group", "torn", "replayed", "disabled"} {
		t.Run(tc, func(t *testing.T) {
			x := fresh()
			input := b
			marker := data
			switch tc {
			case "changed":
				input = []byte("older registration snapshot")
			case "new key":
				x.key[0]++
			case "different peer":
				x.peer = "edge-c"
			case "different group":
				x.edge.other = netip.MustParseAddr(paired6)
			case "torn":
				marker = data[:len(data)-1]
			}
			if err := os.WriteFile(path, marker, 0600); err != nil {
				t.Fatal(err)
			}
			if tc == "replayed" {
				if err := fresh().consume(path); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "disabled" {
				c := config.Default()
				c.Data.Dir = filepath.Dir(path)
				if err := (&App{}).beginMobileRestart(c); err != nil {
					t.Fatal(err)
				}
			}
			if err := x.consume(path); err != nil {
				t.Fatal(err)
			}
			if x.accept(input) != (tc == "correct") {
				t.Fatal("incorrect receipt decision")
			}
		})
	}
}

// A verified offer authorises at most one attempt. If the kernel refuses
// either address, retry after the other member has held the pair and
// withdrawn the registration without our seeing that individual update.
func TestMobileRestartAcquisitionFailure(t *testing.T) {
	const phone = "saved@ims.test"
	for _, refuse := range []string{edgeVIP, paired6} {
		t.Run(refuse, func(t *testing.T) {
			owner, observer := seedRestart(t, true, phone)
			b := restartEdge(t, owner, nil)
			a := restartEdge(t, observer, b.Cluster)
			f := b.float
			original := f.acquire
			refused := false
			f.acquire = func(x failover.Address) error {
				if x.Prefix.Addr().String() == refuse {
					refused = true
					return errors.New("address unavailable")
				}
				return original(x)
			}
			eventuallyApp(t, "attempted restoration", func() bool {
				a.elect(a.Cluster)
				b.elect(b.Cluster)
				return refused
			})
			if !b.P.PhonesAway() || f.holds(b.edge.at) || f.holds(b.edge.other) {
				t.Fatal("partially restored the pair")
			}
			if n := b.P.StandbyPhones(); n != 0 {
				t.Errorf("failed attempt retained %d disk-only phones", n)
			}
			f.acquire = original
			self := pairMember("edge-b", true, 100)
			replacement := pairMember("edge-a", false, 200)
			for i := range replacement.Floating {
				replacement.Floating[i].Held = true
				replacement.Floating[i].Since = time.Now().UnixNano()
			}
			replacement.Floating[1].Since = replacement.Floating[0].Since
			b.electAmong("edge-b", []cluster.Member{self, replacement})
			b.electAmong("edge-b", []cluster.Member{self})
			if !f.holds(b.edge.at) || !f.holds(b.edge.other) {
				t.Fatal("retry did not take the addresses")
			}
			if b.edge.restart.signal() != "" {
				t.Fatal("retry advertised a clean restart after a failed acquisition")
			}
			if n, _ := b.P.Count(); n != 0 || len(b.P.UEs(phone)) != 0 {
				t.Fatalf("retry served %d obsolete registrations", n)
			}
		})
	}
}

func TestMobileRestartReleaseFailure(t *testing.T) {
	for _, refuse := range []string{edgeVIP, paired6} {
		t.Run(refuse, func(t *testing.T) {
			owner, observer := seedRestart(t, true, "saved@ims.test")
			failed := false
			t.Run("stop", func(t *testing.T) {
				b := restartEdge(t, owner, nil)
				a := restartEdge(t, observer, b.Cluster)
				eventuallyApp(t, "owner and witness", func() bool {
					a.elect(a.Cluster)
					b.elect(b.Cluster)
					return b.float.holds(b.edge.at) && a.edge.restart.witness == b.edge.restart.running && !b.P.PhonesUntold()
				})
				release := b.float.release
				b.float.release = func(x failover.Address) error {
					if x.Prefix.Addr().String() == refuse {
						failed = true
						return errors.New("release failed")
					}
					return release(x)
				}
			})
			if !failed {
				t.Fatal("did not exercise failed release")
			}
			if len(restartBytes(t, owner, restartFile)) != 0 {
				t.Fatal("certified a clean departure despite failed address release")
			}
		})
	}
}

func TestMobileRestartDisable(t *testing.T) {
	c := config.Default()
	c.Data.Dir = t.TempDir()
	marker := filepath.Join(c.Data.Dir, restartFile)
	phones := filepath.Join(c.Data.Dir, "pcscf-ues.json")
	for _, v := range []string{"", "torn"} {
		if err := os.WriteFile(marker, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(phones, []byte(`[{"impi":"old@ims.test"}]`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := (&App{}).beginMobileRestart(c); err == nil {
			t.Error("disabled restart would load unverified disk entries")
		}
		if err := os.Remove(phones); err != nil {
			t.Fatal(err)
		}
		if err := (&App{}).beginMobileRestart(c); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Error("left old receipt after retirement")
		}
	}
}

func TestMobileRestartRetireOneDirectory(t *testing.T) {
	for _, move := range []string{"data", "identity", "disable"} {
		t.Run(move, func(t *testing.T) {
			owner, _ := seedRestart(t, false, "obsolete@ims.test")
			a := &App{Log: slog.New(slog.DiscardHandler)}
			r := &mobileRestart{edge: &edgePhones{a: a, at: netip.MustParseAddr(edgeVIP)}, self: owner.Node.Name, peer: owner.Cluster.MobileRestartPeer}
			secret, err := cluster.ReadSecret(owner.ClusterDir())
			if err != nil {
				t.Fatal(err)
			}
			r.key, err = clusterKey(secret, "hyperion/cluster/mobile-restart/v1")
			if err != nil {
				t.Fatal(err)
			}
			path, identity := filepath.Join(owner.Data.Dir, restartFile), filepath.Join(owner.ClusterDir(), restartIdentity)
			snapshot := restartBytes(t, owner, "pcscf-ues.json")
			if len(restartBytes(t, owner, restartFile)) == 0 {
				t.Fatal("missing initial receipt")
			}
			alt := *r
			alt.identity = identity
			switch move {
			case "disable":
				if err := retireRestart(filepath.Join(t.TempDir(), restartFile), identity); err != nil {
					t.Fatal(err)
				}
			case "data":
				if err := alt.consume(filepath.Join(t.TempDir(), restartFile)); err != nil {
					t.Fatal(err)
				}
			case "identity":
				alt.identity = filepath.Join(t.TempDir(), restartIdentity)
				if err := alt.consume(path); err != nil {
					t.Fatal(err)
				}
			}
			if alt.accept(snapshot) {
				t.Fatal("an intervening startup could use just one receipt")
			}
			r.identity = identity
			if err := r.consume(path); err != nil {
				t.Fatal(err)
			}
			if r.accept(snapshot) {
				t.Fatal("old pair usable after reverting one directory")
			}
		})
	}
}

func TestMobileRestartMissingObserver(t *testing.T) {
	owner, _ := seedRestart(t, false, "obsolete@ims.test")
	b := restartEdge(t, owner, nil)
	if b.P.StandbyPhones() != 1 {
		t.Fatal("expected the local phone to be held pending agreement")
	}
	self := []cluster.Member{member("edge-b", true, false, 100)}
	b.electAmong("edge-b", self)
	if b.float.holds(b.edge.at) || !b.P.PhonesAway() {
		t.Fatal("took the address before agreement")
	}
	b.float.ready = time.Now().Add(-2 * b.float.deadAfter)
	b.electAmong("edge-b", self)
	n, _ := b.P.Count()
	if !b.float.holds(b.edge.at) || n != 0 || b.P.StandbyPhones() != 0 {
		t.Fatalf("missing observer should allow fresh service with zero saved phones, got %d", n)
	}
}

func TestMobileRestartCheck(t *testing.T) {
	vip := netip.MustParseAddr(edgeVIP)
	f := &floating{held: map[netip.Addr]bool{}}
	edge := &edgePhones{a: &App{float: f}, at: vip}
	r := &mobileRestart{edge: edge, self: "edge-a", peer: "edge-b"}
	peer := member("edge-b", false, true, 100)
	peer.DirectClaims = true
	peer.Hears = map[string]cluster.Heard{"edge-a": {}}
	peer.Floating[0].Since = 1
	turn := strings.Repeat("a", 32)
	peer.Floating[0].Restart = "run.edge-a." + turn
	want := func(status string, members ...cluster.Member) {
		t.Helper()
		c := r.check(members)
		if c.Status != status || c.Detail == "" || c.Hint == "" || strings.Contains(c.Detail+c.Hint, turn) {
			t.Fatalf("unexpected restart check: %+v", c)
		}
	}
	want("warn", peer)
	r.witness = turn
	want("ok", peer)
	want("warn")
	peer.Hears["edge-a"] = cluster.Heard{Unsure: true}
	want("warn", peer)
	peer.Hears["edge-a"] = cluster.Heard{}
	peer.Late = true
	want("warn", peer)
	peer.Late = false
	want("warn", peer, member("other", false, false, 10))
	peer.DirectClaims = false
	want("warn", peer)
	peer.DirectClaims = true
	r.attempted = true
	want("warn", peer)
	f.held[vip] = true
	r.running = turn
	want("ok")
	_, _, changed := r.vote([]cluster.Member{peer}, true, time.Now(), time.Now(), time.Second)
	if !changed || !r.unsafe || r.signal() != "" {
		t.Fatal("did not withdraw readiness after a conflict")
	}
	want("warn")
}
