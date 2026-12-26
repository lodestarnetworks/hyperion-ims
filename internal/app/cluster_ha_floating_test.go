package app

import (
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// fakeInterface stands for the interface of the floating addresses: the
// moves made on it, in order, and whether it has the address.
type fakeInterface struct {
	mu       sync.Mutex
	has      bool
	moves    []string
	announce error // what announcing returns
	broken   error // what adding the address returns (not added)
	unknown  error // what asking whether it has the address returns
}

func (fi *fakeInterface) install(t *testing.T) {
	t.Helper()
	saved := floatActions
	t.Cleanup(func() { floatActions = saved; failover.SetFloating(nil) })
	move := func(what string, has bool) func(failover.Address) error {
		return func(failover.Address) error {
			fi.mu.Lock()
			defer fi.mu.Unlock()
			fi.moves = append(fi.moves, what)
			if what == "give" {
				fi.has = false
				return nil
			}
			if fi.broken != nil {
				return fi.broken
			}
			fi.has = has
			return fi.announceErr()
		}
	}
	floatActions.acquire = move("take", true)
	floatActions.refresh = move("announce", true)
	floatActions.release = move("give", false)
	floatActions.present = func(failover.Address) (bool, error) {
		fi.mu.Lock()
		defer fi.mu.Unlock()
		return fi.has, fi.unknown
	}
}

func (fi *fakeInterface) set(f func(fi *fakeInterface)) {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	f(fi)
}

func (fi *fakeInterface) announceErr() error {
	if fi.announce == nil {
		return nil
	}
	return fmt.Errorf("%w: %v", failover.ErrNotAnnounced, fi.announce)
}

func (fi *fakeInterface) list() string {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	return strings.Join(fi.moves, ",")
}

// floatApp is an App with only what the floating addresses use.
func floatApp(t *testing.T, cfg *config.Config) *App {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	a := &App{Log: log, Env: core.NewEnv(cfg, log, nil, events.NewBus(64), nil)}
	a.float = newFloating(cfg)
	return a
}

func floatConfig(node string, prio int) *config.Config {
	cfg := config.Default()
	cfg.Node.Name = node
	cfg.Cluster.Floating = []config.FloatingAddress{{Address: "192.0.2.10/24", Interface: "eth9", Priority: prio}}
	cfg.Cluster.Heartbeat.Duration = 20 * time.Millisecond
	cfg.Cluster.DeadAfter.Duration = 100 * time.Millisecond
	return cfg
}

// TestFloatingLeftoverReleased: a node starting with its floating address
// already on the interface (left there by a run that crashed) gives it up
// before any election, and takes it again only once elected.
func TestFloatingLeftoverReleased(t *testing.T) {
	fi := &fakeInterface{has: true}
	fi.install(t)
	cfg := floatConfig("lf-1", 100)
	a := floatApp(t, cfg)
	dir := filepath.Join(t.TempDir(), "cluster")
	if err := cluster.Init(dir, "unit", "lf-1"); err != nil {
		t.Fatal(err)
	}
	cl, err := cluster.New(cluster.Options{Dir: dir, Node: "lf-1", Listen: "127.0.0.1:0", Log: a.Log})
	if err != nil {
		t.Fatal(err)
	}
	a.Cluster = cl
	a.startFailover(cl, cfg)
	defer a.stopFailover()
	vip := netip.MustParseAddr("192.0.2.10")
	if got := fi.list(); got != "give" || a.float.holds(vip) {
		t.Fatalf("at start: moves %q, held %v", got, a.float.holds(vip))
	}
	if c := cl.Members()[0].Floating; len(c) != 1 || c[0].Held {
		t.Fatalf("claimed at start: %+v", c)
	}
	eventuallyApp(t, "elected", func() bool { return a.float.holds(vip) })
	if got := fi.list(); got != "give,take" {
		t.Fatalf("moves %q", got)
	}
}

func member(name string, self bool, held bool, prio int) cluster.Member {
	return cluster.Member{Name: name, Self: self, State: "alive",
		Floating: []failover.Claim{{Address: "192.0.2.10", Priority: prio, Held: held}}}
}

// TestFloatingAnnouncedAgain: the holder announces the address again when
// another node claims it too (two holders after the cluster link healed),
// again once that node gave way, and every floatRefresh while it holds it.
func TestFloatingAnnouncedAgain(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := floatApp(t, floatConfig("n1", 200))
	vip := netip.MustParseAddr("192.0.2.10")
	elect := func(otherHolds bool) {
		a.electAmong("n1", []cluster.Member{member("n1", true, a.float.holds(vip), 200), member("n2", false, otherHolds, 100)})
	}
	elect(false)
	if got := fi.list(); got != "take" {
		t.Fatalf("moves %q", got)
	}
	elect(false)
	if got := fi.list(); got != "take" {
		t.Fatalf("announced with nothing new: %q", got)
	}
	// The link between the nodes heals: both hold the address.
	elect(true)
	elect(true)
	if got := fi.list(); got != "take,announce" || !a.float.holds(vip) {
		t.Fatalf("on the other claim: %q", got)
	}
	// The other node gave way.
	elect(false)
	if got := fi.list(); got != "take,announce,announce" {
		t.Fatalf("once the other gave way: %q", got)
	}
	a.float.mu.Lock()
	a.float.announced[vip] = time.Now().Add(-floatRefresh)
	a.float.mu.Unlock()
	elect(false)
	elect(false)
	if got := fi.list(); got != "take,announce,announce,announce" {
		t.Fatalf("refresh: %q", got)
	}
}

// TestFloatingAnnounceFailure: an address added but not announced is held
// (the interface has it), the failure is reported once and not taken for
// an announcement, and announcing is tried again at the heartbeat a second
// later, then two, doubling up to floatRefresh, until it goes through.
func TestFloatingAnnounceFailure(t *testing.T) {
	fi := &fakeInterface{announce: fmt.Errorf("network is down")}
	fi.install(t)
	a := floatApp(t, floatConfig("n1", 200))
	vip := netip.MustParseAddr("192.0.2.10")
	elect := func() {
		a.electAmong("n1", []cluster.Member{member("n1", true, a.float.holds(vip), 200), member("n2", false, false, 100)})
	}
	retryIn := func() time.Duration {
		a.float.mu.Lock()
		defer a.float.mu.Unlock()
		return time.Until(a.float.retryAt[vip])
	}
	due := func() {
		a.float.mu.Lock()
		a.float.retryAt[vip] = time.Now().Add(-time.Millisecond)
		a.float.mu.Unlock()
	}
	elect()
	if !a.float.holds(vip) || !slices.Contains(a.float.claims(), failover.Claim{Address: "192.0.2.10", Priority: 200, Held: true}) {
		t.Fatal("an address on the interface but not announced is not held")
	}
	a.float.mu.Lock()
	announced := a.float.announced[vip]
	a.float.mu.Unlock()
	if !announced.IsZero() {
		t.Fatal("a failed announcement taken for one")
	}
	if d := retryIn(); d <= 0 || d > time.Second {
		t.Fatalf("announced again in %v after the first failure", d)
	}
	elect()
	if got := fi.list(); got != "take" {
		t.Fatalf("announced again before its time: %q", got)
	}
	due()
	elect()
	if got := fi.list(); got != "take,announce" {
		t.Fatalf("moves %q", got)
	}
	if d := retryIn(); d <= time.Second || d > 2*time.Second {
		t.Fatalf("announced again in %v after the second failure", d)
	}
	if n := len(a.Env.Events.Recent(10, "cluster.floating", "")); n != 2 {
		t.Fatalf("%d floating events (one taken, one failure expected)", n)
	}
	fi.set(func(fi *fakeInterface) { fi.announce = nil })
	due()
	elect()
	elect()
	if got := fi.list(); got != "take,announce,announce" {
		t.Fatalf("once announcing works: %q", got)
	}
	a.float.mu.Lock()
	failing := a.float.annFails[vip]
	a.float.mu.Unlock()
	if failing != 0 {
		t.Fatal("still failing once announced")
	}
	for n, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 5: 16 * time.Second, 6: floatRefresh, 60: floatRefresh} {
		if got := announceRetry(n); got != want {
			t.Fatalf("after %d failures: again in %v, want %v", n, got, want)
		}
	}
}

// TestFloatingGoneGivenUp: a held address that its refresh cannot put
// back is kept while the interface still has it (or that cannot be told);
// once it is gone, this node gives it up, says so, and stops claiming it
// for a while, so that the other node is elected; then it claims it again
// without taking it from that node.
func TestFloatingGoneGivenUp(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := floatApp(t, floatConfig("n1", 200))
	vip := netip.MustParseAddr("192.0.2.10")
	elect := func(otherHolds bool) bool {
		return a.electAmong("n1", []cluster.Member{member("n1", true, a.float.holds(vip), 200), member("n2", false, otherHolds, 100)})
	}
	refreshDue := func() {
		a.float.mu.Lock()
		a.float.announced[vip] = time.Now().Add(-floatRefresh)
		a.float.retryAt[vip] = time.Now().Add(-time.Millisecond)
		a.float.mu.Unlock()
	}
	elect(false)
	if !a.float.holds(vip) {
		t.Fatal("not taken")
	}
	fi.set(func(fi *fakeInterface) { fi.broken = fmt.Errorf("resource busy") })
	refreshDue()
	if elect(false) || !a.float.holds(vip) {
		t.Fatal("given up while the interface has it")
	}
	fi.set(func(fi *fakeInterface) { fi.has, fi.unknown = false, fmt.Errorf("dump interrupted") })
	refreshDue()
	if elect(false) || !a.float.holds(vip) {
		t.Fatal("given up without knowing it was gone")
	}
	fi.set(func(fi *fakeInterface) { fi.unknown = nil })
	refreshDue()
	if !elect(false) || a.float.holds(vip) {
		t.Fatal("a gone address still held")
	}
	if c := a.float.claims(); len(c) != 0 {
		t.Fatalf("still claimed: %+v", c)
	}
	// The other node, this one's claim gone, is elected.
	if !failover.Decide("n2", failover.Claim{Address: "192.0.2.10", Priority: 100}, nil, 2, 2, false) {
		t.Fatal("the other node not elected")
	}
	var texts []string
	for _, e := range a.Env.Events.Recent(10, "cluster.floating", "") {
		texts = append(texts, e.Text)
	}
	if all := strings.Join(texts, "\n"); !strings.Contains(all, "could not be put back") || !strings.Contains(all, "another node is elected") {
		t.Fatalf("events:\n%s", all)
	}
	moves := fi.list()
	elect(false)
	if fi.list() != moves {
		t.Fatal("taken again while not claimed")
	}
	// Claimed again once its time is up; the other node holds it now.
	fi.set(func(fi *fakeInterface) { fi.broken = nil })
	a.float.mu.Lock()
	a.float.withdrawn[vip] = time.Now().Add(-time.Millisecond)
	a.float.mu.Unlock()
	if !elect(true) || len(a.float.claims()) != 1 {
		t.Fatal("not claimed again")
	}
	if a.float.holds(vip) || fi.list() != moves {
		t.Fatalf("taken from the node holding it: %q", fi.list())
	}
}

// TestFloatingNotTakenWithdrawn: a node elected for an address it cannot
// add to its interface stops claiming it for a while when another node can
// take it, longer each time in a row; alone, it keeps claiming it.
func TestFloatingNotTakenWithdrawn(t *testing.T) {
	fi := &fakeInterface{broken: fmt.Errorf("no such device")}
	fi.install(t)
	a := floatApp(t, floatConfig("n1", 200))
	vip := netip.MustParseAddr("192.0.2.10")
	if !a.electAmong("n1", []cluster.Member{member("n1", true, false, 200), member("n2", false, false, 100)}) || len(a.float.claims()) != 0 {
		t.Fatal("still claimed")
	}
	a.float.mu.Lock()
	first := time.Until(a.float.withdrawn[vip])
	a.float.withdrawn[vip] = time.Now().Add(-time.Millisecond)
	a.float.mu.Unlock()
	if first <= 0 || first > floatRefresh {
		t.Fatalf("withdrawn for %v", first)
	}
	a.electAmong("n1", []cluster.Member{member("n1", true, false, 200), member("n2", false, false, 100)})
	a.float.mu.Lock()
	second := time.Until(a.float.withdrawn[vip])
	a.float.mu.Unlock()
	if second <= floatRefresh || second > 2*floatRefresh {
		t.Fatalf("withdrawn for %v the second time", second)
	}
	// Alone: nobody else could take it.
	alone := floatApp(t, floatConfig("n1", 200))
	alone.electAmong("n1", []cluster.Member{member("n1", true, false, 200)})
	if len(alone.float.claims()) != 1 {
		t.Fatal("withdrawn with no other node standing by")
	}
}
