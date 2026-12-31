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
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// fakeInterface stands for the interface of the floating addresses: the
// moves made on it, in order, and whether it has the address.
type fakeInterface struct {
	mu       sync.Mutex
	has      bool
	moves    []string
	renewed  []time.Duration  // for how long, each time (not among the moves)
	announce error            // what announcing returns
	broken   error            // what adding the address returns (not added)
	unknown  error            // what asking whether it has the address returns
	lost     func(netip.Addr) // tells the node that it has lost an address

	noCarrier bool // the cable is out
}

func (fi *fakeInterface) install(t *testing.T) {
	t.Helper()
	saved := floatActions
	t.Cleanup(func() { floatActions = saved; failover.SetFloating(nil) })
	move := func(what string, has bool) func(failover.Address) error {
		return func(addr failover.Address) error {
			fi.mu.Lock()
			defer fi.mu.Unlock()
			fi.moves = append(fi.moves, what)
			if has && addr.Until.IsZero() {
				t.Errorf("%s: it does not say until when", what)
			}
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
	floatActions.usable = func(failover.Address) bool { fi.mu.Lock(); defer fi.mu.Unlock(); return !fi.noCarrier }
	floatActions.acquire = move("take", true)
	floatActions.refresh = move("announce", true)
	floatActions.release = move("give", false)
	floatActions.renew = func(addr failover.Address) error {
		fi.mu.Lock()
		defer fi.mu.Unlock()
		fi.renewed = append(fi.renewed, addr.Keep)
		if addr.Until.IsZero() {
			t.Error("a renewal does not say until when")
		}
		if fi.unknown == nil && !fi.has {
			return fmt.Errorf("renewing: %w", failover.ErrGone)
		}
		return fi.unknown
	}
	floatActions.watch = func(stop <-chan struct{}, lost func(netip.Addr)) error {
		fi.set(func(fi *fakeInterface) { fi.lost = lost })
		<-stop
		return nil
	}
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
	// Most tests hold their elections by hand. A pause of the test's own on a
	// busy host must not count as one of the node (floating.overdue).
	a.float.deadAfter = time.Minute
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
	return cluster.Member{Name: name, Self: self, State: "alive", Confirmed: time.Now(),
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

// TestFloatingHolderStillHeard: a standby that has lost the holder does not
// take its address while another member hears the holder, or while nothing
// says that it has stopped. It takes it at the first election after that.
func TestFloatingHolderStillHeard(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := floatApp(t, floatConfig("n2", 100))
	vip := netip.MustParseAddr("192.0.2.10")
	elect := func(holder cluster.Member) {
		a.electAmong("n2", []cluster.Member{member("n2", true, a.float.holds(vip), 100), holder, member("n3", false, false, 50)})
	}
	holder := member("n1", false, true, 200)
	elect(holder)
	holder.State, holder.HeardBy = "dead", []string{"n3"}
	elect(holder)
	holder.HeardBy, holder.Unsure = nil, true
	elect(holder)
	if a.float.holds(vip) || fi.list() != "" {
		t.Fatalf("took the address of a holder that may still be there: %q", fi.list())
	}
	holder.Unsure = false
	elect(holder)
	if !a.float.holds(vip) || fi.list() != "take" {
		t.Fatalf("did not take the address of a holder that is gone: %q", fi.list())
	}
	// Back, and holding it as well: the one that outranks the other keeps it.
	holder.State, holder.HeardBy = "dead", []string{"n3"}
	elect(holder)
	if a.float.holds(vip) {
		t.Fatal("kept the address beside a holder that outranks this node")
	}
}

// TestFloatingListenerIsWhereTheAddressIs: a node that stands by for an
// address listens on it, but what it sends there belongs to the holder. Its
// own function, which knows none of the holder's phones and calls, must not
// answer in the holder's place: an S-CSCF on a standby node would get 480 or
// 481 for a phone the holder could have rung.
func TestFloatingListenerIsWhereTheAddressIs(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	cfg := floatConfig("n2", 100)
	cfg.Cluster.Floating[0].Address = "127.0.0.2/8"
	a := floatApp(t, cfg)
	a.TM = transport.NewManager(a.Log)
	defer a.TM.Close()
	vip := netip.MustParseAddr("127.0.0.2")
	got := make(chan *sip.Message, 4)
	at, err := a.TM.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.AddrPortFrom(vip, 0)}, func(m *sip.Message) { got <- m })
	if err != nil {
		t.Fatal(err)
	}
	from, err := a.TM.Listen(transport.ListenerConfig{Name: "s", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(*sip.Message) {})
	if err != nil {
		t.Fatal(err)
	}
	inMemory := func() bool {
		t.Helper()
		m := &sip.Message{Method: "OPTIONS", RequestURI: "sip:x@127.0.0.2", Headers: []sip.Header{{Name: sip.HdrVia, Value: "SIP/2.0/UDP 127.0.0.1;branch=" + sip.NewBranch()},
			{Name: sip.HdrFrom, Value: "<sip:a@x>;tag=1"}, {Name: sip.HdrTo, Value: "<sip:x@x>"}, {Name: sip.HdrCallID, Value: "c"}, {Name: sip.HdrCSeq, Value: "1 OPTIONS"}}}
		if _, err := a.TM.Send(from, m, transport.Target{Proto: "UDP", Addr: at.LocalAddr()}); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-got:
			return m.Recv.Loopback
		case <-time.After(3 * time.Second):
			t.Fatal("the request arrived nowhere")
			return false
		}
	}
	claim := func(name string, self, held bool, prio int) cluster.Member {
		return cluster.Member{Name: name, Self: self, State: "alive", Confirmed: time.Now(), Floating: []failover.Claim{{Address: vip.String(), Priority: prio, Held: held}}}
	}
	elect := func(otherHolds, otherLeft bool) {
		other := claim("n1", false, otherHolds, 200)
		if otherLeft {
			other.State = "left"
		}
		a.electAmong("n2", []cluster.Member{claim("n2", true, a.float.holds(vip), 100), other})
	}
	a.placeListeners() // as at the start
	elect(true, false)
	if inMemory() {
		t.Error("standing by: this node's own function answered for the holder")
	}
	elect(false, true)
	if !a.float.holds(vip) || !inMemory() {
		t.Errorf("holding the address (%v): the request took the long way", a.float.holds(vip))
	}
	elect(true, false)
	if a.float.holds(vip) || inMemory() {
		t.Error("given up again: this node's own function answered for the holder")
	}
}

// TestFloatingNeedsMutualMajority: a holder keeps its address only with a
// majority that it hears and that hears it, heard recently.
func TestFloatingNeedsMutualMajority(t *testing.T) {
	vip := netip.MustParseAddr("192.0.2.10")
	hears := func(names ...string) map[string]cluster.Heard {
		out := map[string]cluster.Heard{}
		for _, n := range names {
			out[n] = cluster.Heard{}
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		change func(n2, n3 *cluster.Member)
		keeps  bool
	}{
		{"both hear it", func(_, _ *cluster.Member) {}, true},
		{"one does not", func(n2, _ *cluster.Member) { n2.Hears = hears("n3") }, true},
		{"neither does", func(n2, n3 *cluster.Member) { n2.Hears, n3.Hears = hears("n3"), hears("n2") }, false},
		{"one has gone quiet", func(n2, _ *cluster.Member) { n2.Quiet = true }, true},
		{"both have gone quiet", func(n2, n3 *cluster.Member) { n2.Quiet, n3.Quiet = true, true }, false},
		{"one does not hear it, the other is quiet", func(n2, n3 *cluster.Member) { n2.Hears, n3.Quiet = hears("n3"), true }, false},
		{"nodes of an earlier version", func(n2, n3 *cluster.Member) { n2.Hears, n3.Hears = nil, nil }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fi := &fakeInterface{}
			fi.install(t)
			a := floatApp(t, floatConfig("n1", 200))
			n2, n3 := member("n2", false, false, 100), member("n3", false, false, 50)
			n2.Hears, n3.Hears = hears("n1", "n3"), hears("n1", "n2")
			elect := func() {
				a.electAmong("n1", []cluster.Member{member("n1", true, a.float.holds(vip), 200), n2, n3})
			}
			elect()
			if !a.float.holds(vip) {
				t.Fatal("did not take the address with everybody there")
			}
			tc.change(&n2, &n3)
			elect()
			if a.float.holds(vip) != tc.keeps {
				t.Fatalf("holds the address: %v, want %v", !tc.keeps, tc.keeps)
			}
		})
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
	if !a.float.holds(vip) || !slices.Contains(a.float.claims(), failover.Claim{Address: "192.0.2.10", Priority: 200, Held: true, Since: a.float.since[vip]}) {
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

// TestFloatingDeadPort: the cable of the holder's interface is out, and the
// holder is up otherwise. It gives the address up to the node that stands by,
// and does not claim it for a while. A node on its own keeps it.
func TestFloatingDeadPort(t *testing.T) {
	fi := &fakeInterface{noCarrier: true}
	fi.install(t)
	a := floatApp(t, floatConfig("n1", 200))
	vip := netip.MustParseAddr("192.0.2.10")
	a.float.held[vip] = true
	member := func(name string, self bool, prio int) cluster.Member {
		return cluster.Member{Name: name, Self: self, State: "alive", Confirmed: time.Now(), Floating: []failover.Claim{{Address: vip.String(), Priority: prio}}}
	}
	if a.electAmong("n1", []cluster.Member{member("n1", true, 200)}); !a.float.holds(vip) {
		t.Fatal("given up although nobody else can take it")
	}
	if a.electAmong("n1", []cluster.Member{member("n1", true, 200), member("n2", false, 100)}); a.float.holds(vip) || len(a.float.claims()) != 0 {
		t.Fatalf("still held %v, claims %v", a.float.holds(vip), a.float.claims())
	}
	b := floatApp(t, floatConfig("n1", 200))
	if b.electAmong("n1", []cluster.Member{member("n1", true, 200), member("n2", false, 100)}); b.float.holds(vip) || len(b.float.claims()) != 0 {
		t.Error("a node with its cable out took the address, or still claims it")
	}
}

// TestFloatingWaitingClaim: a better ranked node that cannot take the address
// now is not waited for once the address has been held. When the whole cluster
// has just started it is, for a while.
func TestFloatingWaitingClaim(t *testing.T) {
	vip := netip.MustParseAddr("192.0.2.10")
	first := cluster.Member{Name: "n1", State: "alive", Confirmed: time.Now(), Floating: []failover.Claim{{Address: vip.String(), Priority: 200, Preempt: true, Waiting: true}}}
	self := cluster.Member{Name: "n2", Self: true}
	for _, tc := range []struct {
		name string
		set  func(*floating)
		want bool
	}{
		{"the cluster has just started", func(f *floating) { f.ready = time.Now() }, false},
		{"it did not get ready in time", func(f *floating) { f.ready = time.Now().Add(-2 * time.Minute) }, true},
		{"the address was held before", func(f *floating) { f.ready, f.seen[vip] = time.Now(), true }, true},
		{"this node holds it", func(f *floating) { f.ready, f.held[vip] = time.Now(), true }, true},
	} {
		(&fakeInterface{}).install(t)
		a := floatApp(t, floatConfig("n2", 100))
		a.float.settle = time.Minute
		tc.set(a.float)
		if a.electAmong("n2", []cluster.Member{self, first}); a.float.holds(vip) != tc.want {
			t.Errorf("%s: held %v, want %v", tc.name, a.float.holds(vip), tc.want)
		}
	}
}

// TestFloatingCutOff: a holder whose connections are all reset at once keeps
// the address while the others cannot have given it up, lets go after that, and
// says that it cannot take it back. By such members nobody takes an address.
func TestFloatingCutOff(t *testing.T) {
	(&fakeInterface{}).install(t)
	vip := netip.MustParseAddr("192.0.2.10")
	hears := map[string]cluster.Heard{"n1": {}}
	members := func(leased bool) []cluster.Member {
		return []cluster.Member{{Name: "n1", Self: true}, {Name: "n2", State: "dead", Leased: leased, Hears: hears, Confirmed: time.Now().Add(-40 * time.Second)},
			{Name: "n3", State: "dead", Leased: leased, Hears: hears, Confirmed: time.Now().Add(-50 * time.Second)}}
	}
	a := floatApp(t, floatConfig("n1", 200))
	a.float.ready = time.Now()
	if a.electAmong("n1", members(true)); a.float.holds(vip) {
		t.Error("taken without a majority")
	}
	a.float.held[vip] = true
	if a.electAmong("n1", members(true)); !a.float.holds(vip) {
		t.Error("let go of although the others are still bound to wait")
	}
	// Until the first of them may take it over (dead_after is a minute here).
	if d := time.Until(a.float.until); d < 19*time.Second || d > 20*time.Second {
		t.Errorf("the interface is told to keep it for %v more, want 20s", d)
	}
	if a.electAmong("n1", members(false)); a.float.holds(vip) {
		t.Error("kept without a majority")
	}
	if c := a.float.claims(); len(c) != 1 || !c[0].Waiting {
		t.Errorf("claims %+v of a node that is cut off", c)
	}
	late := []cluster.Member{{Name: "n1", Self: true}, {Name: "n2", State: "alive", Hears: hears, Late: true, Confirmed: time.Now()},
		{Name: "n3", State: "alive", Hears: hears, Late: true, Confirmed: time.Now()}}
	if a.electAmong("n1", late); a.float.holds(vip) {
		t.Error("taken with word from the others that is not recent")
	}
	a.float.held[vip] = true
	if a.electAmong("n1", late); !a.float.holds(vip) {
		t.Error("let go of although the others have answered within the lease")
	}
	a.float.held[vip] = false
	back := []cluster.Member{{Name: "n1", Self: true}, {Name: "n2", State: "alive", Hears: hears, Confirmed: time.Now()},
		{Name: "n3", State: "alive", Hears: hears, Confirmed: time.Now()}}
	if a.electAmong("n1", back); !a.float.holds(vip) || a.float.claims()[0].Waiting {
		t.Error("not taken again with the others back")
	}
}

// A conflict can clear between scrapes. Both the node that keeps the address
// and one that yields immediately must remember seeing the competing claim.
func TestFloatingConflictReported(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := floatApp(t, floatConfig("n1", 200))
	vip := netip.MustParseAddr("192.0.2.10")
	elect := func(other cluster.Member, want int) {
		t.Helper()
		a.electAmong("n1", []cluster.Member{member("n1", true, a.float.holds(vip), 200), other})
		if got := promCounter(a, "ims_floating_conflicts_total"); got != float64(want) {
			t.Fatalf("counted %v conflicts, want %d", got, want)
		}
		if got := len(a.Env.Events.Recent(10, "cluster.floating.conflict", vip.String())); got != want {
			t.Fatalf("received %d events, want %d", got, want)
		}
	}
	standby := member("n2", false, false, 100)
	rival := member("n2", false, true, 100)
	dead := member("n2", false, true, 100)
	dead.State = "dead"
	elect(standby, 0)
	elect(dead, 0)
	elect(rival, 1)
	elect(rival, 1)
	elect(standby, 1)
	elect(member("n2", false, true, 300), 2)
	if a.float.holds(vip) {
		t.Fatal("did not yield to the preferred holder")
	}
	elect(rival, 2)
}
