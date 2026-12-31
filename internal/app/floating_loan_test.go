package app

import (
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// loanRig is a holder of one address among other nodes, with elections held
// by hand. Its clock is moved by setting its own notes back.
type loanRig struct {
	*App
	fi     *fakeInterface
	others []cluster.Member
	vip    netip.Addr
}

func newLoanRig(t *testing.T, deadAfter time.Duration, others ...cluster.Member) *loanRig {
	t.Helper()
	r := &loanRig{fi: &fakeInterface{}, others: others, vip: netip.MustParseAddr("192.0.2.10")}
	r.fi.install(t)
	r.App = floatApp(t, floatConfig("n1", 200))
	r.float.deadAfter = deadAfter
	r.elect()
	if !r.float.holds(r.vip) {
		t.Fatal("the address was not taken")
	}
	return r
}

func (r *loanRig) elect() {
	r.electAmong("n1", append([]cluster.Member{member("n1", true, r.float.holds(r.vip), 200)}, r.others...))
}

// passes lets time pass for the election loop, which did not run meanwhile.
func (r *loanRig) passes(d time.Duration) {
	f := r.float
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, at := range []*time.Time{&f.until, &f.away, &f.renewed, &f.elected, &f.resumed, &f.regained} {
		if !at.IsZero() {
			*at = at.Add(-d)
		}
	}
	for _, m := range []map[netip.Addr]time.Time{f.loan, f.announced, f.retryAt} {
		for ip, at := range m {
			m[ip] = at.Add(-d)
		}
	}
}

// TestFloatingRenewed: a holder has its interface keep the address a little
// longer at each election, without announcing it. The interface must lose it
// before another node may take it over, so the answers of the others say for
// how long. The elections come much more often than that where heartbeats are
// very short, and need not all renew.
func TestFloatingRenewed(t *testing.T) {
	const second = time.Second
	for _, tc := range []struct {
		deadAfter time.Duration
		answered  []time.Duration // how long ago each other node was heard to hear this one
		keep      time.Duration   // 0: it is not told anything
	}{
		{5 * second, []time.Duration{0, 0}, 3 * second}, // the defaults
		{5 * second, []time.Duration{500 * time.Millisecond, 500 * time.Millisecond}, 3 * second},
		{5 * second, []time.Duration{1500 * time.Millisecond, 1500 * time.Millisecond}, 2 * second},
		{5 * second, []time.Duration{4 * second, 300 * time.Millisecond}, 3 * second},           // one is enough with this node
		{5 * second, []time.Duration{2900 * time.Millisecond, 2900 * time.Millisecond}, second}, // the kernel's least
		{5 * second, []time.Duration{4 * second, 4 * second}, 0},                                // with which it could have it for too long now
		{time.Minute, []time.Duration{10 * second, 10 * second}, 48 * second},
		// Without a majority to lose, one that has gone quiet changes nothing.
		{5 * second, []time.Duration{500 * time.Millisecond}, 3 * second},
		{5 * second, []time.Duration{4 * second}, 3 * second},
	} {
		var others []cluster.Member
		for i := range tc.answered {
			others = append(others, member([]string{"n2", "n3"}[i], false, false, 100-i))
		}
		r := newLoanRig(t, tc.deadAfter, others...)
		r.passes(renewEvery)
		for i := range r.others {
			r.others[i].Confirmed = time.Now().Add(-tc.answered[i])
		}
		r.elect()
		r.elect() // at once again: nothing to renew yet
		r.fi.set(func(fi *fakeInterface) {
			var want []time.Duration
			if tc.keep > 0 {
				want = append(want, tc.keep)
			}
			if !slices.Equal(fi.renewed, want) {
				t.Errorf("dead_after %v, answers %v old: kept for %v, want %v", tc.deadAfter, tc.answered, fi.renewed, want)
			}
		})
		if got := r.fi.list(); got != "take" {
			t.Errorf("moves %q", got)
		}
	}
}

// TestFloatingPutBack: an address that has gone from the holder's interface
// is put back at the next election, and announced. Something that keeps
// removing it gets it back once a second, not at every election.
func TestFloatingPutBack(t *testing.T) {
	r := newLoanRig(t, time.Minute, member("n2", false, false, 100))
	r.passes(2 * time.Second)
	remove := func() { r.fi.set(func(fi *fakeInterface) { fi.has = false }) }
	remove()
	r.elect()
	if got := r.fi.list(); got != "take,announce" {
		t.Fatalf("not put back: %q", got)
	}
	remove()
	r.passes(renewEvery)
	r.elect()
	if got := r.fi.list(); got != "take,announce" {
		t.Fatalf("put back again at once: %q", got)
	}
	r.passes(time.Second)
	r.elect()
	if got := r.fi.list(); got != "take,announce,announce" || !r.float.holds(r.vip) {
		t.Fatalf("not put back a second later: %q", got)
	}
	events := r.Env.Events.Recent(10, "cluster.floating", "")
	if len(events) != 3 || !strings.Contains(events[0].Text, "put back") {
		t.Fatalf("%d events, the last %q", len(events), events[0].Text)
	}
}

// TestFloatingPutBackWhenTold: the node is told when an interface loses its
// address, and does not wait for the next election that is due. Another
// address is not its business.
func TestFloatingPutBackWhenTold(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	cfg := floatConfig("lf-1", 100)
	cfg.Cluster.Heartbeat.Duration = time.Hour // no election is due during the test
	a := floatApp(t, cfg)
	a.float.deadAfter = 2 * time.Hour
	cl := loneCluster(t, a)
	a.startFailover(cl, cfg)
	defer a.stopFailover()
	told := func(addr string) {
		fi.mu.Lock()
		lost := fi.lost
		fi.mu.Unlock()
		lost(netip.MustParseAddr(addr))
	}
	eventuallyApp(t, "watching", func() bool { fi.mu.Lock(); defer fi.mu.Unlock(); return fi.lost != nil })
	a.float.poke()
	eventuallyApp(t, "the address held", func() bool { return fi.list() == "take" })
	time.Sleep(1100 * time.Millisecond) // it is put back once a second at most
	fi.set(func(fi *fakeInterface) { fi.has = false })
	told("192.0.2.99")
	time.Sleep(50 * time.Millisecond)
	if got := fi.list(); got != "take" {
		t.Fatalf("for another address: %q", got)
	}
	told("192.0.2.10")
	eventuallyApp(t, "the address back", func() bool { return fi.list() == "take,announce" })
}

// loneCluster is a cluster of this node alone, for elections that run.
func loneCluster(t *testing.T, a *App) *cluster.Cluster {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cluster")
	if err := cluster.Init(dir, "unit", "lf-1"); err != nil {
		t.Fatal(err)
	}
	cl, err := cluster.New(cluster.Options{Dir: dir, Node: "lf-1", Listen: "127.0.0.1:0", Log: a.Log})
	if err != nil {
		t.Fatal(err)
	}
	a.Cluster = cl
	return cl
}

// TestFloatingNotRenewed: while renewing fails the holder keeps the address
// for as long as its interface may have it, and tries again. After that the
// interface has lost it. If it cannot be put back either, this node gives it
// up, even if nothing can be found out about the interface.
func TestFloatingNotRenewed(t *testing.T) {
	r := newLoanRig(t, 5*time.Second, member("n2", false, false, 100))
	failing := errors.New("too many open files")
	r.fi.set(func(fi *fakeInterface) { fi.has, fi.unknown, fi.broken = false, failing, failing })
	for range 3 {
		r.passes(time.Second)
		r.others[0].Confirmed = time.Now()
		r.elect()
		if !r.float.holds(r.vip) || r.fi.list() != "take" {
			t.Fatalf("given up while the interface has it: %q", r.fi.list())
		}
	}
	r.passes(time.Second)
	r.others[0].Confirmed = time.Now()
	r.elect()
	if r.float.holds(r.vip) || len(r.float.claims()) != 0 {
		t.Fatal("held and claimed after the interface has lost it")
	}
	// It worked again in time: nothing happened.
	r = newLoanRig(t, 5*time.Second, member("n2", false, false, 100))
	r.fi.set(func(fi *fakeInterface) { fi.unknown = failing })
	r.passes(2 * time.Second)
	r.elect()
	r.fi.set(func(fi *fakeInterface) { fi.unknown = nil })
	for range 5 {
		r.passes(time.Second)
		r.others[0].Confirmed = time.Now()
		r.elect()
	}
	if !r.float.holds(r.vip) || r.fi.list() != "take" {
		t.Fatalf("given up after one failure: %q", r.fi.list())
	}
}

// TestFloatingAfterPause: a holder that did not run for so long that another
// node may have taken over finds out first. Until everybody has answered it
// again it holds nothing. An address that another node holds stays there,
// though this one outranks it. If nobody has it, this node goes on, half a
// heartbeat later: another may be taking it at that moment.
func TestFloatingAfterPause(t *testing.T) {
	const deadAfter = 5 * time.Second
	answering := func(name string, held bool) cluster.Member { return member(name, false, held, 100) }
	silent := func(name string) cluster.Member { // known from before the pause
		m := member(name, false, false, 100)
		m.Quiet, m.Confirmed = true, time.Now().Add(-10*time.Second)
		return m
	}
	lost := func(name string, change func(m *cluster.Member)) cluster.Member {
		m := member(name, false, false, 100)
		m.State = "dead"
		change(&m)
		return m
	}
	for _, tc := range []struct {
		name    string
		others  []cluster.Member // at the first election after the pause
		then    []cluster.Member // and at a later one
		between time.Duration    // elections go on as at the first meanwhile
		first   bool             // whether it holds the address after each
		second  bool
		moves   string
	}{
		{"two nodes, the other took it", []cluster.Member{silent("n2")}, []cluster.Member{answering("n2", true)}, 0, false, false, "take,give"},
		{"two nodes, the other did not", []cluster.Member{silent("n2")}, []cluster.Member{answering("n2", false)}, 0, false, true, "take,give,take"},
		{"two nodes, linked again before the first election", []cluster.Member{answering("n2", true)}, []cluster.Member{answering("n2", true)}, 0, false, false, "take,give"},
		{"two nodes, nothing is known of the other", []cluster.Member{lost("n2", func(m *cluster.Member) { m.Unsure = true })},
			[]cluster.Member{lost("n2", func(m *cluster.Member) { m.Unsure = true })}, deadAfter - time.Second, false, false, "take,give"},
		{"two nodes, the other never answers", []cluster.Member{silent("n2")}, []cluster.Member{silent("n2")}, deadAfter, false, true, "take,give,take"},
		{"two nodes, the other is gone", []cluster.Member{lost("n2", func(*cluster.Member) {})}, []cluster.Member{lost("n2", func(*cluster.Member) {})}, 0, true, true, "take,announce"},
		{"three nodes, the third says who has it", []cluster.Member{lost("n2", func(m *cluster.Member) { m.HeardBy, m.Floating[0].Held = []string{"n3"}, true }), answering("n3", false)},
			[]cluster.Member{answering("n2", true), answering("n3", false)}, 0, false, false, "take,give"},
		{"three nodes, the third may not know yet", []cluster.Member{lost("n2", func(m *cluster.Member) { m.HeardBy = []string{"n3"} }), answering("n3", false)},
			[]cluster.Member{answering("n2", true), answering("n3", false)}, 0, false, false, "take,give"},
		{"three nodes, only the elections were late", []cluster.Member{answering("n2", false), answering("n3", false)},
			[]cluster.Member{answering("n2", false), answering("n3", false)}, 0, false, true, "take,give,take"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := []cluster.Member{answering("n2", false)}
			if len(tc.others) > 1 {
				before = append(before, answering("n3", false))
			}
			r := newLoanRig(t, deadAfter, before...)
			r.passes(20 * time.Second)
			r.fi.set(func(fi *fakeInterface) { fi.has = false }) // the kernel saw to it
			r.others = tc.others
			r.elect()
			if got := r.float.holds(r.vip); got != tc.first {
				t.Errorf("held after the pause: %v", got)
			}
			for range tc.between / time.Second {
				r.passes(time.Second)
				r.elect()
			}
			r.others = tc.then
			for i := range r.others { // they have answered a heartbeat of after the pause
				if m := &r.others[i]; m.State == "alive" && !m.Quiet {
					m.Confirmed = time.Now()
				}
			}
			r.elect()
			if !tc.first && r.float.holds(r.vip) {
				t.Error("taken again without waiting for its turn")
			}
			r.passes(r.float.heartbeat / 2)
			r.elect()
			if got := r.float.holds(r.vip); got != tc.second {
				t.Errorf("held then: %v", got)
			}
			if got := r.fi.list(); got != tc.moves {
				t.Errorf("moves %q, want %q", got, tc.moves)
			}
		})
	}
	// Shorter than that nobody else can have it: it goes on whatever it has
	// heard, as before.
	r := newLoanRig(t, deadAfter, answering("n2", false))
	r.passes(3500 * time.Millisecond)
	r.fi.set(func(fi *fakeInterface) { fi.has = false })
	r.others = []cluster.Member{silent("n2")}
	r.elect()
	if got := r.fi.list(); got != "take,announce" || !r.float.holds(r.vip) {
		t.Errorf("after a short pause: moves %q", got)
	}
}

// TestFloatingOtherVanishes: in a cluster of two the other node's host has
// vanished without a word. Its answers get old, and an election that comes a
// little late just then is no reason to let the address go.
func TestFloatingOtherVanishes(t *testing.T) {
	r := newLoanRig(t, 5*time.Second, member("n2", false, false, 100))
	for i := range 16 {
		r.others[0].Confirmed = r.others[0].Confirmed.Add(-300 * time.Millisecond)
		r.others[0].Quiet = i >= 14 // dead_after less half a heartbeat
		r.elect()
		r.passes(time.Second) // where 250ms are due
	}
	if got := r.fi.list(); got != "take" || !r.float.holds(r.vip) {
		t.Fatalf("moves %q", got)
	}
}

// TestFloatingStalledNearTheLimit: a holder has stood still so long that the
// others' last answers no longer count, and not so long that they can have taken
// the address over. It lets go until they have answered, which takes a moment.
// It does not tell them that it cannot take the address, or the next one would
// have it for that moment. If they have not answered a heartbeat later, it does
// say so.
func TestFloatingStalledNearTheLimit(t *testing.T) {
	const deadAfter, stall = 5 * time.Second, 4600 * time.Millisecond
	answering := func(name string) cluster.Member { return member(name, false, false, 100) }
	silent := func(name string) cluster.Member {
		m := answering(name)
		m.Quiet, m.Confirmed = true, time.Now().Add(-stall)
		return m
	}
	for _, answered := range []bool{true, false} {
		r := newLoanRig(t, deadAfter, answering("n2"), answering("n3"))
		r.float.ready, r.float.heartbeat = time.Now().Add(-time.Minute), time.Second
		r.passes(stall)
		r.others = []cluster.Member{silent("n2"), silent("n3")}
		for range 2 { // one was due, and one is held for what has changed meanwhile
			r.elect()
			if c := r.float.claims(); r.float.holds(r.vip) || len(c) != 1 || c[0].Waiting {
				t.Errorf("after the stall: held %v, claims %+v", r.float.holds(r.vip), c)
			}
		}
		if r.passes(time.Second); answered {
			r.others = []cluster.Member{answering("n2"), answering("n3")}
		}
		r.elect()
		if c := r.float.claims(); r.float.holds(r.vip) != answered || c[0].Waiting == answered {
			t.Errorf("answered %v: held %v, claims %+v", answered, r.float.holds(r.vip), c)
		}
	}
}

// TestFloatingPausedInElection: a process that stops in the middle of an
// election, after it has read the members or while it talks to the kernel,
// must not go on with what it knew before: neither take the address nor put
// it back. The next election finds out.
func TestFloatingPausedInElection(t *testing.T) {
	const pause = 20 * time.Second
	stale := member("n2", false, false, 100) // read, not quiet, and then the pause
	stale.Confirmed = time.Now().Add(-pause)

	r := newLoanRig(t, 5*time.Second, member("n2", false, false, 100))
	fresh := floatApp(t, floatConfig("n1", 200))
	fresh.float.deadAfter = 5 * time.Second
	fresh.electAmong("n1", []cluster.Member{member("n1", true, false, 200), stale})
	if got := r.fi.list(); got != "take" || fresh.float.holds(r.vip) {
		t.Errorf("taken on old news: %q", got)
	}

	for name, stop := range map[string]func(){
		"after reading the members": func() { r.others = []cluster.Member{stale} },
		"while renewing": func() {
			r.float.renew = func(failover.Address) error {
				r.passes(pause)
				return failover.ErrGone
			}
		},
	} {
		r = newLoanRig(t, 5*time.Second, member("n2", false, false, 100))
		r.passes(2 * time.Second)
		r.fi.set(func(fi *fakeInterface) { fi.has = false })
		stop()
		r.elect()
		if got := r.fi.list(); got != "take" {
			t.Errorf("%s: put back on old news: %q", name, got)
		}
		r.others[0].Quiet = true
		r.elect()
		if got := r.fi.list(); got != "take,give" || r.float.holds(r.vip) {
			t.Errorf("%s: at the next election: %q", name, got)
		}
	}
}

// TestFloatingStuckElections: a node whose elections hang, on a netlink call
// say, soon claims nothing any more: its interface loses the address, and the
// others must not leave it there. When they go on, so do its claims.
func TestFloatingStuckElections(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	var stuck atomic.Bool
	renew := floatActions.renew
	floatActions.renew = func(addr failover.Address) error {
		for stuck.Load() {
			time.Sleep(time.Millisecond)
		}
		return renew(addr)
	}
	cfg := floatConfig("lf-1", 100)
	a := floatApp(t, cfg)
	a.float.deadAfter = 500 * time.Millisecond
	cl := loneCluster(t, a)
	a.startFailover(cl, cfg)
	defer a.stopFailover()
	defer stuck.Store(false)
	claimed := func() bool {
		c := cl.Members()[0].Floating
		return len(c) == 1 && c[0].Held
	}
	eventuallyApp(t, "the address held and claimed", claimed)
	stuck.Store(true)
	eventuallyApp(t, "nothing claimed", func() bool { return len(cl.Members()[0].Floating) == 0 })
	stuck.Store(false)
	eventuallyApp(t, "claimed again", claimed)
}

// TestFloatingTurns: when a third node is back, two that cannot hear each other
// have a majority again at the same moment. The better one takes the address
// after half a heartbeat, and the other one stands back for a whole one, in
// which the third passes on who has it. If nobody took it, this one does.
func TestFloatingTurns(t *testing.T) {
	const heartbeat = time.Second
	lost := func(held bool) cluster.Member { // the other candidate, which this node cannot hear
		m := member("n2", false, held, 300)
		m.State = "dead"
		return m
	}
	for _, tc := range []struct {
		name  string
		other cluster.Member
		mine  int
		turn  time.Duration
		said  bool // the third node says that the other one has it
	}{
		{"the better one", lost(false), 400, heartbeat / 2, false},
		{"the other is better, and gone", lost(false), 200, heartbeat, false},
		{"the other is better, and has it", lost(false), 200, 0, true},
		{"the other is worse, and has it", lost(false), 400, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fi := &fakeInterface{}
			fi.install(t)
			r := &loanRig{App: floatApp(t, floatConfig("n1", tc.mine)), fi: fi, vip: netip.MustParseAddr("192.0.2.10")}
			r.float.deadAfter, r.float.heartbeat, r.float.ready = 5*heartbeat, heartbeat, time.Now().Add(-time.Minute)
			third := func(state string) cluster.Member {
				m := member("n3", false, false, 50)
				m.State = state
				return m
			}
			elect := func(others ...cluster.Member) bool {
				r.electAmong("n1", append([]cluster.Member{member("n1", true, r.float.holds(r.vip), tc.mine)}, others...))
				return r.float.holds(r.vip)
			}
			if elect(tc.other, third("dead")) {
				t.Fatal("taken without a majority")
			}
			if elect(tc.other, third("alive")) {
				t.Fatal("taken at once")
			}
			if tc.said {
				said := lost(true)
				said.HeardBy = []string{"n3"}
				r.passes(2 * heartbeat)
				if elect(said, third("alive")) {
					t.Fatal("taken beside the other one")
				}
				return
			}
			r.passes(tc.turn - 100*time.Millisecond)
			if elect(tc.other, third("alive")) {
				t.Errorf("taken before its turn, %v", tc.turn)
			}
			r.passes(100 * time.Millisecond)
			if !elect(tc.other, third("alive")) {
				t.Errorf("not taken after %v", tc.turn)
			}
		})
	}
}

// TestFloatingAnnouncedAfterYield: another node had the address together with this one
// for a moment and has given way. Whether or not this node ever knew, it
// announces the address again, once: the network may have heard of the other one
// last.
func TestFloatingAnnouncedAfterYield(t *testing.T) {
	r := newLoanRig(t, 5*time.Second, member("n2", false, false, 100), member("n3", false, false, 50))
	r.elect()
	if got := r.fi.list(); got != "take" {
		t.Fatalf("moves %q", got)
	}
	for _, gave := range []int64{7, 7, 8} {
		r.others[0].Floating = []failover.Claim{{Address: r.vip.String(), Priority: 100, Gave: gave}}
		r.elect()
	}
	if got := r.fi.list(); got != "take,announce,announce" {
		t.Errorf("moves %q", got)
	}
	// The one that gives way says so with its claim.
	r.others[0].Floating = []failover.Claim{{Address: r.vip.String(), Priority: 300, Held: true, Gave: 8}}
	r.elect()
	if c := r.float.claims()[0]; c.Held || c.Gave == 0 {
		t.Errorf("claim after giving way: %+v", c)
	}
}

// TestFloatingAwayFromTheStart: a node that starts sends nothing from a floating
// address before it has been elected. A trunk on one would register otherwise,
// from the node's own address, while the cluster is still coming up.
func TestFloatingAwayFromTheStart(t *testing.T) {
	defer failover.SetFloating(nil)
	cfg := floatConfig("n1", 100)
	cfg.Cluster.Enabled, cfg.Cluster.Listen, cfg.Data.Dir = true, "127.0.0.1:0", t.TempDir()
	a, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if !a.TM.IsAway(netip.MustParseAddr("192.0.2.10")) || a.TM.IsAway(netip.MustParseAddr("192.0.2.11")) {
		t.Error("its floating address counts as here before the first election")
	}
}
