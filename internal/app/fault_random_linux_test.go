//go:build linux

package app

import (
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// randomKinds are the faults that a round is made of. Most of them last until
// all is mended at its end, or until one path is mended before.
var randomKinds = []struct {
	name string
	two  bool // between two nodes: otherwise between one and all others
	come func(c *faultCluster, r *rand.Rand, a, b string)
}{
	{"cut", true, func(c *faultCluster, _ *rand.Rand, a, b string) { c.net.cut(a, b) }},
	{"part", true, func(c *faultCluster, _ *rand.Rand, a, b string) { c.net.part(a, b) }},
	{"silence", true, func(c *faultCluster, _ *rand.Rand, a, b string) { c.net.silence(a, b) }},
	{"reset", true, func(c *faultCluster, _ *rand.Rand, a, b string) { c.net.reset(a, b) }},
	{"mend", true, func(c *faultCluster, _ *rand.Rand, a, b string) { c.net.mend(a, b) }},
	{"cut off", false, func(c *faultCluster, _ *rand.Rand, a, _ string) { c.from(a, c.net.cut) }},
	{"part off", false, func(c *faultCluster, _ *rand.Rand, a, _ string) { c.from(a, c.net.part) }},
	{"forget", false, func(c *faultCluster, r *rand.Rand, a, _ string) {
		told := map[string]time.Duration{}
		for _, n := range c.nodes {
			told[n.name] = time.Duration(r.Int64N(int64(c.heartbeat)))
		}
		c.net.forget(a, func(node string) time.Duration { return told[node] })
	}},
	{"restart", false, func(c *faultCluster, r *rand.Rand, a, _ string) { // the last one: not every cluster has it
		n := c.nodes[slices.IndexFunc(c.nodes, func(n *faultNode) bool { return n.name == a })]
		n.halt()
		c.sleep(time.Duration(r.Int64N(int64(c.deadAfter / 2))))
		n.start()
	}},
}

// randomFault is one fault of a round. The next one comes some time after it,
// in thousandths of dead_after.
type randomFault struct {
	kind int
	a, b string
	then int
}

func (f randomFault) String() string {
	return fmt.Sprintf("%s %s%s, then %.2f dead_after", randomKinds[f.kind].name, f.a, f.b, float64(f.then)/1000)
}

func drawFaults(r *rand.Rand, nodes []string, restarts bool) (out []randomFault) {
	kinds := len(randomKinds)
	if !restarts {
		kinds--
	}
	for range 1 + r.IntN(4) {
		a := r.IntN(len(nodes))
		f := randomFault{kind: r.IntN(kinds), a: nodes[a], then: r.IntN(2400)}
		if randomKinds[f.kind].two {
			f.b = nodes[(a+1+r.IntN(len(nodes)-1))%len(nodes)]
		}
		out = append(out, f)
	}
	return out
}

// TestFloatingFaultsAtRandom breaks the network between three to five nodes with
// a majority rule in all kinds of ways, over and over. No node may take the
// address beside one that has it. When all is mended, one node must have it
// again, soon and for good, and with preempt the preferred one. Where phones go with
// the address, the nodes fall behind with them and catch up again all the time.
//
// In a cluster whose nodes restart as well, two can have it: that is only counted
// (docs/CLUSTER.md, section 5).
//
// It goes on for ten seconds, or for as long as HYPERION_FAULTS_FOR says (5m). A
// round that fails says how to run it again: with HYPERION_FAULTS_SEED every
// round is the same.
func TestFloatingFaultsAtRandom(t *testing.T) {
	t.Parallel()
	long := 10 * time.Second
	if d, err := time.ParseDuration(os.Getenv("HYPERION_FAULTS_FOR")); err == nil {
		long = d
	}
	seed, err := strconv.ParseUint(os.Getenv("HYPERION_FAULTS_SEED"), 10, 64)
	fixed := err == nil
	if !fixed {
		seed = rand.Uint64()
	}
	const heartbeat = 100 * time.Millisecond
	var all sync.WaitGroup
	for nodes := 3; nodes <= 5; nodes++ {
		plain := faultSetup{heartbeat: heartbeat, deadAfter: 5 * heartbeat, priorities: []int{200, 100, 50, 25, 10}[:nodes]}
		preempt, equal, short := plain, plain, plain
		preempt.preempt = true
		equal.priorities, equal.preempt, equal.quorum = slices.Repeat([]int{100}, nodes), true, "on"
		short.deadAfter = 3 * heartbeat
		phones, both := plain, preempt
		phones.carries, both.carries = true, true
		for name, s := range map[string]faultSetup{"": plain, ", preempt": preempt, ", equal": equal, ", short": short, ", restarts": plain,
			", phones": phones, ", phones and preempt": both} {
			all.Go(func() {
				t.Run(fmt.Sprintf("%d nodes%s", nodes, name), func(t *testing.T) {
					runRandomFaults(t, s, long, seed, fixed, name == ", restarts")
				})
			})
		}
	}
	all.Wait()
}

// runRandomFaults goes through rounds until the time is over. As in tryFault, a
// round that failed as it can by the host's doing is run again at half the pace.
func runRandomFaults(t *testing.T, s faultSetup, long time.Duration, seed uint64, fixed, restarts bool) {
	var end time.Time
	rounds, limits, failed := 0, 0, 0
	for pace := s; end.IsZero() || failed > 0 || time.Now().Before(end); {
		c := newFaultCluster(t, pace)
		c.start("n1")
		c.anyMoment()
		if end.IsZero() {
			end = time.Now().Add(long)
		}
		for c.failure == "" && (failed > 0 || time.Now().Before(end)) {
			broken, mended := c.round(seed, restarts)
			if c.failure != "" {
				break
			}
			rounds++
			limits += len(broken.clashes) + len(broken.together) + len(mended.clashes) + len(mended.together)
			if !fixed {
				seed++
			}
			if failed > 0 {
				failed, pace = 0, s
				break
			}
		}
		if c.stop(); c.failure == "" {
			continue
		}
		if failed++; failed >= c.takes {
			t.Errorf("round %d: %s\nThe same round again and again: HYPERION_FAULTS_SEED=%d HYPERION_FAULTS_FOR=2m go test -count=1 -run '^%s$' ./internal/app",
				rounds+1, c.failure, seed, strings.ReplaceAll(regexp.QuoteMeta(t.Name()), "/", "$/^"))
			return
		}
		t.Logf("round %d says nothing: that can be the host's doing. It is run again. %s", rounds+1, c.failure)
		pace.heartbeat, pace.deadAfter = 2*pace.heartbeat, 2*pace.deadAfter
	}
	t.Logf("%d rounds", rounds)
	if limits > 0 {
		t.Logf("%d times a node took the address beside one that had it, with nodes restarting: a limit, not asserted (docs/CLUSTER.md, section 5)", limits)
	}
}

// unsettle has the nodes that stand by lack some of the phones that go with the address
// and catch up again, one after the other, until calm is called.
func (c *faultCluster) unsettle(seed uint64) (calm func()) {
	if !c.carries {
		return func() {}
	}
	r, quit := rand.New(rand.NewPCG(seed, 0)), make(chan struct{})
	var all sync.WaitGroup
	all.Go(func() {
		for {
			if n := c.nodes[r.IntN(len(c.nodes))]; !n.app.float.holds(faultVIP) {
				n.lacks([]int{0, 0, failover.LacksFew, failover.LacksMany}[r.IntN(4)])
			}
			select {
			case <-quit:
				return
			case <-time.After(time.Duration(r.Int64N(int64(c.heartbeat)))):
			}
		}
	})
	return func() {
		close(quit)
		all.Wait()
		for _, n := range c.nodes {
			n.lacks(0)
		}
	}
}

// round draws faults by a seed and has them come one after the other. Then it
// mends everything and waits until one node has the address for good. It returns
// what became of the address until then, and after.
func (c *faultCluster) round(seed uint64, restarts bool) (broken, mended faultLook) {
	// With the same seed the same happens to the holder, whichever node it is.
	var nodes []string
	holder := c.holders.holder()
	for _, n := range c.nodes {
		if n.name == holder {
			nodes = slices.Insert(nodes, 0, n.name)
		} else {
			nodes = append(nodes, n.name)
		}
	}
	if nodes[0] != holder {
		c.failf(1, "%q had the address to begin with, not one node", holder)
		return broken, mended
	}
	r := rand.New(rand.NewPCG(seed, uint64(len(nodes))))
	faults := drawFaults(r, nodes, restarts)
	defer func() {
		if c.failure != "" {
			c.failure = fmt.Sprintf("%v: %s", faults, c.failure)
		}
	}()
	c.begin(holder)
	calm := c.unsettle(seed)
	for _, f := range faults {
		if c.failure == "" {
			randomKinds[f.kind].come(c, r, f.a, f.b)
			c.sleep(time.Duration(f.then) * c.deadAfter / 1000)
		}
	}
	calm()
	look := func() faultLook {
		if !restarts {
			c.neverTwo()
		}
		return c.holders.look()
	}
	if broken = look(); c.failure != "" {
		return broken, mended
	}
	log := c.log.String()
	c.begin("")
	c.mend()
	one := func() bool {
		who := c.holders.holder()
		return who != "" && !strings.Contains(who, "+") && (!c.preempt || who == "n1")
	}
	c.wait("the nodes to hear each other", 20*time.Second, c.linked)
	c.wait("one node to have the address", 3*c.deadAfter, one)
	c.sleep(c.deadAfter)
	if mended = look(); !one() {
		c.failf(1, "the address did not stay at one node")
	}
	if c.failure != "" {
		c.failure += fmt.Sprintf("before all was mended: %s\n%s", broken.trail, log)
	}
	return broken, mended
}
