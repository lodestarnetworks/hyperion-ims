//go:build linux

package app

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// These trials break one thing at a time. Their timers are a fifth of the
// product's defaults.

// standBy is a cluster whose nodes all stand by for the address, n1 first.
func standBy(nodes int) faultSetup {
	return faultSetup{heartbeat: 200 * time.Millisecond, deadAfter: time.Second, priorities: []int{200, 100, 50, 25, 10}[:nodes]}
}

// TestFloatingFaultResets: a firewall in front of the holder loses its table,
// so that all its connections are reset. The holder runs on and can be linked
// up with at once. Nothing may move, whoever is told first.
func TestFloatingFaultResets(t *testing.T) {
	t.Parallel()
	atOnce := func(*faultCluster, string) time.Duration { return 0 }
	last := func(is func(node string) bool) func(c *faultCluster, node string) time.Duration {
		return func(c *faultCluster, node string) time.Duration {
			if is(node) {
				return c.heartbeat * 7 / 10
			}
			return 0
		}
	}
	reset := func(c *faultCluster, told func(c *faultCluster, node string) time.Duration) {
		for range 3 {
			c.anyMoment()
			c.begin("n1")
			if c.net.forget("n1", func(node string) time.Duration { return told(c, node) }) == 0 {
				c.failf(1, "n1 had no connections")
			}
			c.sleep(c.deadAfter)
			c.wait("the links to be back", c.deadAfter, c.linked)
			c.sleep(c.heartbeat)
			c.stayed("n1")
		}
	}
	cases := []faultCase{{"3 nodes, the last one gone, told at once", standBy(3), func(c *faultCluster) {
		c.start("n1")
		c.nodes[2].crash()
		c.sleep(c.deadAfter)
		reset(c, atOnce)
	}}}
	for name, told := range map[string]func(c *faultCluster, node string) time.Duration{
		"told at once":            atOnce,
		"told when they send":     func(c *faultCluster, _ string) time.Duration { return rand.N(c.heartbeat) },
		"the holder told last":    last(func(node string) bool { return node == "n1" }),
		"the others told last":    last(func(node string) bool { return node != "n1" }),
		"the next node told last": last(func(node string) bool { return node == "n2" }),
	} {
		for _, nodes := range []int{2, 3, 5} {
			cases = append(cases, faultCase{fmt.Sprintf("%d nodes, %s", nodes, name), standBy(nodes), func(c *faultCluster) {
				c.start("n1")
				reset(c, told)
			}})
		}
	}
	tryFaults(t, cases)
}

// TestFloatingFaultOneWay: what goes from one node to another is lost, and what
// comes back is not. A holder whom the others do not hear, or who does not hear
// the others, lets go before the next node takes the address. While a third node
// hears and is heard, it stays.
func TestFloatingFaultOneWay(t *testing.T) {
	t.Parallel()
	var cases []faultCase
	for name, lose := range map[string]func(c *faultCluster){
		"the holder is not heard":  func(c *faultCluster) { c.from("n1", c.net.silence) },
		"the holder hears nothing": func(c *faultCluster) { c.from("n1", func(n, o string) { c.net.silence(o, n) }) },
	} {
		for _, nodes := range []int{3, 5} {
			cases = append(cases, faultCase{fmt.Sprintf("%d nodes, %s", nodes, name), standBy(nodes), func(c *faultCluster) {
				c.underWay()
				lose(c)
				c.goesTo("n2", c.deadAfter+3*c.heartbeat, 3*c.heartbeat)
			}})
		}
	}
	for name, way := range map[string][2]string{"the next node does not hear the holder": {"n1", "n2"}, "the holder does not hear the next node": {"n2", "n1"}} {
		cases = append(cases, faultCase{name, standBy(3), func(c *faultCluster) {
			c.underWay()
			c.net.silence(way[0], way[1])
			c.sleep(3 * c.deadAfter)
			c.stayed("n1")
		}})
	}
	tryFaults(t, cases)
}

// TestFloatingFaultSilentCut: the holder is cut off from all others and nobody
// is told, as when a cable is pulled. It lets go, and only then the next node
// takes the address, also with the shortest dead_after allowed.
func TestFloatingFaultSilentCut(t *testing.T) {
	t.Parallel()
	var cases []faultCase
	for _, nodes := range []int{3, 4, 5} {
		for _, beats := range []time.Duration{5, 2} {
			s := standBy(nodes)
			s.deadAfter = beats * s.heartbeat
			cases = append(cases, faultCase{fmt.Sprintf("%d nodes, dead after %d heartbeats", nodes, beats), s, func(c *faultCluster) {
				c.underWay()
				c.from("n1", c.net.part)
				c.goesTo("n2", c.deadAfter+3*c.heartbeat, 3*c.heartbeat)
			}})
		}
	}
	tryFaults(t, cases)
}

// TestFloatingFaultThirdNodeLater: the next node has lost the holder, and leaves
// the address there because a third one still hears it. Some time later that one
// loses the holder as well: by a reset, which it notices at once, or without
// being told. The holder goes on counting on it for a while. So long it has to
// vouch for the holder (cluster.Heard.Unsure).
func TestFloatingFaultThirdNodeLater(t *testing.T) {
	t.Parallel()
	var cases []faultCase
	for _, tc := range []struct {
		how    string
		lose   func(c *faultCluster)
		tenths []time.Duration // of dead_after
	}{
		{"reset", func(c *faultCluster) { c.net.cut("n1", "n3") }, []time.Duration{5, 9, 11, 13, 16, 20}},
		{"silence", func(c *faultCluster) { c.net.part("n1", "n3") }, []time.Duration{5, 11, 20}},
	} {
		for _, tenths := range tc.tenths {
			cases = append(cases, faultCase{fmt.Sprintf("%s after %.1f dead_after", tc.how, float64(tenths)/10), standBy(3), func(c *faultCluster) {
				c.underWay()
				c.net.silence("n1", "n2")
				c.sleep(tenths * c.deadAfter / 10)
				tc.lose(c)
				c.goesTo("n2", c.deadAfter+3*c.heartbeat, 3*c.heartbeat)
			}})
		}
	}
	tryFaults(t, cases)
}

// TestFloatingFaultStandbyCutOff: the next node loses the holder, and some time
// later the third node as well. It is alone then, and the holder is not. What
// the third node last said of the holder, and that it hears this node, both
// get old, and must not do so in the wrong order (cluster.Member.Late). That
// hangs on when the last heartbeats came, so it is done a few times.
func TestFloatingFaultStandbyCutOff(t *testing.T) {
	t.Parallel()
	var cases []faultCase
	for _, tenths := range []time.Duration{0, 3, 6, 9, 11, 15} {
		cases = append(cases, faultCase{fmt.Sprintf("after %.1f dead_after", float64(tenths)/10), standBy(3), func(c *faultCluster) {
			c.start("n1")
			for range 3 {
				c.anyMoment()
				c.begin("n1")
				c.net.part("n1", "n2")
				c.sleep(tenths * c.deadAfter / 10)
				c.net.part("n2", "n3")
				c.sleep(c.deadAfter + 2*c.heartbeat)
				c.stayed("n1")
				c.mend()
				c.wait("n2 to be back", 10*c.deadAfter, c.linked)
			}
		}})
	}
	tryFaults(t, cases)
}

// voicemail has the holder, n1, copy messages to the others, each so many
// seconds long, over links that need twice dead_after for all of it.
func (c *faultCluster) voicemail(messages, seconds int) {
	audio, _ := json.Marshal(make([]byte, 8000*seconds))
	for _, n := range c.nodes[1:] {
		c.net.shape("n1", n.name, 0, int(time.Duration(messages*len(audio))*time.Second/(2*c.deadAfter)))
	}
	c.anyMoment()
	c.begin("n1")
	for i := range messages {
		if c.failure == "" {
			_, err := c.nodes[0].cl.Put("vma", fmt.Sprintf("box|%d", i), json.RawMessage(audio), time.Time{})
			c.check(err)
		}
		c.sleep(10 * time.Millisecond) // each goes in a frame of its own
	}
}

// TestFloatingFaultBulkData: the holder has more to copy to the others than the
// links take within dead_after. Its heartbeats pass what is queued, and nothing
// moves. Nor does anything where the way is so long that an answer is not back
// before the next heartbeat goes out.
func TestFloatingFaultBulkData(t *testing.T) {
	t.Parallel()
	s := standBy(3)
	s.heartbeat, s.deadAfter = 2*s.heartbeat, 2*s.deadAfter
	short := s
	short.deadAfter = 2 * s.heartbeat
	tryFaults(t, []faultCase{
		{"voicemail on slow links", s, func(c *faultCluster) {
			const messages = 24
			c.start("n1")
			c.voicemail(messages, 20)
			var waited time.Duration
			for _, n := range c.nodes[1:] {
				c.wait("the copies at "+n.name, 4*c.deadAfter, func() bool {
					for _, m := range c.nodes[0].cl.Members()[1:] {
						waited = max(waited, time.Since(m.Confirmed))
					}
					return len(n.cl.Items("vma")) == messages
				})
			}
			took := time.Since(c.began)
			c.sleep(c.heartbeat)
			c.stayed("n1")
			if took < 3*c.deadAfter/2 {
				c.failf(1, "the copies took only %v", ms(took))
			}
			c.t.Logf("copied in %v, and the holder was without an answer for %v at most: it lets go after %v", ms(took), ms(waited), c.deadAfter-c.heartbeat/2)
		}},
		{"long way", short, func(c *faultCluster) {
			c.each(func(a, b *faultNode) { c.net.shape(a.name, b.name, c.heartbeat/3, 0) })
			c.underWay()
			c.sleep(4 * c.deadAfter)
			c.stayed("n1")
		}},
	})
}

// TestFloatingFaultPreferredBack: the preferred node stops or crashes, and
// comes back. With preempt it takes the address once it is ready, and the other
// node keeps it until then. Without, it leaves the address there.
func TestFloatingFaultPreferredBack(t *testing.T) {
	t.Parallel()
	var cases []faultCase
	for name, end := range map[string]func(*faultNode){"stopped": (*faultNode).halt, "crashed": (*faultNode).crash} {
		for _, nodes := range []int{2, 3} {
			for _, preempt := range []bool{true, false} {
				s := standBy(nodes)
				s.preempt = preempt
				cases = append(cases, faultCase{fmt.Sprintf("%d nodes, %s, preempt %v", nodes, name, preempt), s, func(c *faultCluster) {
					c.underWay()
					end(c.nodes[0])
					c.goesTo("n2", c.heartbeat, c.heartbeat/2)
					c.begin("n2")
					c.nodes[0].start()
					if preempt {
						c.goesTo("n1", 2*c.deadAfter, c.heartbeat/2)
						return
					}
					c.sleep(3 * c.deadAfter)
					c.stayed("n2")
				}})
			}
		}
	}
	tryFaults(t, cases)
}

// TestFloatingFaultStandbyRestarts: the next node restarts while its path to the
// holder is broken. All that it knows of the holder is what the third node says,
// and it must leave the address there. If instead the holder stops just after
// the next node is back, the third one takes over at once: it does not wait
// until the next one is ready.
func TestFloatingFaultStandbyRestarts(t *testing.T) {
	t.Parallel()
	tryFaults(t, []faultCase{
		{"on a broken path", standBy(3), func(c *faultCluster) {
			c.start("n1")
			c.anyMoment()
			c.net.cut("n1", "n2")
			c.sleep(2 * c.deadAfter)
			c.begin("n1")
			c.nodes[1].halt()
			c.nodes[1].start()
			c.sleep(3 * c.deadAfter)
			c.stayed("n1")
		}},
		{"all start for the first time on a broken path", standBy(3), func(c *faultCluster) {
			c.net.cut("n1", "n2")
			c.begin("")
			for _, n := range c.nodes {
				n.start()
			}
			c.wait("n1 to take the address", 3*c.deadAfter, func() bool { return c.holders.holder() == "n1" })
			c.sleep(2 * c.deadAfter)
			c.neverTwo()
		}},
		{"just before the holder stops", standBy(3), func(c *faultCluster) {
			c.start("n1")
			c.anyMoment()
			c.nodes[1].halt()
			c.nodes[1].start()
			c.wait("n2 to be back", c.deadAfter/2, c.linked)
			c.begin("n1")
			c.nodes[0].halt()
			c.goesTo("n3", c.heartbeat, c.heartbeat/2)
		}},
	})
}

// TestFloatingFaultHolderEnds: the holder crashes. Its host says so, and the
// next node takes the address at once. So it does, a little later, while another
// node hangs, which has said that it hears the holder and says nothing more.
func TestFloatingFaultHolderEnds(t *testing.T) {
	t.Parallel()
	five := standBy(5)
	five.priorities = []int{200, 100, 50, 0, 0}
	tryFaults(t, []faultCase{
		{"all others well", standBy(3), func(c *faultCluster) {
			c.underWay()
			c.nodes[0].crash()
			c.goesTo("n2", c.heartbeat, c.heartbeat/2)
		}},
		{"another node hangs", five, func(c *faultCluster) {
			c.start("n1")
			c.anyMoment()
			c.from("n5", c.net.part)
			c.sleep(c.heartbeat / 2)
			c.begin("n1")
			c.nodes[0].crash()
			c.goesTo("n2", 3*c.heartbeat, 3*c.heartbeat)
		}},
	})
}

// TestFloatingFaultMinority: of four or five nodes the holder reaches only one,
// which does not stand by for the address. It lets go, and the best node of the
// others takes the address, though one of them still hears the holder. Being
// preferred does not get the holder the address back through that one.
//
// Of three, the holder reaches one that does stand by, and its interface goes.
// The next node learns from the third that the holder claims nothing any more.
func TestFloatingFaultMinority(t *testing.T) {
	t.Parallel()
	var cases []faultCase
	for _, nodes := range []int{4, 5} {
		for _, preempt := range []bool{false, true} {
			s := standBy(nodes)
			s.priorities, s.preempt = []int{200, 0, 100, 0, 0}[:nodes], preempt
			cases = append(cases, faultCase{fmt.Sprintf("%d nodes, preempt %v", nodes, preempt), s, func(c *faultCluster) {
				c.underWay()
				c.from("n1", func(n, o string) {
					if o != "n2" {
						c.net.cut(n, o)
					}
				})
				c.goesTo("n3", c.deadAfter+3*c.heartbeat, 3*c.heartbeat)
			}})
		}
	}
	tryFaults(t, append(cases, faultCase{"3 nodes, its interface gone", standBy(3), func(c *faultCluster) {
		c.start("n1")
		c.anyMoment()
		c.net.cut("n1", "n2")
		c.sleep(2 * c.deadAfter)
		c.begin("n1")
		c.nodes[0].unplug()
		c.goesTo("n2", 3*c.heartbeat, 3*c.heartbeat)
	}}))
}

// TestFloatingFaultAllBack: every path is silent until nobody has the address.
// Then all are back at once, or all but the one between the first two nodes,
// who hear of each other from the third alone. They get their majority back at
// the same moment, and only one may take the address.
func TestFloatingFaultAllBack(t *testing.T) {
	t.Parallel()
	var cases []faultCase
	for _, nodes := range []int{3, 5} {
		for name, apart := range map[string]bool{"all paths": false, "all but one path": true} {
			cases = append(cases, faultCase{fmt.Sprintf("%d nodes, %s", nodes, name), standBy(nodes), func(c *faultCluster) {
				c.start("n1")
				for range 2 {
					c.anyMoment()
					c.each(func(a, b *faultNode) { c.net.silence(a.name, b.name) })
					c.wait("nobody to have the address", 2*c.deadAfter, func() bool { return c.holders.holder() == "" })
					c.sleep(c.deadAfter)
					c.begin("")
					c.each(func(a, b *faultNode) {
						if !apart || a.name > "n2" || b.name > "n2" {
							c.net.mend(a.name, b.name)
						}
					})
					c.wait("one node to have the address", 3*c.deadAfter, func() bool { return len(c.holders.holder()) == 2 })
					c.sleep(c.deadAfter)
					c.neverTwo()
					c.mend()
					c.wait("the nodes to hear each other", 20*time.Second, c.linked)
				}
			}})
		}
	}
	tryFaults(t, cases)
}

// TestFloatingFaultBehind: phones go with the address, and the nodes that stand by do
// not all have them. When the holder ends, one that has them all takes the address,
// though another one is preferred. Where none has them all, the preferred one does. A
// node may catch up in the same moment. A preferred one that is back leaves the address
// where it is until it has caught up. It gets it straight from the holder then.
func TestFloatingFaultBehind(t *testing.T) {
	t.Parallel()
	const none, few, many = 0, failover.LacksFew, failover.LacksMany
	s := standBy(3)
	s.carries = true
	// settle gives the nodes time to hear how far the others are.
	settle := func(c *faultCluster, second, third int) {
		c.nodes[1].lacks(second)
		c.nodes[2].lacks(third)
		c.sleep(2 * c.heartbeat)
		c.anyMoment()
	}
	var cases []faultCase
	for _, tc := range []struct {
		name          string
		second, third int
		earlier       bool // the third is of an earlier version
		to            string
	}{
		{"the preferred node has just started", many, none, false, "n3"},
		{"both have just started", many, many, false, "n2"},
		{"both have everything", none, none, false, "n2"},
		{"the preferred node lacks a phone", few, none, false, "n3"},
		{"the preferred node lacks a phone and the other many", few, many, false, "n2"},
		{"the other one does not say what it has", many, none, true, "n3"},
		{"the other one does not say, and the preferred one has everything", none, none, true, "n2"},
	} {
		cases = append(cases, faultCase{tc.name, s, func(c *faultCluster) {
			c.nodes[2].earlier = tc.earlier
			c.start("n1")
			settle(c, tc.second, tc.third)
			c.begin("n1")
			c.nodes[0].crash()
			c.goesTo(tc.to, c.heartbeat, c.heartbeat/2)
		}})
	}
	// The nodes that are left hear of either event within some milliseconds, and not in
	// the same order. What they do then must fit together.
	cases = append(cases, faultCase{"it catches up as the holder ends", s, func(c *faultCluster) {
		c.start("n1")
		for range 6 {
			var holder *faultNode
			var left []*faultNode // the better one first
			for _, n := range c.nodes {
				if n.name == c.holders.holder() {
					holder = n
				} else {
					left = append(left, n)
				}
			}
			if holder == nil || c.failure != "" {
				break
			}
			left[0].lacks(many)
			left[1].lacks(none)
			c.sleep(2 * c.heartbeat)
			c.anyMoment()
			c.begin(holder.name)
			var crash sync.WaitGroup
			crash.Go(holder.crash)
			time.Sleep(rand.N(4 * time.Millisecond))
			left[0].lacks(none)
			crash.Wait()
			c.wait("another node to take the address", 2*c.heartbeat, func() bool { return c.holders.holder() != "" })
			c.sleep(2 * c.heartbeat)
			c.neverTwo()
			holder.start()
			c.wait("the last holder to be back", 10*c.deadAfter, c.linked)
			c.sleep(c.deadAfter)
		}
	}})
	back := s
	back.preempt = true
	cases = append(cases, faultCase{"the preferred node comes back", back, func(c *faultCluster) {
		c.start("n1")
		settle(c, none, none)
		c.begin("n1")
		c.nodes[0].crash()
		c.goesTo("n2", c.heartbeat, c.heartbeat/2)
		c.nodes[0].start()
		c.wait("n1 to be back", 10*c.deadAfter, c.linked)
		c.begin("n2")
		c.sleep(3 * c.deadAfter)
		c.stayed("n2")
		c.begin("n2")
		c.nodes[0].lacks(none)
		c.goesTo("n1", 2*c.heartbeat, c.heartbeat/2)
	}})
	tryFaults(t, cases)
}

// TestFloatingFaultLimits shows what docs/CLUSTER.md (section 5) says the cluster
// cannot do. It says what it sees and asserts nothing of it.
func TestFloatingFaultLimits(t *testing.T) {
	t.Parallel()
	saw := func(c *faultCluster, what string) {
		if c.failure == "" {
			l := c.holders.look()
			c.t.Logf("a limit, not asserted: %s. Two had the address for %v: %s", what, ms(l.several), l.trail)
		}
	}
	tryFaults(t, []faultCase{
		{"two nodes lose each other", standBy(2), func(c *faultCluster) {
			c.underWay()
			c.net.cut("n1", "n2")
			c.sleep(3 * c.deadAfter)
			saw(c, "two nodes cannot tell a broken link from a failed node")
		}},
		{"the witness stops", standBy(3), func(c *faultCluster) {
			c.start("n1")
			c.anyMoment()
			c.net.cut("n1", "n2")
			c.sleep(2 * c.deadAfter)
			c.begin("n1")
			c.nodes[2].halt()
			c.sleep(2 * c.deadAfter)
			saw(c, "neither can the two that are left when the third is stopped on purpose")
		}},
		{"dead_after differs", standBy(3), func(c *faultCluster) {
			c.nodes[1].deadAfter, c.nodes[2].deadAfter = 2*c.heartbeat, 2*c.heartbeat
			c.nodes[0].start() // it is ready last
			c.wait("n1 to have the address", 2*c.deadAfter, func() bool { return c.holders.holder() == "n1" })
			c.nodes[1].start()
			c.nodes[2].start()
			c.wait("the nodes to hear each other", 20*time.Second, c.linked)
			c.anyMoment()
			c.begin("n1")
			c.from("n1", c.net.part)
			c.sleep(2 * c.deadAfter)
			saw(c, "the holder is dead to the others sooner than it knows, with a longer dead_after than theirs")
		}},
	})
}

// TestFloatingFaultOldWord: what a node knows of the holder is out of date, as the
// path between them broke at a bad moment or a greeting was held up on its way.
// The third node has heard later words of the holder, and those count.
func TestFloatingFaultOldWord(t *testing.T) {
	t.Parallel()
	tryFaults(t, []faultCase{
		{"the path breaks as the holder takes the address", standBy(3), func(c *faultCluster) {
			c.nodes[0].taking = func() { c.net.part("n1", "n2") }
			for _, n := range c.nodes {
				n.start()
			}
			c.wait("n1 to take the address", 3*c.deadAfter, func() bool { return c.holders.holder() == "n1" })
			c.begin("n1")
			c.sleep(3 * c.deadAfter)
			c.stayed("n1")
		}},
		{"a greeting held up on its way", standBy(3), func(c *faultCluster) {
			const way = 100 * time.Millisecond
			c.net.oldGreetings = true
			c.underWay()
			c.net.shape("n1", "n3", way, 0)
			c.net.shape("n3", "n1", way, 0)
			c.net.cut("n1", "n2")
			c.net.reset("n1", "n3")
			// They dial each other after 100 ms. Three times the way later the
			// greetings go out that end it, and do not arrive.
			c.sleep(100*time.Millisecond + 7*way/2)
			c.net.part("n1", "n3")
			c.wait("n2 to take the address", 2*c.deadAfter, func() bool { return c.holders.holder() == "n2" })
			c.sleep(2 * c.heartbeat)
			c.begin("n2")
			c.net.mend("n1", "n3")
			c.sleep(2 * c.deadAfter)
			c.stayed("n2")
		}},
	})
}

// TestFloatingFaultSlowLinks shows a limit that docs/CLUSTER.md (section 5) names:
// a message that takes longer than dead_after on a slow link holds the heartbeats
// up, and the holder lets go for want of answers although every node is well. The
// trial says what it sees, and only fails if two nodes have the address.
func TestFloatingFaultSlowLinks(t *testing.T) {
	t.Parallel()
	slow := standBy(3)
	slow.heartbeat, slow.deadAfter = 2*slow.heartbeat, 2*slow.deadAfter
	tryFaults(t, []faultCase{{"a long message on slow links", slow, func(c *faultCluster) {
		c.start("n1")
		c.voicemail(1, 360)
		c.sleep(3 * c.deadAfter)
		c.neverTwo()
		if l := c.holders.look(); c.failure == "" {
			c.t.Logf("a limit, not asserted: nobody had the address for %v: %s", ms(l.nobody), l.trail)
		}
	}}})
}
