package app

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestCallsThroughRestarts restarts three cores in turn, in good order, while
// calls are set up at any of them and requests and hang-ups come to any of
// them. Every call is recorded once, and no core keeps a leg of an ended call.
func TestCallsThroughRestarts(t *testing.T) {
	type core struct {
		mu   sync.RWMutex // held for writing while the core is away
		n    *legNode
		path *clusterPath
		dir  string
		name string
	}
	// A core may be restarted twice while an end it handed over is open: that
	// call is recorded when the cores look through what is left.
	wait := lostCallWait
	lostCallWait = 2 * time.Second
	defer func() { lostCallWait = wait }()
	var mu sync.Mutex
	records, stories, unknown := map[string]int{}, map[string]string{}, 0
	base := t.TempDir()
	cores := make([]*core, 3)
	var peers []string
	start := func(c *core) {
		c.n = startLegNodeVia(t, c.path, c.dir, c.name, peers...)
		prev := c.n.Calls.OnEnd
		c.n.Calls.OnEnd = func(x calls.Call) {
			mu.Lock()
			records[x.Key]++
			mu.Unlock()
			prev(x)
		}
	}
	for i := range cores {
		c := &core{path: newClusterPath(t), name: string(rune('a' + i))}
		c.dir = filepath.Join(base, c.name)
		if cores[i] = c; i == 0 {
			if err := cluster.Init(c.dir, "unit", c.name); err != nil {
				t.Fatal(err)
			}
		} else {
			tok, err := cluster.NewToken(cores[0].dir, cores[0].n.Cluster.Addr(), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cluster.Join(c.dir, c.name, tok, 5*time.Second); err != nil {
				t.Fatal(err)
			}
		}
		peers = append(peers, c.path.addr())
		start(c)
	}
	together := func() bool {
		for _, c := range cores {
			for _, o := range cores {
				if !c.n.Cluster.Alive(o.name) {
					return false
				}
			}
		}
		return true
	}
	eventuallyApp(t, "three cores", together)

	end := time.Now().Add(7 * time.Second)
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Go(func() {
			for i := 0; time.Now().Before(end); i++ {
				id := fmt.Sprintf("churn-%d-%d", w, i)
				key := calls.Key("scscf", id, "orig")
				story := ""
				// at does what a core does with a request of the call.
				at := func(c *core, bye bool) {
					c.mu.RLock()
					defer c.mu.RUnlock()
					if _, ok := c.n.Calls.Get(key); !ok {
						leg, ok := c.n.S.ReplicaDialog(key)
						if !ok {
							if story += " unknown at " + c.name + ";"; bye {
								m := &sip.Message{Method: sip.MethodBye}
								m.Add(sip.HdrFrom, "<sip:a@test>;tag=f")
								m.Add(sip.HdrTo, "<sip:b@test>;tag=t")
								c.n.S.UnknownBye([]string{key}, m)
								mu.Lock()
								unknown++
								mu.Unlock()
							}
							return
						}
						c.n.S.CarryOn(leg, false)
					}
					story += " seen at " + c.name + ";"
					if bye {
						c.n.Calls.End(key, 200, "", "caller")
					}
				}
				own := cores[(w+i)%3]
				own.mu.RLock()
				own.n.Calls.Start(&calls.Call{Key: key, CallID: id, Function: "scscf", Leg: "orig", FromTag: "f"})
				own.n.Calls.Answer(key, "t")
				own.mu.RUnlock()
				story += "set up at " + own.name + ";"
				time.Sleep(50 * time.Millisecond)
				at(cores[(w+i/3)%3], false)
				time.Sleep(time.Duration(i%4) * 20 * time.Millisecond)
				at(cores[(w+2*i+1)%3], true)
				mu.Lock()
				stories[key] = story
				mu.Unlock()
			}
		})
	}
	restarts := 0
	for ; time.Now().Before(end.Add(-time.Second)); restarts++ {
		time.Sleep(600 * time.Millisecond)
		c := cores[restarts%3]
		c.mu.Lock()
		c.n.Cluster.Leave() // as App.close does
		c.n.legs.flush()
		c.n.Cluster.Stop()
		start(c)
		c.mu.Unlock()
		eventuallyApp(t, "the core back", together)
	}
	wg.Wait()
	live := func() (out []string) {
		for _, c := range cores {
			for _, x := range c.n.Calls.Live() {
				out = append(out, fmt.Sprintf("%s %s (guest of %q, adopted %v): %s", c.name, x.Key, x.Guest, x.Adopted, stories[x.Key]))
			}
		}
		return out
	}
	for left := time.Now().Add(10 * time.Second); len(live()) > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(left) {
			t.Errorf("legs of ended calls still live: %v", live())
			break
		}
	}
	recorded := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for key := range stories {
			if records[key] == 0 {
				return false
			}
		}
		return true
	}
	for left := time.Now().Add(4 * lostCallWait); !recorded() && time.Now().Before(left); {
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	wrong := 0
	for key, story := range stories {
		if records[key] != 1 {
			if wrong++; wrong < 6 {
				t.Errorf("%d records of a call %s", records[key], story)
			}
		}
	}
	t.Logf("%d calls, %d restarts, %d hang-ups at a core that knew no such call; %d calls not recorded once", len(stories), restarts, unknown, wrong)
}
