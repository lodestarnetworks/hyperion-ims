//go:build linux

package app

import (
	"cmp"
	"context"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/callset"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSiteLossManyCalls uses the isolated runner documented on
// TestSiteLossProtectedMedia. Many calls between mobile phones are up at once
// through one edge (HYPERION_LOSS_CALLS, 30 unless set; beyond 100 their packets
// are longer, as one computer does it all), and a node is killed
// under them: the core that has set them up, or the edge with their relay, whose
// phones and calls go to the next one (cluster.recover_mobile_calls). Or that edge
// is stopped on purpose. Everybody talks until they hang up themselves.
func TestSiteLossManyCalls(t *testing.T) {
	requireLossNamespace(t)
	calls, _ := strconv.Atoi(os.Getenv("HYPERION_LOSS_CALLS"))
	calls = cmp.Or(calls, 30)
	packet, rate := 20*time.Millisecond, max(25, float64(calls)/10)
	if calls > 100 {
		packet = 100 * time.Millisecond
	}
	for _, tc := range []struct {
		name    string
		core    bool // the core is killed, not the edge
		stopped bool
	}{
		{"core killed", true, false},
		{"edge killed", false, false},
		{"edge stopped", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGroundFor(t, manySubs(calls))
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Pairs: 4*calls + 20, Phones: !tc.core}
			edges := []*lossNode{g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)}
			cores := []*lossNode{g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"}), g.add(t, "core-b", 0, groundRole{Kind: "core", Site: "b"})}
			g.ready(t, edges[0])
			ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second+time.Duration(calls)*50*time.Millisecond)
			defer cancel()
			// Fifty phones an address, as the flood guard counts by source.
			from := max(4, calls/25)
			for i := range from {
				g.address(t, "192.0.2."+strconv.Itoa(60+i))
			}
			pairs := manyPhones(t, ctx, calls, func(i int) *ua.UA {
				return g.simPhone(t, manyIMSI(i), "192.0.2."+strconv.Itoa(60+i%from)+":0", groundEdgeVIP)
			})
			lost := edges[0]
			if tc.core {
				lost = cores[0]
			}
			var run *callset.Run
			var at time.Time
			run = callset.Start(ctx, pairs, callset.Options{Rate: rate, Hold: 6 * time.Second, Packet: packet, Up: func(answered int) {
				if answered != calls {
					t.Errorf("%d of %d calls answered", answered, calls)
				}
				go func() {
					time.Sleep(2 * time.Second)
					run.Mark("killed")
					if at = time.Now(); !tc.stopped {
						lost.kill(t)
						return
					}
					lost.killed = true
					lost.stop()
				}()
			}})
			r := run.Wait(ctx)
			logReport(t, r)
			if !tc.core {
				t.Logf("takeover: %s; %s", edges[1].takeover(t, lost.Name, at), edges[1].carriedOn(t))
			}
			if r.Answered != calls || r.Dropped > 0 || r.Whole.Wrong > 0 {
				t.Errorf("%d answered, %d dropped, %d packets wrong: %v", r.Answered, r.Dropped, r.Whole.Wrong, r.Why)
			}
			if r.Kept != calls {
				t.Errorf("%d kept, %d could not be ended: %v", r.Kept, r.NotReleased, r.Why)
			}
			if g := r.Parts[1].Gap; g == nil || g.Max > 2000 {
				t.Errorf("silence after the loss: %+v ms", g)
			}
		})
	}
}

// TestSiteLossReconnect uses the isolated runner documented on
// TestSiteLossProtectedMedia. Many phones are registered through one edge
// (HYPERION_LOSS_WAVE, 400 unless set), and it is killed. Then 53 in a hundred
// register again, 177 a second, as 53,000 phones do within five minutes when
// their site is lost. Each of them tries once, and the network answers. The
// others are still known: one of them calls another.
func TestSiteLossReconnect(t *testing.T) {
	requireLossNamespace(t)
	phones, _ := strconv.Atoi(os.Getenv("HYPERION_LOSS_WAVE"))
	phones = cmp.Or(phones, 400)
	g := newLossGroundFor(t, manySubs(phones/2))
	role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Hurry: true} // all from one address
	edges := []*lossNode{g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)}
	cores := []*lossNode{g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"}), g.add(t, "core-b", 0, groundRole{Kind: "core", Site: "b"})}
	g.ready(t, edges[0])
	g.address(t, groundCrowdIP)
	all := make([]*ua.UA, phones)
	var tr *ua.Transport
	for i := range all {
		var err error
		if i%8 == 0 { // as many share a socket
			tr, err = ua.Listen(groundCrowdIP + ":0")
			lossCheck(t, err)
			t.Cleanup(tr.Close)
		}
		all[i], err = ua.New(tr, ua.Config{IMSI: manyIMSI(i), Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort(groundEdgeVIP + ":5060")})
		lossCheck(t, err)
	}
	// wave registers phones at a pace, and returns how long each took.
	wave := func(order []int, pace float64) []float64 {
		took, failed := make([]float64, len(order)), make([]error, len(order))
		var wg sync.WaitGroup
		start := time.Now()
		for i, n := range order {
			time.Sleep(time.Until(start.Add(time.Duration(float64(i) / pace * float64(time.Second)))))
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				at := time.Now()
				failed[i] = all[n].Register(ctx, 3600)
				took[i] = float64(time.Since(at).Microseconds()) / 1000
			})
		}
		wg.Wait()
		bad := 0
		for i, err := range failed {
			if err != nil {
				if bad++; bad < 5 {
					t.Errorf("phone %d: %v", order[i], err)
				}
			}
		}
		if bad > 0 {
			t.Fatalf("%d of %d phones not registered", bad, len(order))
		}
		slices.Sort(took)
		return took
	}
	order := rand.Perm(phones)
	wave(order, 400)
	eventuallyApp(t, "the phones at the next edge", func() bool { return edges[1].look(t).Kept == phones })
	at := time.Now()
	edges[0].kill(t)
	again := order[:phones*53/100]
	took := wave(again, 177)
	t.Logf("RECONNECT %d phones, %d again within %v of the loss: median %.1f ms, 99th percentile %.1f ms, slowest %.1f ms; %s", phones, len(again), time.Since(at).Round(time.Millisecond),
		took[len(took)/2], took[len(took)*99/100], took[len(took)-1], edges[1].takeover(t, edges[0].Name, at))
	for _, c := range cores {
		if st := c.look(t); st.Served != phones {
			t.Errorf("%s knows %d of %d phones", c.Name, st.Served, phones)
		}
	}
	if st := edges[1].look(t); st.Phones != phones {
		t.Errorf("the next edge knows %d of %d phones", st.Phones, phones)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	from, to := all[order[phones-1]], order[phones-2]
	if d, res, err := from.Call(ctx, "tel:+"+manyNumber(to)); d == nil {
		t.Errorf("a call between two that have not registered again: %s, %v", statusOf(res), err)
	} else if _, err := from.Hangup(ctx, d); err != nil {
		t.Error(err)
	}
}
