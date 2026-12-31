//go:build linux

package app

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/callset"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestRoutedDrill combines removal of a whole software node with a wave
// of registration refreshes, live traffic and rejoining from disk. Each
// subtest starts afresh. The three nodes, routes, phones and HSS all share
// a physical host. See docs/THREE-SITES.md for the distinct physical trial.
func TestRoutedDrill(t *testing.T) {
	runDrillProfile(t, os.Getenv("HYPERION_ROUTED_DRILL"), "", 3)
}

// TestRoutedPairDrill removes one of exactly two full IMS processes.
// The owner is killed, not isolated. With two members an isolated owner
// could still be running. This trial cannot authorise promotion or show
// that two nodes can safely arbitrate a network partition.
func TestRoutedPairDrill(t *testing.T) {
	profile := os.Getenv("HYPERION_PAIR_DRILL")
	if profile == "" {
		t.Skip("opt in with HYPERION_PAIR_DRILL=small, standard, large, full-rate or five-minutes")
	}
	runDrillProfile(t, profile, "", 2)
}

// TestSplitDrill keeps the ordinary routed drill as a separate control.
// sequential kills the controller, lets it rejoin, then kills the relay.
// joint removes both during the registration wave.
func TestSplitDrill(t *testing.T) {
	profile := os.Getenv("HYPERION_SPLIT_DRILL")
	if profile == "" {
		t.Skip("opt in with HYPERION_SPLIT_DRILL=small, standard or full-rate")
	}
	if profile != "small" && profile != "standard" && profile != "full-rate" {
		t.Fatal("invalid separate relay trial profile")
	}
	for _, fault := range []string{"sequential", "joint"} {
		t.Run(fault, func(t *testing.T) { runDrillProfile(t, profile, fault, 3) })
	}
}

func runDrillProfile(t *testing.T, profile, fault string, nodes int) {
	runDrillMode(t, profile, fault, nodes, false)
}

// TestRoutedGuardedPairDrill includes positive process-exit and interface
// checks in the measured interruption. No access to a third voice node.
func TestRoutedGuardedPairDrill(t *testing.T) {
	profile := os.Getenv("HYPERION_GUARDED_PAIR_DRILL")
	if profile == "" {
		t.Skip("opt in with HYPERION_GUARDED_PAIR_DRILL=small, standard, large, full-rate or five-minutes")
	}
	runDrillMode(t, profile, "", 2, true)
}

// TestGuardedRelayPair keeps the explicit permission checks for signalling
// while the existing laboratory relay workers keep the media sockets open.
// This exercises process crashes within one kernel, never loss of that host.
func TestGuardedRelayPair(t *testing.T) {
	profile := os.Getenv("HYPERION_GUARDED_RELAY_PAIR")
	if profile == "" {
		t.Skip("opt in to the queued two-member relay drill")
	}
	if (profile != "small" && profile != "standard" && profile != "full-rate") || os.Getenv("HYPERION_SPLIT_QUEUE") != "1" {
		t.Fatal("expected a queued small, standard or full-rate drill")
	}
	for _, fault := range []string{"sequential", "joint"} {
		t.Run(fault, func(t *testing.T) { runDrillMode(t, profile, fault, 2, true) })
	}
}

func runDrillMode(t *testing.T, profile, fault string, nodes int, guarded bool) {
	p := drillPlan{guarded: guarded, nodes: nodes, fault: fault, calls: 12, idle: 100, frame: 20 * time.Millisecond, before: 2 * time.Second, after: 3 * time.Second, rate: 25}
	switch profile {
	case "":
		t.Skip("opt-in combined trial: HYPERION_ROUTED_DRILL=small, standard, large, full-rate or five-minutes")
	case "small":
	case "standard", "five-minutes":
		p.calls, p.idle = 100, 1000
		if profile == "five-minutes" {
			p.before, p.after = 150*time.Second, 150*time.Second
		}
	case "large", "full-rate":
		p.calls, p.idle, p.rate = 1000, 2000, 100
		if profile == "large" {
			p.frame = 100 * time.Millisecond
		}
	default:
		t.Fatal("unknown HYPERION_ROUTED_DRILL profile")
	}
	if gc := os.Getenv("HYPERION_ROUTED_DRILL_GOGC"); gc != "" {
		value, err := strconv.Atoi(gc)
		if err != nil || value < 25 || value > 1000 {
			t.Fatal("drill GOGC must be 25 through 1000")
		}
		p.gc = value
		t.Logf("LAB runtime gogc=%d", p.gc)
	}
	requireLossNamespace(t)
	for i, name := range []string{"a", "b", "c"}[:nodes] {
		t.Run(name, func(t *testing.T) { p.run(t, i) })
	}
}

type drillPlan struct {
	guarded                bool
	fault                  string
	calls, idle, gc, nodes int
	frame, before, after   time.Duration
	rate                   float64
}

// The wave does not contain either endpoint of an original call.
// Retransmissions belong to a single procedure. No failed user is retried.
func drillRefresh(t *testing.T, ctx context.Context, idle []*callset.Phone, order []int, at time.Time) {
	t.Helper()
	type observation struct {
		stats   ua.RegistrationStats
		err     error
		elapsed time.Duration
	}
	observations := make([]observation, len(order))
	var group sync.WaitGroup
	for i, n := range order {
		time.Sleep(time.Until(at.Add(time.Second * time.Duration(i) / 177)))
		group.Go(func() {
			c, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			start := time.Now()
			o := &observations[i]
			o.err = idle[n].RegisterObserved(c, 3600, &o.stats)
			o.elapsed = time.Since(start)
		})
	}
	group.Wait()
	took := time.Since(at)
	var bad, writes, writeErrors, refusals, challenges int
	var latencies []time.Duration
	for i, o := range observations {
		writes += o.stats.Datagrams
		writeErrors += o.stats.WriteErrors
		challenges += o.stats.Challenges
		if o.stats.Refused {
			refusals++
		}
		if o.err != nil {
			if bad == 0 {
				t.Errorf("first failed refresh at position %d: %v", i, o.err)
			}
			bad++
		} else {
			latencies = append(latencies, o.elapsed)
		}
	}
	slices.Sort(latencies)
	var p99 time.Duration
	if len(latencies) > 0 {
		p99 = latencies[(99*len(latencies)-1)/100]
	}
	t.Logf("WAVE attempted=%d completed=%d failed=%d datagrams=%d challenges=%d write_errors=%d refused=%d elapsed_ms=%d p99_ms=%d", len(order), len(latencies), bad, writes, challenges, writeErrors, refusals, took.Milliseconds(), p99.Milliseconds())
	if bad+refusals != 0 || took > 30*time.Second {
		t.Error("registration wave missed its target")
	}
}

func (p drillPlan) run(t *testing.T, first int) {
	total := p.calls*2 + p.idle
	g := newLossGroundFor(t, manySubs(total/2))
	var plane *drillPlane
	parts := 3
	if p.fault != "" {
		plane = startDrillPlane(t, g, 4*p.calls+20)
		if p.fault == "sequential" {
			parts++
		}
		t.Logf("SPLIT fault=%s media=%s", p.fault, drillMediaIP)
	}
	var sites []*lossNode
	for j, priority := range []int{200, 100, 50}[:p.nodes] {
		name := string("abc"[(first+j)%p.nodes])
		role := groundRole{Guarded: p.guarded, Kind: "full", Site: name, Float: routedVIP, Routed: true, Phones: true, Pairs: 4*p.calls + 20, DrillGC: p.gc, LongDrill: p.before > time.Minute}
		if plane != nil {
			role.Plane = plane.path
		}
		sites = append(sites, g.add(t, "site-"+name, priority, role))
	}
	var independent *independentAudit
	if plane != nil && p.guarded && !plane.queued {
		independent = plane.independentPair(t, sites)
	}
	owner, next := sites[0], sites[1]
	if p.nodes == 2 {
		t.Logf("PAIR members=2 failure=process-exit active=%s standby=%s", owner.Name, next.Name)
	}
	var routes lossRoutes
	routes.follow(t, sites...)
	var previous []byte
	var host *lossFace
	if p.guarded {
		g.settled(t)
		if owner.look(t).Holds || next.look(t).Holds {
			t.Fatal("address held before initial permit")
		}
		host = owner.face(t)
		link, err := host.h.LinkByName(routedLink)
		lossCheck(t, err)
		host.link = link
		previous = owner.grantPermit(t)
	}
	g.ready(t, owner)
	ctx, cancel := context.WithTimeout(t.Context(), p.before+p.after+80*time.Second)
	defer cancel()
	addresses := (total + 31) / 32
	for i := range addresses {
		g.address(t, fmt.Sprintf("192.0.2.%d", 60+i))
	}
	all := manyPhones(t, ctx, total/2, func(i int) *ua.UA {
		return g.simPhone(t, manyIMSI(i), fmt.Sprintf("192.0.2.%d:0", 60+i%addresses), routedVIP)
	})
	var idle []*callset.Phone
	for _, pair := range all[p.calls:] {
		idle = append(idle, pair.From, pair.To)
	}
	seed := uint64(1701 + first)
	order := rand.New(rand.NewPCG(seed, 7)).Perm(len(idle))
	n := len(idle) * 53 / 100
	t.Logf("PLAN lost=%s next=%s seed=%d total=%d calls=%d idle=%d refresh=%d frame_ms=%d before=%s after=%s", owner.Name, next.Name, seed, total, p.calls, p.idle, n, p.frame.Milliseconds(), p.before, p.after)
	// Block only the hold timer. Media keeps flowing during the wave and
	// while the old node returns. Cancel and join even after a failed check.
	up, release, done := make(chan int, 1), make(chan struct{}), make(chan struct{})
	observeIngress := os.Getenv("HYPERION_DRILL_INGRESS") == "1"
	run := callset.Start(ctx, all[:p.calls], callset.Options{Rate: p.rate, Hold: p.after, Packet: p.frame, Raw: true, ObserveIngress: observeIngress, Up: func(answered int) {
		up <- answered
		select {
		case <-release:
		case <-ctx.Done():
		}
	}})
	verifyReaders := p.drillReaders(t, run, independent != nil)
	var result callset.Report
	go func() { defer close(done); result = run.Wait(ctx) }()
	defer func() { cancel(); <-done }()
	if answered := <-up; answered != p.calls {
		close(release)
		<-done
		logReport(t, result)
		t.Fatalf("only %d calls connected", answered)
	}
	// Keep the full owner and release evidence. The interim predicates use
	// only counts in every mode. Avoid sending descriptions of thousands
	// of live calls to the scheduler that is running the phones.
	progress := func(node *lossNode) groundStatus {
		return node.tell(t, groundAsk{CountsOnly: true})
	}
	replicas := func(node *lossNode) bool {
		s := progress(node)
		return !s.Holds && s.Kept == total && s.Served == total && s.Copies == 2*p.calls && s.Legs == 2*p.calls && s.Shared == 2*p.calls
	}
	// Every additional standby must stay current through the crash and
	// rejoin. In the pair there is no third copy to fall back on.
	extraReady := func() bool {
		for _, node := range sites[2:] {
			if !replicas(node) {
				return false
			}
		}
		return true
	}
	eventuallyApp(t, "all standby sites have all phones and calls", func() bool { return replicas(next) && extraReady() })
	before := owner.look(t)
	if !before.Holds || before.Phones != total || before.Relays != 2*p.calls {
		t.Fatal("missing original owner or relays")
	}
	served := make(map[string]int)
	for _, leg := range before.Live {
		if leg.Function == "scscf" && leg.State == "answered" {
			served[leg.CallID]++
		}
	}
	t.Logf("OWNER calls=%d shared=%d relays=%d heartbeat=%s dead_after=%s", len(served), before.Shared, before.Relays, lossHeartbeat(), lossDeadAfter())
	if len(served) != p.calls || before.Shared != 2*p.calls {
		t.Fatal("original owner must serve all calls")
	}
	for id, legs := range served {
		if id == "" || legs != 2 {
			t.Fatalf("a call on the original owner has %d answered serving legs, want two with one call ID", legs)
		}
	}
	if plane != nil && (plane.proof || independent != nil) {
		// Charge the transfer or read-only audit to the ordinary pre-fault
		// interval. No final state exchange or grace period at the kill.
		until := time.Now().Add(p.before)
		time.Sleep(750 * time.Millisecond)
		if independent != nil {
			independent.observe(t, served, false)
		} else {
			plane.syncPeers(t, p.calls)
		}
		if time.Until(until) <= 0 {
			t.Fatal("peer sync overran the original pre-fault interval")
		}
		time.Sleep(time.Until(until))
	} else {
		time.Sleep(p.before)
	}
	var warm drillCounters
	if plane != nil {
		warm = plane.check(t, p.calls)
		if warm.Local == 0 || warm.Installed != p.calls {
			t.Fatal("missing active relay traffic or setup")
		}
	}
	run.Mark("loss")
	lost := time.Now()
	owner.kill(t)
	var mediaMove func()
	if p.fault == "joint" {
		mediaMove = plane.crash(t, lost)
	}
	if p.guarded {
		// Keep the renewal wave concurrent with the outage. The parent
		// owns both disposable kernels and can check the old host even
		// when the original process has exited.
		var wave sync.WaitGroup
		wave.Go(func() { drillRefresh(t, ctx, idle, order[:n], lost) })
		defer wave.Wait()
		owner.stop()
		if owner.cmd.ProcessState == nil || owner.cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatal("old process exit not observed")
		}
		host.excludeOld(t, true, routedVIP)
		excluded := time.Since(lost)
		eventuallyApp(t, "the spare has seen the exit and has no lease", func() bool {
			s := next.tell(t, groundAsk{CountsOnly: true})
			if s.Holds || s.Relays != 0 {
				t.Fatal("unpermitted standby became active")
			}
			return len(s.Alive) == 1 && s.PermitClear
		})
		next.grantPermit(t)
		t.Logf("FENCE killed_and_absent_us=%d granted_us=%d", excluded.Microseconds(), time.Since(lost).Microseconds())
		wave.Wait()
	} else {
		drillRefresh(t, ctx, idle, order[:n], lost)
	}
	if mediaMove != nil {
		mediaMove()
	}
	eventuallyApp(t, "one surviving holder with every phone", func() bool {
		s := progress(next)
		return s.Holds && s.Phones == total && s.Served == total && s.Relays == 2*p.calls && extraReady()
	})
	t.Logf("TAKEOVER %s", next.takeover(t, owner.Name, lost))
	// Exercise call setup, two-way audio and release through the survivor.
	// Neither phone refreshed in the first probe. Only the caller did in the second.
	fresh := func(i, j int) {
		pair := callset.Pair{From: idle[order[i]], To: idle[order[j]]}
		probe := callset.Start(ctx, []callset.Pair{pair}, callset.Options{Hold: 1500 * time.Millisecond}).Wait(ctx)
		t.Logf("NEW answered=%d kept=%d heard=%d wrong=%d", probe.Answered, probe.Kept, probe.Whole.Heard, probe.Whole.Wrong)
		if probe.Kept != 1 || probe.Whole.Wrong+probe.Whole.Twice != 0 || probe.Whole.Heard == 0 {
			t.Errorf("new call: %v", probe.Why)
		}
	}
	fresh(n, n+1)
	run.Mark("return")
	joined := time.Now()
	back := g.again(t, owner)
	routes.follow(t, back)
	eventuallyApp(t, "old node returns as a standby with the original calls", func() bool {
		s := progress(next)
		return len(s.Alive) == p.nodes && s.Holds && s.Phones == total && s.Relays == 2*p.calls && replicas(back) && extraReady()
	})
	t.Logf("REJOIN elapsed_ms=%d", time.Since(joined).Milliseconds())
	if p.guarded {
		stale, err := os.ReadFile(filepath.Join(back.permitDir(), "grant"))
		lossCheck(t, err)
		if !bytes.Equal(previous, stale) || bytes.Equal(previous, back.permitRequest(t)) {
			t.Fatal("stale grant was not tested on rejoin")
		}
	}
	if p.fault == "sequential" {
		st := plane.check(t, p.calls)
		if st.Local <= warm.Local || st.Installed != p.calls+1 {
			t.Fatal("media stopped during controller recovery")
		}
		run.Mark("relay")
		plane.crash(t, time.Now())()
	}
	fresh(0, n+2)
	if independent != nil {
		independent.observe(t, served, true)
	}
	close(release)
	<-done
	verifyReaders(result)
	if ctx.Err() != nil {
		t.Errorf("drill cut short: %v", ctx.Err())
	}
	if observeIngress {
		x := result.Whole.Intervals
		if x == nil || x.FirstReads != uint64(2*p.calls) || x.FirstReads+x.KernelPairs+x.UnknownPairs+x.ReversedPairs != result.Whole.Heard ||
			x.SendPairs+uint64(2*p.calls) != result.Whole.Sent {
			t.Error("incomplete interval accounting")
		}
	}
	for i, part := range result.Parts {
		if observeIngress {
			x := part.Intervals
			if x == nil || x.Peak == nil || x.KernelPairs == 0 || part.Gap == nil ||
				float64(max(x.Peak.ReadNS, x.MaxTailNS)/1000)/1000 != part.Gap.Max {
				t.Errorf("missing or inconsistent receiver intervals in %s", part.From)
			}
			m := part.Ingress
			if m == nil || m.Samples == 0 || m.Samples+m.Unavailable+m.ClockErrors != part.Heard ||
				part.LateByTransit == nil || m.AlreadyLate+m.LateAfterArrival+m.LateUnknown != part.LateByTransit.Over60MS {
				t.Errorf("incomplete kernel timestamp evidence in %s", part.From)
			}
		}
		if len(part.Gaps) != 2*p.calls || slices.Contains(part.Gaps, 0) || part.Heard == 0 {
			t.Errorf("incomplete audio observations in %s", part.From)
		}
		if i > 0 && (part.FirstFresh == nil || part.FreshDirections != 2*p.calls) {
			t.Errorf("did not hear fresh audio in every direction after %s", part.From)
		}
		if i > 0 && (part.FirstTimely == nil || part.TimelyDirections != 2*p.calls) {
			t.Errorf("missing timely forward audio after %s", part.From)
		}
		result.Parts[i].TimelySamples = nil
		result.Parts[i].FreshSamples = nil
		result.Parts[i].Gaps = nil
	}
	result.Whole.Gaps = nil
	logReport(t, result)
	if result.Answered != p.calls || result.Kept != p.calls || result.Dropped+result.NotReleased != 0 || result.Whole.Wrong+result.Whole.Twice != 0 || len(result.Parts) != parts || result.Whole.Gap == nil || result.Whole.Gap.Max > 2000 {
		t.Error("original calls failed continuity, audio or release checks")
	}
	eventuallyApp(t, "all call and relay state released on every node", func() bool {
		for _, node := range g.nodes {
			s := node.look(t)
			if len(s.Alive) != p.nodes || s.Holds != (node == next) || s.Relays+s.Copies+s.Sessions+s.Legs+s.Shared+len(s.Live) != 0 || s.Served != total {
				return false
			}
		}
		return true
	})
	observed := next.look(t)
	t.Logf("LOCAL first=%d second=%d peak_first_kib=%d peak_second_kib=%d", before.LocalPackets, observed.LocalPackets, before.PeakKiB, observed.PeakKiB)
	if plane != nil {
		eventuallyApp(t, "relay releases acknowledged", func() bool { return plane.released(t) })
		final := plane.check(t, 0)
		if plane.events && (final.Notified < 2*p.calls || final.Notified > 8*p.calls) {
			t.Error("incorrect number of backup readers started")
		}
		if final.Local == 0 || final.Installed != p.calls+2 || before.LocalPackets+observed.LocalPackets != 0 {
			t.Error("unexpected media path or incomplete relay lifetime")
		}
	} else if before.LocalPackets == 0 || observed.LocalPackets == 0 {
		t.Error("expected local delivery at both owners")
	}
	routes.mu.Lock()
	moves := routes.moves
	routes.mu.Unlock()
	if p.guarded {
		for _, n := range g.nodes {
			log, err := os.ReadFile(lossLog(n.lossSpec))
			lossCheck(t, err)
			if got := bytes.Count(log, []byte(`msg="floating address taken"`)); got != 1 {
				t.Fatalf("%s acquired address %d times", n.Name, got)
			}
		}
		t.Log("FENCE both processes acquired once, stale grant refused on return")
	}
	t.Logf("CLEANUP nodes=%d calls=0 media=0 moves=%d", p.nodes, moves)
	if moves != 2 {
		t.Errorf("got %d address announcements, want 2", moves)
	}
}
