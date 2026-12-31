//go:build linux

package app

import (
	"fmt"
	"maps"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// TestIndependentRelayPair keeps the two-controller guard, but each relay
// opens its own sockets. By default, the spare learns only after the
// parent redirects media. The optional priming trial copies validated
// observations beforehand. All namespaces still share a host.
func TestIndependentRelayPair(t *testing.T) {
	profile := os.Getenv("HYPERION_INDEPENDENT_PAIR")
	if profile == "" {
		t.Skip("opt in with HYPERION_INDEPENDENT_PAIR=small, standard or full-rate")
	}
	if profile != "small" && profile != "standard" && profile != "full-rate" {
		t.Fatal("invalid independent pair profile")
	}
	for _, option := range []string{"QUEUE", "PROOF", "EVENTS", "LINK", "SERIAL"} {
		if os.Getenv("HYPERION_SPLIT_"+option) != "" {
			t.Fatalf("unset HYPERION_SPLIT_%s for the independent trial", option)
		}
	}
	for _, fault := range []string{"sequential", "joint"} {
		t.Run(fault, func(t *testing.T) { runDrillMode(t, profile, fault, 2, true) })
	}
}

// Read-only operation on the worker's private pipe. Install requires all
// latches clear. Priming, when enabled, needs a separate operation.
func (d *drillWorker) independentSources(t *testing.T, op drillOperation) []drillProof {
	t.Helper()
	if os.Getenv("HYPERION_INDEPENDENT_PAIR") == "" || d.queue != nil || len(d.live) == 0 ||
		!op.Audit || op.Wake || op.Prove || op.Prime != nil || op.Install != nil || op.Delete != nil {
		t.Fatal("unexpected independent relay audit")
	}
	out := make([]drillProof, 0, len(d.live))
	for _, pair := range d.live {
		proof, err := d.observed(pair)
		lossCheck(t, err)
		out = append(out, proof)
	}
	return out
}

type independentAudit struct {
	plane          *drillPlane
	primary, spare *lossNode
	spareNS        uint64
	original       map[string]drillProof
}

// Stat only. A retained namespace descriptor would keep the dead relay's
// network stack around during the very failure being measured.
func drillNetNS(t *testing.T, pid int) uint64 {
	t.Helper()
	info, err := os.Stat(fmt.Sprintf("/proc/%d/ns/net", pid))
	lossCheck(t, err)
	return info.Sys().(*syscall.Stat_t).Ino
}

func (d *drillPlane) independentPair(t *testing.T, sites []*lossNode) *independentAudit {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.queued || d.events || d.proof || len(d.workers) != 2 || len(sites) != 2 {
		t.Fatal("expected two controllers and two independent relays")
	}
	p, s := d.workers[0], d.workers[1]
	if p.Name != "relay0" || s.Name != "relay1" || p.IP == s.IP || p.Role.SocketPath != "" || s.Role.SocketPath != "" {
		t.Fatal("unexpected independent relay configuration")
	}
	if mode := trialLeaseMode(t); mode != "" {
		d.proveTrialLease(t, mode, p)
	}
	parent := drillNetNS(t, os.Getpid())
	seen := map[uint64]bool{parent: true}
	ns := func(n *lossNode) uint64 {
		id := drillNetNS(t, n.cmd.Process.Pid)
		if seen[id] {
			t.Fatal("expected distinct controller, relay and phone network namespaces")
		}
		seen[id] = true
		return id
	}
	first, next, primary, spare := ns(sites[0]), ns(sites[1]), ns(p), ns(s)
	t.Logf("INDEPENDENT netns_parent=%d owner=%d next=%d relay0=%d relay1=%d shared_sockets=false", parent, first, next, primary, spare)
	return &independentAudit{plane: d, primary: p, spare: s, spareNS: spare}
}

func (a *independentAudit) observe(t *testing.T, served map[string]int, after bool) {
	t.Helper()
	start := time.Now()
	d := a.plane
	phase, current := "pre", a.primary
	if after {
		phase, current = "post", a.spare
		exit := a.primary.cmd.ProcessState
		if !a.primary.killed || exit == nil || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatal("primary relay exit not observed")
		}
		// The second probe's BYE can complete before relay deletion.
		// Do not include either probe in the original call comparison.
		eventuallyApp(t, "both probe pairs released", func() bool {
			d.mu.Lock()
			defer d.mu.Unlock()
			st, err := drillRequest(current, drillOperation{})
			lossCheck(t, err)
			return st.Installed == len(served)+2 && st.Deleted == 2
		})
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if after {
		if len(d.workers) != 1 || d.workers[0] != current || drillNetNS(t, current.cmd.Process.Pid) != a.spareNS {
			t.Fatal("original spare must be the sole surviving relay")
		}
	} else {
		if len(d.workers) != 2 || d.workers[0] != current || d.workers[1] != a.spare {
			t.Fatal("unexpected independent relay order")
		}
		st, err := drillRequest(a.spare, drillOperation{})
		lossCheck(t, err)
		if st.Installed != len(served) || st.Deleted != 0 || st.Active != 2*len(served) || st.Pending != 0 || st.In+st.Out+st.Local+st.Errors != 0 {
			t.Fatal("independent spare was not ready and silent")
		}
		t.Logf("INDEPENDENT standby_silent=true active=%d in=%d out=%d local=%d errors=%d", st.Active, st.In, st.Out, st.Local, st.Errors)
	}
	routes, err := netlink.RouteGet(net.ParseIP(drillMediaIP).To4())
	lossCheck(t, err)
	if len(routes) != 1 || routes[0].LinkIndex != d.bridge.Attrs().Index || !routes[0].Gw.Equal(net.ParseIP(current.IP)) {
		t.Fatal("unexpected independent media route")
	}
	t.Logf("INDEPENDENT phase=%s route=%s via=%s worker=%s", phase, drillMediaIP, routes[0].Gw, current.Name)
	lossCheck(t, current.ask.Encode(drillOperation{Audit: true}))
	var batch []drillProof
	lossCheck(t, current.reply.Decode(&batch))
	if len(batch) == 0 || len(batch) != len(served) {
		t.Fatal("incomplete independent relay observations")
	}
	got := make(map[string]drillProof, len(batch))
	for _, proof := range batch {
		id := proof.Pair[0].CallID
		if _, seen := got[id]; seen || served[id] != 2 || proof.Pair[1].CallID != id {
			t.Fatal("unexpected or repeated independent relay pair")
		}
		got[id] = proof
	}
	if after {
		if !maps.Equal(got, a.original) {
			t.Fatal("independent relay tokens or learned RTP sources changed")
		}
		t.Logf("INDEPENDENT matched_pairs=%d matched_tokens=%d matched_sources=%d primary_exit=SIGKILL", len(got), 2*len(got), 4*len(got))
	} else {
		a.original = got
		if os.Getenv("HYPERION_TRIAL_PRIME") == "1" {
			a.trialPrime(t, batch)
		}
	}
	t.Logf("INDEPENDENT phase=%s observed_pairs=%d elapsed_us=%d", phase, len(got), time.Since(start).Microseconds())
}
