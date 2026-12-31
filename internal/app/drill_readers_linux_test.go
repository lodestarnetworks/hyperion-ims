//go:build linux

package app

import (
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
	"lodestarnetworks.co.uk/hyperion-ims/internal/callset"
)

// A controlled comparison for synthetic phones. Keep background work and
// child processes on the same initial CPU set in both arms. A failed setup,
// partial attachment or different number of reads invalidates the trial.
func (p drillPlan) drillReaders(t *testing.T, r *callset.Run, independent bool) func(callset.Report) {
	mode := os.Getenv("HYPERION_TRIAL_READER")
	if mode == "" {
		return func(callset.Report) {}
	}
	if (mode != "stock" && mode != "sharded") || !independent || p.fault != "joint" || !p.guarded ||
		os.Getenv("HYPERION_LOSS_NETNS") != "1" || os.Getenv("HYPERION_DRILL_INGRESS") != "1" ||
		runtime.GOMAXPROCS(0) != 5 {
		t.Fatal("reader comparison requires an isolated independent joint drill with five scheduler slots")
	}
	var initial unix.CPUSet
	lossCheck(t, unix.SchedGetaffinity(0, &initial))
	if initial.Count() != 10 {
		t.Fatal("unexpected simulator CPU set")
	}
	for cpu := 44; cpu < 54; cpu++ {
		if !initial.IsSet(cpu) {
			t.Fatal("simulator placement drift")
		}
	}
	var g *callset.LabReaders
	if mode == "sharded" {
		var err error
		g, err = r.LabReceiveOn([]int{54, 55})
		lossCheck(t, err)
		t.Cleanup(func() {
			_, _, _, err := g.Close()
			if err != nil {
				t.Error(err)
			}
		})
	}
	return func(result callset.Report) {
		cpus := "none"
		var shards, flows, closed int
		var reads uint64
		if g != nil {
			cpus = "54,55"
			shards = 2
			var err error
			flows, closed, reads, err = g.Close()
			lossCheck(t, err)
			if flows != 2*p.calls || closed != flows || reads != result.Whole.Heard || reads == 0 {
				t.Fatal("incomplete sharded reader evidence")
			}
		}
		t.Logf("READER mode=%s cpus=%s shards=%d flows=%d closed=%d reads=%d failed=0 procs=%d", mode, cpus, shards, flows, closed, reads, runtime.GOMAXPROCS(0))
	}
}
