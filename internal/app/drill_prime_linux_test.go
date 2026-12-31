//go:build linux

package app

import (
	"errors"
	"net"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// The only inputs are TestIndependentRelayPair's two private worker pipes.
// A process cannot infer permission from the offer, timers or a missing peer.
func checkPrimeTrial(t *testing.T) {
	t.Helper()
	if v := os.Getenv("HYPERION_TRIAL_PRIME"); v != "" {
		top, _, _ := strings.Cut(t.Name(), "/")
		if v != "1" || top != "TestIndependentRelayPair" || os.Getenv("HYPERION_INDEPENDENT_PAIR") == "" {
			t.Fatal("priming requires the independent relay trial")
		}
		if _, ok := any((*media.Relay)(nil)).(drillSocketProvider); !ok {
			t.Fatal("priming requires -tags hyperion_relay_lab")
		}
	}
}

// Every original socket is bound independently by the spare. Hold pump
// startup until all original peers can be verified and restored in place.
// The one wake-up happens BEFORE the fault, still on the original route.
// Future probe calls pass the open gate and learn their own sources.
type drillPrimeGate struct {
	wake    chan struct{}
	parked  atomic.Int32
	resumed atomic.Int32
}

func newDrillPrimeGate(t *testing.T, s lossSpec, d *drillWorker) *drillPrimeGate {
	t.Helper()
	if os.Getenv("HYPERION_TRIAL_PRIME") == "" || s.Name != "relay1" {
		return nil
	}
	provider, ok := any(d.r).(drillSocketProvider)
	if !ok || d.queue != nil || s.Role.SocketPath != "" || os.Getenv("HYPERION_INDEPENDENT_PAIR") == "" || os.Getenv("HYPERION_TRIAL_PRIME") != "1" {
		t.Fatal("independent spare requires gated readers with local sockets")
	}
	g := &drillPrimeGate{wake: make(chan struct{})}
	provider.LabSockets(nil, func(_ *net.UDPConn) {
		g.parked.Add(1)
		<-g.wake
		g.resumed.Add(1)
	})
	return g
}

// Called exactly once, on the private command loop under the parent plane
// lock. Any failure aborts the fixture. Never route to a partial update.
func (g *drillPrimeGate) prepare(d *drillWorker, op drillOperation) error {
	n := len(d.live)
	if n == 0 || n > d.pairs/4 || len(op.Prime) != n || d.installed != n || d.deleted != 0 ||
		d.queue != nil || op.Install != nil || op.Delete != nil || op.Wake || op.Audit || op.Prove {
		return errors.New("invalid independent priming operation")
	}
	select {
	case <-g.wake:
		return errors.New("independent spare has already been primed")
	default:
	}
	readers := int32(8 * n)
	if g.parked.Load() != readers || g.resumed.Load() != 0 {
		return errors.New("not every independent reader is gated")
	}
	copies, err := d.proofCopies(op.Prime)
	if err != nil {
		return err
	}
	if st := d.counters(); st.Active != 2*n || st.Pending != 0 || st.In+st.Out+st.Local+st.Errors != 0 {
		return errors.New("independent spare not silent and ready")
	}
	for _, proof := range op.Prime {
		if !d.r.PairActive(proof.Pair) {
			return errors.New("inactive independent spare pair")
		}
		for _, leg := range d.live[proof.Pair[0].Key] {
			s, ok := d.r.Snapshot(leg.Key)
			if !ok || !reflect.DeepEqual(s, leg) {
				return errors.New("independent spare changed since installation")
			}
		}
	}
	if err := d.restoreGatedProof(op.Prime, copies); err != nil {
		return err
	}
	if g.parked.Load() != readers || g.resumed.Load() != 0 {
		return errors.New("independent reader set changed")
	}
	close(g.wake)
	limit := time.Now().Add(250 * time.Millisecond)
	for g.resumed.Load() != readers {
		if time.Now().After(limit) {
			return errors.New("independent readers did not resume within the setup budget")
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}

func (a *independentAudit) trialPrime(t *testing.T, batch []drillProof) {
	t.Helper()
	start := time.Now()
	n := len(batch)
	st, err := drillRequest(a.spare, drillOperation{Prime: batch})
	lossCheck(t, err)
	if st.Installed != n || st.Deleted != 0 || st.Active != 2*n || st.Pending != 0 || st.In+st.Out+st.Local+st.Errors != 0 {
		t.Fatal("independent spare diverged during priming")
	}
	t.Logf("INDEPENDENT primed_pairs=%d verified_sources=%d resumed_readers=%d standby_silent=true elapsed_us=%d", n, 4*n, 8*n, time.Since(start).Microseconds())
}
