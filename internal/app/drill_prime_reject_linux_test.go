//go:build linux

package app

import (
	"net/netip"
	"reflect"
	"testing"
)

// Validation precedes touching the relay. Leaving it absent here makes an
// accidental access from a rejected path fail this test immediately.
func TestDrillIndependentPrimeRejections(t *testing.T) {
	pair := testDrillPair()
	token, err := pair.validate(4)
	lossCheck(t, err)
	proof := drillProof{Pair: token}
	for i := range pair {
		for side := range proof.RTP[i] {
			proof.RTP[i][side] = netip.MustParseAddrPort(pair[i].Streams[0].Peers[side][0])
		}
	}
	for _, reason := range []string{"missing", "repeated", "stale", "wrong source", "mixed", "queued", "not parked", "started", "replay", "deleted"} {
		t.Run(reason, func(t *testing.T) {
			g := drillPrimeGate{wake: make(chan struct{})}
			g.parked.Store(8)
			d := drillWorker{pairs: 4, live: map[string]drillPair{pair[0].Key: pair}, installed: 1}
			op := drillOperation{Prime: []drillProof{proof}}
			switch reason {
			case "missing":
				op.Prime = nil
			case "repeated":
				op.Prime = append(op.Prime, proof)
			case "stale":
				op.Prime[0].Pair[1].Incarnation = "33333333333333333333333333333333"
			case "wrong source":
				op.Prime[0].RTP[0][0] = proof.RTP[1][1]
			case "mixed":
				op.Wake = true
			case "queued":
				d.queue = new(drillQueue)
			case "not parked":
				g.parked.Store(7)
			case "started":
				g.resumed.Store(1)
			case "replay":
				close(g.wake)
			case "deleted":
				d.deleted = 1
			}
			if g.prepare(&d, op) == nil {
				t.Fatal("invalid priming operation succeeded")
			}
			select {
			case <-g.wake:
				if reason != "replay" {
					t.Fatal("invalid operation released the independent readers")
				}
			default:
			}
			if !reflect.DeepEqual(d.live[pair[0].Key], testDrillPair()) {
				t.Fatal("invalid operation changed the original call")
			}
		})
	}
}
