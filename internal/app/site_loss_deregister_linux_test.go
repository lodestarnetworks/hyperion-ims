//go:build linux

package app

import (
	"context"
	"testing"
	"time"
)

// A protected deregistration has just received its 200. Stop the holder
// before the five-second grace timer. Keep the other phone's original
// signalling session, including when the policy peer checks the sender.
func TestSiteLossDeregisterStop(t *testing.T) {
	requireLossNamespace(t)
	for _, kind := range []string{"rx", "n5"} {
		t.Run(kind, func(t *testing.T) {
			g := newLossGround(t)
			policy := g.policy(t, kind)
			policy.strict = true
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: true, Policy: kind, Dual: true}
			holder := g.add(t, "edge-a", 200, role)
			role.Site = "b"
			spare := g.add(t, "edge-b", 100, role)
			g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, groundEdgeVIP6), g.phone(t, 2, groundEdgeVIP)
			g.protect(t, alice)
			g.protect(t, bob)
			lossCheck(t, bob.Register(ctx, 600))
			eventuallyApp(t, "the remaining phone's original grant", func() bool { return policy.signalling() == 1 })
			var kept string
			policy.mu.Lock()
			for id := range policy.open {
				kept = id
			}
			policy.mu.Unlock()
			lossCheck(t, alice.Register(ctx, 600))
			eventuallyApp(t, "both protected phones and grants", func() bool {
				return holder.look(t).Protected == 2 && spare.look(t).Kept == 2 && policy.signalling() == 2
			})
			if got := groundTry(t, ctx, alice, bob); got != "200 OK" {
				t.Fatalf("call got %s", got)
			}
			eventuallyApp(t, "voice grants released", func() bool { return len(policy.voice()) == 0 })
			lossCheck(t, alice.Register(ctx, 0))
			at := time.Now()
			holder.killed = true
			holder.stop()
			elapsed := time.Since(at)
			if elapsed >= 5*time.Second {
				t.Errorf("stop took %v, outside grace window", elapsed)
			}
			policy.mu.Lock()
			_, ok := policy.open[kept]
			count, unknown := len(policy.open), len(policy.unknown)
			policy.mu.Unlock()
			t.Logf("DEREGISTER %s stop=%v originalKept=%v open=%d unexpected=%d", kind, elapsed, ok, count, unknown)
			if !ok || count != 1 || unknown != 0 {
				t.Error("the other phone alone should retain its original grant")
			}
			eventuallyApp(t, "one protected phone on the new holder", func() bool {
				st := spare.look(t)
				return st.Holds && st.Holds6 && st.Phones == 1 && st.Protected == 1
			})
		})
	}
}
