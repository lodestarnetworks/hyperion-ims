package scscf

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
)

// The installation succeeded, but its callback can arrive after an end
// and a replacement, or after this node has yielded the original.
func TestCarrierSlotAfterInstall(t *testing.T) {
	for _, mode := range []string{"current", "ended", "replaced", "yielded"} {
		t.Run(mode, func(t *testing.T) {
			s := newHopSCSCF(t)
			st := s.Routing().Trunk("a")
			now := time.Now().UTC()
			key := calls.Key("scscf", "reused@test", "exit")
			leg := SharedLeg{
				Call:  calls.Call{Key: key, CallID: "reused@test", Leg: "exit", Function: "scscf", Trunk: "a", State: "answered", Created: now.Add(-time.Second), Answered: now, FromTag: "caller", ToTag: "peer", Adopted: true},
				Trunk: &TrunkLeg{Trunk: "a", RequireRelay: true},
			}
			var current *calls.Call
			accepted := s.AdoptCarrier(leg, func(c *calls.Call) bool {
				current = s.Calls.Start(c)
				if current != c {
					t.Fatal("installation failed")
				}
				switch mode {
				case "ended", "replaced":
					s.Calls.EndOwned(key, c, 200, "", "callee")
					if mode == "replaced" {
						next := leg.Call
						next.Trunk = "b"
						next.ToTag = "new"
						next.Created = now
						next.Answered = now.Add(time.Second)
						current = s.Calls.Start(&next)
					}
				case "yielded":
					if !s.Calls.Yield(key, c, "another") {
						t.Fatal("yield failed")
					}
				}
				return true
			})
			if !accepted {
				t.Fatal("install was not acknowledged")
			}
			want := int64(0)
			if mode == "current" {
				want = 1
			}
			if n := st.Active.Load(); n != want {
				t.Errorf("trunk a has %d active slots, want %d", n, want)
			}
			if mode != "ended" {
				s.Calls.EndOwned(key, current, 200, "", "callee")
			}
			if st.Active.Load() != 0 {
				t.Fatal("slot remained after hangup")
			}
		})
	}
}
