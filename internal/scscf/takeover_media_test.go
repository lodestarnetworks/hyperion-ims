package scscf

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// Keep a real relay generation live under the same key and Call-ID.
// A late takeover must not give a replacement permission to delete it.
func TestTakeoverRelayOwner(t *testing.T) {
	vip := netip.MustParseAddr("127.83.72.2")
	defer failover.SetFloating(failover.Floating())
	failover.SetFloating([]netip.Addr{vip})
	for _, mode := range []string{"current", "replaced", "yielded"} {
		t.Run(mode, func(t *testing.T) {
			s, o, leg := remoteEndingFixture(t)
			cfg := config.Default()
			cfg.SCSCF.Charging = s.Cfg().SCSCF.Charging
			cfg.Routing.Trunks = []config.Trunk{{ID: "old", Enabled: true, Address: "198.51.100.10:5060"}}
			s.SetConfig(cfg)
			leg.Trunk = &TrunkLeg{Trunk: "old", RequireRelay: true}
			leg.Call.Media, leg.Call.Trunk = "builtin", "old"
			c := leg.Call
			r, err := media.NewRelay([]media.Interface{{Bind: vip}}, 43400, 43499, time.Minute, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			s.SetAnchors(map[string]media.Anchor{"builtin": r})
			if _, err := r.Offer(t.Context(), media.SDP{Key: c.Key, CallID: c.CallID, FromCaller: true, Body: []byte(relayOffer)}); err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = r.Delete(t.Context(), c.Key) }()
			original, ok := r.ActiveToken(c.Key)
			if !ok || original.Addr != vip {
				t.Fatal("no floating relay")
			}
			var live *calls.Call
			if !s.AdoptCarrier(leg, func(owner *calls.Call) bool {
				live = owner
				if !s.Calls.Adopt(owner) {
					t.Fatal("install failed")
				}
				switch mode {
				case "replaced":
					s.Calls.EndOwned(c.Key, owner, 200, "", "callee")
					next := c
					next.Created = c.Created.Add(time.Second)
					next.Answered = c.Answered.Add(time.Second)
					next.ToTag, next.Trunk = "new", "another"
					next.Charged = false
					live = s.Calls.Start(&next)
				case "yielded":
					if !s.Calls.Yield(c.Key, owner, "another") {
						t.Fatal("yield failed")
					}
				}
				return true
			}) {
				t.Fatal("install denied")
			}
			attached := s.MediaLegOf(c.Key) != nil
			if attached != (mode == "current") {
				t.Errorf("wrong relay attachment: %v", attached)
			}
			if (s.Calls.Value(c.Key, "ro") != nil) != (mode == "current") {
				t.Error("incorrect credit owner")
			}
			if _, ok := s.Calls.EndOwned(c.Key, live, 200, "", "caller"); !ok {
				t.Fatal("missing live leg")
			}
			current, exists := r.ActiveToken(c.Key)
			if mode == "current" {
				if exists {
					t.Error("genuine owner did not clean up relay")
				}
			} else if !exists || current != original {
				t.Error("unrelated cleanup removed or changed original relay")
			}
			reports := len(o.seen())
			if mode == "yielded" && reports != 0 || mode != "yielded" && reports != 1 {
				t.Errorf("wrong credit closure count %d", reports)
			}
		})
	}
}

func TestTakeoverSlotOnce(t *testing.T) {
	s := newHopSCSCF(t)
	now := time.Now().UTC()
	key := calls.Key("scscf", "same@test", "exit")
	leg := SharedLeg{Call: calls.Call{Key: key, CallID: "same@test", Function: "scscf", Leg: "exit", FromTag: "from", ToTag: "to", Created: now.Add(-time.Second), Answered: now, State: "answered", Trunk: "a", Adopted: true}, Trunk: &TrunkLeg{Trunk: "a"}}
	live := s.CarryOn(leg, false)
	state := s.Routing().Trunk("a")
	for i := 0; i < 3; i++ {
		if !s.Calls.Yield(key, live, "another") || !s.Inherit(leg) {
			t.Fatal("repeated takeover failed")
		}
		if n := state.Active.Load(); n != 1 {
			t.Errorf("one carrier call holds %d slots", n)
		}
	}
	s.Calls.EndOwned(key, live, 200, "", "caller")
	if state.Active.Load() != 0 {
		t.Fatal("carrier slot not released")
	}
}
