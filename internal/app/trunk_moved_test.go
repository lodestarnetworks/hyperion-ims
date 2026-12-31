package app

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestTrunkMovedToFloatingAddress: a trunk that registers is on an address of
// the core's own, and the operator has it use the listener on the floating
// address instead, in the running service. The registration of the old address
// is withdrawn. The core that holds the floating address registers from there,
// and another one does not.
func TestTrunkMovedToFloatingAddress(t *testing.T) {
	for _, held := range []bool{true, false} {
		t.Run(map[bool]string{true: "the address is here", false: "another core holds it"}[held], func(t *testing.T) {
			saved := floatActions
			none := func(failover.Address) error { return nil }
			floatActions.acquire, floatActions.release, floatActions.refresh, floatActions.renew = none, none, none, none
			floatActions.present = func(failover.Address) (bool, error) { return false, nil }
			floatActions.usable = func(failover.Address) bool { return true }
			floatActions.watch = func(stop <-chan struct{}, _ func(netip.Addr)) error { <-stop; return nil }
			defer func() { floatActions = saved; failover.SetFloating(nil) }()
			hss := &fakeHSS{}
			hss.start(t)
			carrier, got := dialogPeer(t, "127.0.0.72:0", "carrier")
			vip := netip.MustParseAddr("127.0.0.9")
			a := clusterNode(t, hss, "tm-1", "leeds", "core", 24671, nil, func(c *config.Config) {
				c.Listeners = append(c.Listeners, config.Listener{Name: "vip", Proto: "udp", Address: "127.0.0.9:24679"})
				c.SCSCF.Listeners = append(c.SCSCF.Listeners, "vip")
				c.Cluster.Floating = []config.FloatingAddress{{Address: "127.0.0.9/8", Interface: "lo", Priority: 100}}
				c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.Local().String(), Transport: "udp",
					Listener: "s", Username: "hyperion", Password: "x", Register: true, RegExpires: 600}}
			})
			next := func(wait time.Duration) string { // where the next REGISTER comes from, and what it asks
				m := nextRequest(got, sip.MethodRegister, wait)
				if m == nil {
					return "none"
				}
				return m.Recv.Src.Addr().String() + " expires " + m.Get(sip.HdrExpires)
			}
			eventuallyApp(t, "the address held", func() bool { return a.float.holds(vip) })
			own := a.S.Node.DefaultListener().LocalAddr().Addr().String()
			if first := next(5 * time.Second); first != own+" expires 600" {
				t.Fatalf("registers with %s", first)
			}
			if !held { // it is given up, and another core has it from now on
				a.stopFailover()
			}
			cfg := *a.Env.Cfg()
			cfg.Routing.Trunks = slices.Clone(cfg.Routing.Trunks)
			cfg.Routing.Trunks[0].Listener = "vip"
			if _, err := a.Apply(&cfg); err != nil {
				t.Fatal(err)
			}
			seen := []string{next(5 * time.Second), next(2500 * time.Millisecond)}
			slices.Sort(seen)
			want := []string{own + " expires 0", vip.String() + " expires 600"}
			if !held {
				want[1] = "none"
			}
			slices.Sort(want)
			if !slices.Equal(seen, want) {
				t.Errorf("after the change: %q, want %q", seen, want)
			}
		})
	}
}
