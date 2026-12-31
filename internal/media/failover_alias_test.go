package media

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// The default and named legs share an IP but take their ports from
// different ranges. A standby must reserve one pair in each pool.
func TestFailoverSharedBindPools(t *testing.T) {
	vip := netip.MustParseAddr("127.0.0.1")
	failover.SetFloating([]netip.Addr{vip})
	defer failover.SetFloating(nil)
	makeRelay := func(ip netip.Addr) *Relay {
		return relay(t, Interface{Bind: ip}, Interface{Name: "access", Bind: ip, PortMin: 22000, PortMax: 22099})
	}
	primary := makeRelay(vip)
	backup := makeRelay(netip.MustParseAddr("127.0.0.2"))
	a, b := newParty(t, "127.0.0.1", 1), newParty(t, "127.0.0.1", 2)
	d := SDP{Key: "shared-bind", CallerIface: "access", FromCaller: true, Body: a.sdp("sendrecv")}
	if _, err := primary.Offer(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	d.FromCaller, d.Body = false, b.sdp("sendrecv")
	if _, err := primary.Answer(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	snap, ok := primary.Snapshot(d.Key)
	if !ok {
		t.Fatal("no floating session")
	}
	if snap.IfA != "access" || snap.IfB != "" {
		t.Errorf("snapshot changed interfaces to %q and %q", snap.IfA, snap.IfB)
	}
	if err := backup.Restore(snap); err != nil {
		t.Fatal(err)
	}
	checkPools := func(used int) {
		t.Helper()
		_, _, _, pools := backup.Capacity()
		if len(pools) != 2 {
			t.Fatalf("expected two pools, got %v", pools)
		}
		for _, p := range pools {
			if p.All-p.Free != used {
				t.Errorf("pool %s reserved %d pairs, want %d", p.Pool, p.All-p.Free, used)
			}
		}
	}
	checkPools(1)
	backup.Activate(vip)
	again, ok := backup.Snapshot(d.Key)
	if !ok || again.IfA != "access" || again.IfB != "" || len(again.Streams) != 1 || again.Streams[0].Ports != snap.Streams[0].Ports {
		t.Fatal("promotion changed the interfaces or RTP ports")
	}
	if _, err := backup.Delete(t.Context(), d.Key); err != nil {
		t.Fatal(err)
	}
	checkPools(0)
}
