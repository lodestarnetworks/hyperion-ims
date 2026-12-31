package media

import (
	"net/netip"
	"testing"
	"time"
)

// Benchmark the lookups in a local two-anchor call without UDP system
// calls. These figures describe this code only, not end-to-end capacity.
func BenchmarkRelayPacketLookups(b *testing.B) {
	bind := netip.MustParseAddr("192.0.2.4")
	r, err := NewRelay([]Interface{{Bind: bind}}, 20000, 59999, time.Minute, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	for i := 20000; i < 36000; i++ {
		r.legs.Store(netip.AddrPortFrom(bind, uint16(i)), legRef{})
	}
	mid := netip.AddrPortFrom(bind, 29000)
	caller := netip.MustParseAddrPort("192.0.2.20:30200")
	callee := netip.MustParseAddrPort("192.0.2.21:31000")
	b.Run("local", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, a := r.legAt(mid)
			_, x := r.legAt(caller)
			_, y := r.legAt(callee)
			if !a || x || y {
				b.Fatal("unexpected anchoring")
			}
		}
	})
	b.Run("timing", func(b *testing.B) {
		var stats rtpStats
		var shard trafficShard
		st := &stream{audio: true}
		st.clock.Store(&map[uint8]int{0: 8000, 8: 8000, 96: 16000, 98: 48000})
		var at time.Duration
		pkt := []byte{128, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		b.ReportAllocs()
		for b.Loop() {
			pkt[3]++
			at += 20 * time.Millisecond
			stats.observeArrival(pkt, at, st, &shard)
		}
	})
}
