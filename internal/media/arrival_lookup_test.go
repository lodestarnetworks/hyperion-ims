package media

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestClockRateChangesWithMapping(t *testing.T) {
	var r rtpStats
	a := &map[uint8]int{96: 16000, 97: 48000}
	b := &map[uint8]int{96: 90000}
	for _, tc := range []struct {
		rates *map[uint8]int
		pt    uint8
		want  int
	}{
		{nil, 96, 8000}, {a, 96, 16000}, {a, 96, 16000}, {a, 97, 48000}, {a, 96, 16000},
		{b, 96, 90000}, {b, 97, 8000}, {b, 97, 8000}, {nil, 97, 8000}, {a, 97, 48000},
	} {
		if got := r.clockRate(tc.rates, tc.pt); got != tc.want {
			t.Fatalf("got rate %d, want %d", got, tc.want)
		}
	}
	// The first sample with the new rate starts a fresh jitter history.
	st := &stream{audio: true}
	st.clock.Store(a)
	p := []byte{128, 96, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	var totals trafficShard
	r.observeArrival(p, 0, st, &totals)
	p[3]++
	r.observeArrival(p, 20*time.Millisecond, st, &totals)
	if r.snapshot().JitterMs == 0 {
		t.Fatal("first clock was not used")
	}
	st.clock.Store(b)
	p[3]++
	r.observeArrival(p, 40*time.Millisecond, st, &totals)
	if r.snapshot().JitterMs != 0 || r.clock != 90000 || totals.jitterSamples.Load() != 1 {
		t.Fatal("old clock outlived its map")
	}
}

func TestLegLookupIndependentOfPoolAndAddress(t *testing.T) {
	bind := netip.MustParseAddr("192.0.2.20")
	r, err := NewRelay([]Interface{{Bind: bind}}, 20000, 20100, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a := netip.AddrPortFrom(bind, 65000)
	first := legRef{st: &stream{}, side: 1}
	r.indexLeg(a, first)
	if x, ok := r.legAt(a); !ok || x != first {
		t.Fatal("missing borrowed port")
	}
	other := netip.MustParseAddrPort("[2001:db8::9]:65000")
	if _, ok := r.legAt(other); ok {
		t.Fatal("matched wrong address family")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			at := netip.AddrPortFrom(other.Addr(), other.Port()+uint16(i))
			for j := 0; j < 50; j++ {
				next := legRef{st: &stream{}, side: j % 2}
				r.indexLeg(at, next)
				if x, ok := r.legAt(at); !ok || x != next {
					t.Error("missed a new leg on another address")
					return
				}
				r.legs.Delete(at)
				if _, ok := r.legAt(at); ok {
					t.Error("cached a removed leg")
					return
				}
			}
		})
	}
	wg.Wait()
	if x, ok := r.legAt(a); !ok || x != first {
		t.Fatal("original port changed")
	}
}
