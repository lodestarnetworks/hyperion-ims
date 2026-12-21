package media

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ebpf"
)

// Exercise the real relay in two pools, including a packet arriving before
// the answer, a packet from another source, and teardown between scrapes.
func TestRelayTraffic(t *testing.T) {
	addr := netip.MustParseAddr("127.0.0.1")
	r := relay(t, Interface{Bind: addr}, Interface{Name: "private-name", Bind: addr, PortMin: 22000, PortMax: 22099})
	caller, callee, other := newParty(t, "127.0.0.1", 1), newParty(t, "127.0.0.1", 2), newParty(t, "127.0.0.1", 3)
	d := SDP{Key: "private-key", CallerIface: "private-name", FromCaller: true, Body: caller.sdp("sendrecv")}
	offer, err := r.Offer(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	toCaller := target(t, offer)
	toCallee := netip.AddrPortFrom(addr, uint16(r.sessions[d.Key].streams[0].a[0].port))
	wait := func(ready func([]PoolTraffic) bool) {
		t.Helper()
		end := time.Now().Add(time.Second)
		for !ready(r.Traffic()) {
			if time.Now().After(end) {
				t.Fatalf("counters did not settle: %+v", r.Traffic())
			}
			time.Sleep(time.Millisecond)
		}
	}
	caller.send(toCallee, false)
	wait(func(p []PoolTraffic) bool { return p[0].NoPeerDrops == 1 })
	d.Body, d.FromCaller = callee.sdp("sendrecv"), false
	if _, err := r.Answer(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	other.send(toCallee, false)
	wait(func(p []PoolTraffic) bool { return p[1].SourceDrops == 1 })
	exchange(t, caller, callee, toCallee, toCaller, 10)
	wait(func(p []PoolTraffic) bool { return p[0].RTPBytesOut == 1720 && p[1].RTPBytesOut == 1720 })
	if _, err := r.Delete(t.Context(), d.Key); err != nil {
		t.Fatal(err)
	}
	got := r.Traffic()
	want := []PoolTraffic{
		{Pool: "default", RTPPacketsIn: 10, RTPBytesIn: 1720, RTPPacketsOut: 10, RTPBytesOut: 1720, JitterSamples: 9, NoPeerDrops: 1},
		{Pool: "dedicated_1", RTPPacketsIn: 11, RTPBytesIn: 1892, RTPPacketsOut: 10, RTPBytesOut: 1720, JitterSamples: 10, SequenceGaps: 1, SourceDrops: 1},
	}
	for i := range got {
		got[i].JitterMicros = 0 // depends on scheduling
	}
	if !slices.Equal(got, want) {
		t.Fatalf("traffic after teardown: %+v", got)
	}
}

func TestRelayTrafficQuality(t *testing.T) {
	var s rtpStats
	var c trafficShard
	pkt := make([]byte, 12)
	sample := func(seq uint16, ts, ssrc uint32, at time.Duration) {
		binary.BigEndian.PutUint16(pkt[2:], seq)
		binary.BigEndian.PutUint32(pkt[4:], ts)
		binary.BigEndian.PutUint32(pkt[8:], ssrc)
		s.observe(pkt, at, func(uint8) int { return 8000 }, &c)
	}
	// A 20 ms step crosses the RTP timestamp and sequence wrap.
	sample(65535, ^uint32(0)-79, 1, 0)
	sample(0, 80, 1, 20*time.Millisecond)
	if s.snapshot().JitterMs != 0 || c.jitterSamples.Load() != 1 || c.sequenceGaps.Load() != 0 {
		t.Fatal("wrap caused spurious loss or jitter")
	}
	sample(2, 400, 1, 76*time.Millisecond)
	if s.snapshot().JitterMs != 1 || c.jitterMicros.Load() != 1000 || c.sequenceGaps.Load() != 1 {
		t.Fatalf("jitter or loss: %+v", s.snapshot())
	}
	sample(1, 240, 1, 80*time.Millisecond)
	if s.snapshot().Lost != 0 || c.lossCorrections.Load() != 1 {
		t.Fatal("late packet not accounted for")
	}
	// Kernel-handled media and SSRC changes must not create fictitious gaps.
	s.offloaded.Store(true)
	sample(500, 4000, 1, time.Second)
	sample(700, 7000, 2, 2*time.Second)
	if c.jitterSamples.Load() != 3 || c.sequenceGaps.Load() != 1 || s.snapshot().JitterMs != 0 {
		t.Fatal("clock state leaked across a discontinuity")
	}
}

func TestConcurrentPoolTraffic(t *testing.T) {
	r := capacityRelay(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 10000 {
				s := &r.pools[1].traffic[(j+i)%32]
				s.packetsIn.Add(1)
				s.bytesIn.Add(172)
			}
		})
	}
	var last uint64
	for range 200 {
		p := r.Traffic()
		if p[1].RTPPacketsIn < last {
			t.Fatal("counter decreased")
		}
		last = p[1].RTPPacketsIn
		p[1].RTPPacketsIn = 0
	}
	wg.Wait()
	want := []PoolTraffic{{Pool: "default"}, {Pool: "dedicated_1", RTPPacketsIn: 80000, RTPBytesIn: 80000 * 172}, {Pool: "dedicated_2"}}
	if got := r.Traffic(); !slices.Equal(got, want) {
		t.Fatalf("traffic: %+v", got)
	}
}

func TestIdleActiveAndHeld(t *testing.T) {
	r := capacityRelay(t)
	now := time.Now()
	for _, key := range []string{"silent", "held", "moving", "active", "ringing"} {
		s := &session{relay: r, key: key, created: now.Add(-time.Hour), held: key == "held"}
		s.standby.Store(key == "moving")
		st := &stream{sess: s}
		if key == "active" {
			st.fromB.last.Store(now.UnixNano())
		}
		s.streams = []*stream{st}
		r.sessions[key] = s
	}
	quiet := r.Idle(now, func(key string) time.Time {
		// Reading call state must not hold the allocator or a media session.
		r.Capacity()
		if key == "ringing" {
			return now
		}
		if key != "silent" {
			t.Errorf("unnecessary call lookup for %q", key)
		}
		return time.Time{}
	})
	if len(quiet) != 1 || quiet[0].Key != "silent" || quiet[0].Held {
		t.Fatalf("unexpected quiet calls: %+v", quiet)
	}
}

func BenchmarkRelayTraffic(b *testing.B) {
	r := capacityRelay(b)
	b.ReportAllocs()
	for b.Loop() {
		if len(r.Traffic()) != 3 {
			b.Fatal("missing pools")
		}
	}
}

// TestKernelPoolAccounting supplies the same snapshots as a kernel poll,
// without requiring privileged eBPF attachment. A linked second anchoring
// is another CDR observation of the same physical datagrams.
func TestKernelPoolAccounting(t *testing.T) {
	r := capacityRelay(t)
	st := stream{}
	st.a[0] = &leg{traffic: &r.pools[1].traffic[0]}
	var extra rtpStats
	e := kentry{key: ebpf.Key{Dst: netip.MustParseAddrPort("127.0.0.1:9000")}, extra: []*rtpStats{&extra}}
	for _, poll := range []ebpf.Counters{{Packets: 5, Bytes: 1000}, {Packets: 5, Bytes: 1000}, {Packets: 7, Bytes: 1000}, {Packets: 7, Bytes: 1400}} {
		st.accountKernel(&e, poll, 100)
	}
	rtcp := kentry{key: ebpf.Key{Dst: netip.MustParseAddrPort("127.0.0.1:9001")}}
	st.accountKernel(&rtcp, ebpf.Counters{Packets: 1, Bytes: 64}, 101)
	for _, d := range []*rtpStats{&st.fromA, &extra} {
		if d.packets.Load() != 7 || d.bytes.Load() != 1400 || !d.offloaded.Load() {
			t.Fatalf("unexpected RTP stats: %+v", d.snapshot())
		}
	}
	if extra.last.Load() != 100 || st.fromA.last.Load() != 101 {
		t.Fatal("RTCP did not update last-seen time")
	}
	want := PoolTraffic{Pool: "dedicated_1", KernelPackets: 8, KernelBytes: 1464}
	if got := r.Traffic()[1]; got != want {
		t.Fatalf("kernel counters: %+v", got)
	}
}
