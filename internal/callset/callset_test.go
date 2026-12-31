package callset

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"
)

const tick = int64(usualFrame)

// hears feeds a receiver the frames given, each a millisecond after it was sent
// and late by what lateness says.
func hears(r *receiver, m *marks, frames []uint64, lateness func(n uint64) int64) {
	for _, n := range frames {
		sent := int64(n) * tick
		r.note(n, sent, m.part(sent), sent+int64(time.Millisecond)+lateness(n), m)
	}
}

func span(from, to uint64) (out []uint64) {
	for n := from; n < to; n++ {
		out = append(out, n)
	}
	return out
}

func onTime(uint64) int64 { return 0 }

// A server is killed under a call at the 100th frame: five frames are lost, and
// the audio comes back.
func TestReceiverCountsByPart(t *testing.T) {
	var m marks
	var r receiver
	m.add("killed", 100*tick)
	hears(&r, &m, append(span(0, 100), span(105, 200)...), onTime)
	if len(r.parts) != 2 || r.parts[0].received != 100 || r.parts[1].received != 95 {
		t.Fatalf("parts %+v", r.parts)
	}
	if r.parts[0].gap != tick || r.parts[1].gap != 6*tick {
		t.Errorf("gaps %v and %v", time.Duration(r.parts[0].gap), time.Duration(r.parts[1].gap))
	}
	// It ends without another word half a second later.
	r.silence(199*tick+int64(time.Millisecond)+int64(500*time.Millisecond), &m)
	if r.parts[1].gap != int64(500*time.Millisecond) {
		t.Errorf("silent at the end for %v", time.Duration(r.parts[1].gap))
	}
}

func TestReceiverLateAndTwice(t *testing.T) {
	var m marks
	for _, tc := range []struct {
		name            string
		frames          []uint64
		received, twice uint64
	}{
		{"in order", span(0, 10), 10, 0},
		{"the first ones lost", span(700, 710), 10, 0},
		{"two change places", []uint64{0, 2, 1, 3}, 4, 0},
		{"one comes twice", []uint64{0, 1, 1, 2}, 3, 1},
		{"one comes twice, the second time late", []uint64{0, 1, 2, 3, 1}, 4, 1},
		{"one comes after more than the window", append(slices.Concat([]uint64{0}, span(2, window+5)), 1), window + 4, 1},
		{"a long hole, and what is left of the window counts anew", slices.Concat(span(0, 10), span(5*window, 5*window+10), []uint64{5*window + 3}), 20, 1},
		{"beyond the sequence numbers of RTP", slices.Concat(span(65530, 65545), []uint64{65531}), 15, 1},
	} {
		var r receiver
		hears(&r, &m, tc.frames, onTime)
		if p := r.part(0); p.received != tc.received || p.twice != tc.twice {
			t.Errorf("%s: %d received, %d twice, want %d and %d", tc.name, p.received, p.twice, tc.received, tc.twice)
		}
	}
}

func TestUniqueReordering(t *testing.T) {
	var m marks
	var r receiver
	m.add("loss", 2*tick)
	// An old packet arrives after a fresh one. Count it where it was
	// sent, once. Two copies of already received packets come late too.
	for i, n := range []uint64{0, 2, 1, 1, 4, 3, 2} {
		sent := int64(n) * tick
		r.note(n, sent, m.part(sent), int64(i+2)*tick, &m)
	}
	for i, want := range []uint64{2, 3} {
		p := r.parts[i]
		if p.received != want || p.reordered != 1 || p.twice != 1 {
			t.Errorf("part %d: %+v", i, p)
		}
	}
}

func TestTransitDeadlineBoundaries(t *testing.T) {
	var r receiver
	var m marks
	// The two packets in each pair share the same millisecond histogram
	// bin. Only the one a nanosecond later exceeds the threshold.
	for i, threshold := range []int64{40, 60, 100, 150} {
		for offset := range int64(2) {
			n := int64(2*i) + offset
			sent := n * tick
			r.note(uint64(n), sent, 0, sent+threshold*int64(time.Millisecond)+offset, &m)
		}
		if r.transit[threshold] != 2 {
			t.Errorf("histogram changed at %d ms", threshold)
		}
	}
	want := LateByTransit{Over40MS: 7, Over60MS: 5, Over100MS: 3, Over150MS: 1}
	if got := r.parts[0].late; got != want {
		t.Fatalf("late packets %+v, want %+v", got, want)
	}
}

func TestTransitDeadlineByPart(t *testing.T) {
	const ms = int64(time.Millisecond)
	r := Run{o: Options{Raw: true}}
	r.marks.add("loss", 40*ms)
	f := &flow{tx: []txPart{{due: 3, sent: 2}, {due: 3, sent: 2}}}
	back := &flow{tx: []txPart{{due: 1, sent: 1}, {due: 1, sent: 1}}}
	r.calls = []*call{{flows: [2]*flow{f, back}}}
	// Frame 0 arrives after frame 3, across the mark. Its late copy
	// adds nothing to any threshold. Neither do the lost or unsent frames.
	f.rx.note(1, 20*ms, 0, 30*ms, &r.marks)
	f.rx.note(3, 60*ms, 1, 126*ms, &r.marks)
	f.rx.note(0, 0, 0, 155*ms, &r.marks)
	f.rx.note(0, 0, 0, 300*ms, &r.marks)
	back.rx.note(0, 0, 0, 40*ms, &r.marks)
	back.rx.note(1, 40*ms, 1, 80*ms, &r.marks)
	report := r.report()
	check := func(p Part, want LateByTransit) {
		t.Helper()
		if p.LateByTransit == nil || *p.LateByTransit != want {
			t.Errorf("%s late packets %+v, want %+v", p.From, p.LateByTransit, want)
		}
	}
	if w := report.Whole; w.Heard != 5 || w.Reordered != 1 || w.Twice != 1 || w.Missed != 2 || w.Lost != 1 {
		t.Fatalf("packet accounting changed: %+v", w)
	}
	check(report.Parts[0], LateByTransit{1, 1, 1, 1})
	check(report.Parts[1], LateByTransit{1, 1, 0, 0})
	check(report.Whole, LateByTransit{2, 2, 1, 1})

	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var other Report
	if err := json.Unmarshal(wire, &other); err != nil {
		t.Fatal(err)
	}
	joined, err := Join(report, other)
	if err != nil {
		t.Fatal(err)
	}
	check(joined.Parts[0], LateByTransit{2, 2, 2, 2})
	check(joined.Parts[1], LateByTransit{2, 2, 0, 0})
	check(joined.Whole, LateByTransit{4, 4, 2, 2})
	// An unavailable measurement differs from a measured zero.
	other.Parts[1].LateByTransit = nil
	joined, err = Join(other, report)
	if err != nil {
		t.Fatal(err)
	}
	check(joined.Parts[0], LateByTransit{2, 2, 2, 2})
	if joined.Parts[1].LateByTransit != nil || joined.Whole.LateByTransit != nil || joined.Whole.Heard != 10 {
		t.Fatalf("join with missing transit measurements: %+v", joined)
	}
	check(markedCall(false, 12*time.Millisecond).Whole, LateByTransit{})
}

// One answered call, with old audio in flight at the mark. The first
// direction's earliest arrival after the mark was sent before it. Of the
// fresh packets, the one sent second arrives first.
func markedCall(raw bool, otherDelay time.Duration) Report {
	r := Run{o: Options{Raw: raw}}
	const at = int64(100*time.Millisecond + 456*time.Microsecond)
	const ms = int64(time.Millisecond)
	r.marks.add("loss", at)
	r.marks.add("return", at+100*ms)
	c := &call{}
	r.calls = []*call{c}
	for i := range c.flows {
		f := &flow{}
		c.flows[i] = f
		note := func(n uint64, sent, heard int64) {
			part := r.marks.part(at + sent)
			tx := f.sending(part)
			tx.due++
			tx.sent++
			f.rx.note(n, at+sent, part, at+heard, &r.marks)
		}
		note(0, -40*ms, -36*ms)
		if i == 0 {
			note(1, -19*ms, 4*ms)
			note(3, 21*ms, 27*ms)
			note(2, ms, 31*ms)
		} else {
			note(1, 0, int64(otherDelay))
		}
		note(4, 120*ms, 131*ms)
	}
	return r.report()
}

func TestMarkedFreshAudio(t *testing.T) {
	r := markedCall(true, 12*time.Millisecond)
	p := r.Parts[1]
	if r.Whole.FirstFresh != nil || r.Parts[0].FirstFresh != nil || r.Whole.Reordered != 1 || p.Reordered != 1 {
		t.Fatalf("unexpected measurements: %+v", r)
	}
	if p.FreshDirections != 2 || !slices.Equal(p.FreshSamples, []float64{27, 12}) ||
		p.FirstFresh == nil || p.FirstFresh.P50 != 12 || p.FirstFresh.Max != 27 {
		t.Fatalf("fresh audio: %+v", p)
	}
	compact := markedCall(false, 0)
	p = compact.Parts[1]
	if p.FirstFresh == nil || p.FirstFresh.P50 != 0 || p.FreshDirections != 2 || p.FreshSamples != nil {
		t.Fatalf("compact report or arrival exactly at a mark: %+v", p)
	}
	// Arriving exactly at the next mark is too late for the earlier
	// measurement and was sent too early for the next one.
	late := markedCall(true, 100*time.Millisecond)
	if p := late.Parts[1]; p.FreshDirections != 1 || p.FirstFresh != nil || p.FreshSamples != nil || p.Heard != 3 {
		t.Errorf("partial coverage: %+v", p)
	}
	if p := late.Parts[2]; p.FreshDirections != 2 || p.FirstFresh == nil || p.FirstFresh.P50 != 31 {
		t.Errorf("return: %+v", p)
	}
}

func TestJoinFreshAudio(t *testing.T) {
	a := markedCall(true, 12*time.Millisecond)
	b := markedCall(true, 76*time.Millisecond)
	wire, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var other Report
	if err := json.Unmarshal(wire, &other); err != nil {
		t.Fatal(err)
	}
	joined, err := Join(a, other)
	if err != nil {
		t.Fatal(err)
	}
	p := joined.Parts[1]
	if joined.Whole.Reordered != 2 || p.Reordered != 2 || p.FreshDirections != 4 ||
		p.FirstFresh == nil || p.FirstFresh.P50 != 27 || p.FirstFresh.Max != 76 {
		t.Fatalf("joined: %+v", joined)
	}
	// Missing raw timing, then an older input with no new fields.
	other.Parts[1].FreshSamples = nil
	for _, observed := range []int{2, 0} {
		other.Parts[1].FreshDirections = observed
		if observed == 0 {
			other.Parts[1].FirstFresh = nil
		}
		joined, err := Join(a, other)
		if err != nil {
			t.Fatal(err)
		}
		if p := joined.Parts[1]; p.FreshDirections != 2+observed || p.FirstFresh != nil || p.FreshSamples != nil {
			t.Errorf("incomplete input: %+v", p)
		}
		if joined.Parts[2].FirstFresh == nil {
			t.Error("lost timing of a complete part")
		}
	}
}

func TestFlowPartReservation(t *testing.T) {
	r := Start(t.Context(), []Pair{{From: &Phone{}, To: &Phone{}}}, Options{})
	a, b := r.calls[0].flows[0], r.calls[0].flows[1]
	for _, f := range r.calls[0].flows {
		if len(f.tx) != 0 || len(f.rx.parts) != 0 || cap(f.tx) < 4 || cap(f.rx.parts) < 4 {
			t.Fatal("expected room for four parts without reporting any yet")
		}
	}
	a.sending(3).sent++
	a.rx.part(3).received++
	if b.sending(3).sent != 0 || b.rx.part(3).received != 0 {
		t.Fatal("directions shared their counters")
	}
	a.sending(5).sent++
	a.rx.part(5).received++
	for i, want := range []uint64{0, 0, 0, 1, 0, 1} {
		if a.tx[i].sent != want || a.rx.parts[i].received != want {
			t.Fatalf("wrong counts after growing past the reservation at part %d", i)
		}
	}
}

// Check every starting byte against the original per-byte formula, independently
// of the reader and writer sharing a ramp. The low two ID bytes XOR to 255.
func TestAudioPattern(t *testing.T) {
	relay := netip.MustParseAddrPort("192.0.2.1:32000")
	for _, packet := range []time.Duration{usualFrame, 100 * time.Millisecond} {
		f := &flow{id: 0x123455aa, size: frameSize(packet), source: relay}
		b := make([]byte, rtpHeader+f.size)
		audio := b[rtpHeader+20:]
		for low := range 256 {
			n := 0x100010000 + uint64(low)
			f.write(b, n, 12345, 3)
			x := byte(f.id) ^ byte(f.id>>8) ^ byte(n)
			for i, got := range audio {
				if want := x + byte(i); got != want {
					t.Fatalf("%v frame %d byte %d: got %d, want %d", packet, n, i, got, want)
				}
			}
			if got, sent, part, ok := f.read(b, relay); !ok || got != n || sent != 12345 || part != 3 {
				t.Fatalf("%v frame %d did not round trip", packet, n)
			}
			if x == 255 {
				for i := range audio {
					audio[i] ^= 1
					if _, _, _, ok := f.read(b, relay); ok {
						t.Fatalf("%v accepted corruption at audio byte %d", packet, i)
					}
					audio[i] ^= 1
				}
			}
		}
	}
}

// Only a packet of this call, from the relay it was told, as it was sent, counts.
func TestPacketIsWhatWasSent(t *testing.T) {
	for _, packet := range []time.Duration{usualFrame, maxFrame} {
		relay := netip.MustParseAddrPort("192.0.2.1:32000")
		f, other := &flow{id: 77, size: frameSize(packet), source: relay}, &flow{id: 78, size: frameSize(packet), source: relay}
		b := make([]byte, rtpHeader+frameSize(packet))
		f.write(b, 70000, 12345, 3)
		if n, sent, part, ok := f.read(b, relay); !ok || n != 70000 || sent != 12345 || part != 3 {
			t.Fatalf("read frame %d sent at %d in part %d: %v", n, sent, part, ok)
		}
		// The relay may number the packets' source itself.
		b[8]++
		if _, _, _, ok := f.read(b, relay); !ok {
			t.Error("another SSRC is refused")
		}
		if _, _, _, ok := f.read(b, netip.MustParseAddrPort("192.0.2.1:32002")); ok {
			t.Error("taken from another port")
		}
		if _, _, _, ok := other.read(b, relay); ok {
			t.Error("taken by another call")
		}
		if _, _, _, ok := f.read(b[:100], relay); ok {
			t.Error("taken although it is cut short")
		}
		for _, at := range []int{2, 6, rtpHeader + 24, len(b) - 1} {
			c := slices.Clone(b)
			c[at] ^= 1
			if _, _, _, ok := f.read(c, relay); ok {
				t.Errorf("taken with byte %d changed", at)
			}
		}
	}
}

// Two generators ran side by side. What they saw is joined as if it were one.
func TestJoin(t *testing.T) {
	report := func(kept, dropped int, gaps ...float64) Report {
		r := Report{Calls: kept + dropped, Answered: kept + dropped, Kept: kept, Dropped: dropped, Why: map[string]int{"dropped: x": dropped},
			Whole: Part{From: "start", Gaps: gaps}, Parts: []Part{{From: "start", Sent: 10, Heard: 10, Gaps: []float64{20, 20}},
				{From: "killed", At: 5, Dropped: dropped, Sent: 10, Heard: 8, Lost: 2, Gaps: gaps}}}
		r.finish()
		// As it comes from another host.
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back Report
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		return back
	}
	got, err := Join(report(3, 0, 60, 80), report(2, 1, 40, 900))
	if err != nil {
		t.Fatal(err)
	}
	if got.Calls != 6 || got.Kept != 5 || got.Dropped != 1 || got.Why["dropped: x"] != 1 || got.Parts[1].Lost != 4 || got.Whole.Lost != 4 || got.Whole.Sent != 40 {
		t.Errorf("joined: %+v", got)
	}
	if g := got.Parts[1].Gap; g == nil || g.P50 != 60 || g.Max != 900 {
		t.Errorf("gaps %+v", g)
	}
	bad := report(1, 0, 20)
	bad.Parts[1].From = "something else"
	if _, err := Join(report(1, 0, 20), bad); err == nil {
		t.Error("reports with different marks were joined")
	}
	bad = report(1, 0, 20)
	bad.Parts[1].Gaps = nil
	if _, err := Join(bad); err == nil {
		t.Error("a report without the single figures was joined")
	}
}

func TestSpread(t *testing.T) {
	v := make([]float64, 200)
	for i := range v {
		v[i] = float64(200 - i)
	}
	if s := spread(v); s.P50 != 100 || s.P95 != 190 || s.P99 != 198 || s.Max != 200 {
		t.Errorf("%+v", s)
	}
	if spread(nil) != nil {
		t.Error("a spread of nothing")
	}
	bins := make([]uint64, transitBins)
	bins[1], bins[3], bins[40] = 90, 9, 1
	if s := spreadOf(bins); s.P50 != 1 || s.P95 != 3 || s.P99 != 3 || s.Max != 40 {
		t.Errorf("%+v", s)
	}
}
