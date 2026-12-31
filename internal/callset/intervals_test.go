package callset

import (
	"encoding/json"
	"testing"
	"time"
)

func TestIntervalAttribution(t *testing.T) {
	const ms = int64(time.Millisecond)
	r := Run{o: Options{Raw: true, ObserveIngress: true}}
	r.marks.add("cut", 100*ms)
	c := &call{}
	r.calls = []*call{c}
	for i := range c.flows {
		f := &flow{every: 20 * ms, tx: []txPart{{due: 2, sent: 2}, {due: 2, sent: 2}}}
		c.flows[i] = f
		for _, x := range []intervalPoint{
			{0, 70 * ms, 75 * ms, 80 * ms, true},
			{1, 90 * ms, 95 * ms, 170 * ms, true},   // read beyond mark, +70ms after arrival
			{2, 110 * ms, 165 * ms, 175 * ms, true}, // largest kernel spacing, different pair
			{3, 130 * ms, 170 * ms, 180 * ms, true},
		} {
			part := r.marks.part(x.sent)
			f.sentInterval(&f.tx[part], x.sent)
			if f.rx.note(x.frame, x.sent, part, x.read, &r.marks) != nil {
				f.rx.interval(x, &r.marks)
			}
			if f.rx.note(x.frame, x.sent, part, x.read+ms, &r.marks) != nil {
				t.Fatal("duplicate")
			}
		}
		f.closed.Store(300 * ms)
	}
	a := r.report()
	x := a.Parts[1].Intervals
	if x == nil || x.Peak == nil || x.Peak.Path == nil || x.Peak.ReadNS != 90*ms || x.Peak.Sequence != "consecutive" ||
		*x.Peak.Path != (IntervalPath{AttemptsNS: 20 * ms, KernelNS: 20 * ms, AfterNS: 70 * ms}) {
		t.Fatalf("mismatched peak %+v", x)
	}
	if x.MaxKernelNS != 70*ms || x.KernelPairs != 6 || x.MaxTailNS != 120*ms || a.Parts[1].Gap.Max != 120 || x.SendPairs != 4 || x.MaxSendNS != 20*ms ||
		a.Parts[0].Intervals.FirstReads != 2 || a.Parts[0].Intervals.Peak != nil || a.Whole.Intervals.SendPairs != 6 || a.Whole.Twice != 8 {
		t.Fatalf("bad intervals %+v", x)
	}
	buf, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var wire Report
	if err = json.Unmarshal(buf, &wire); err != nil {
		t.Fatal(err)
	}
	b, err := Join(a, wire)
	if err != nil || b.Whole.Intervals.KernelPairs != 12 || b.Parts[1].Intervals.Peak.Path.AfterNS != 70*ms {
		t.Fatalf("join %v", err)
	}
	b.Compact()
	b.Parts[1].Intervals.Peak.Path.AfterNS = 0
	if a.Parts[1].Intervals.Peak.Path.AfterNS != 70*ms || b.Whole.Intervals.Peak.Path.AfterNS != 70*ms {
		t.Fatal("retained pointer into input or overall peak")
	}
	wire.Parts[1].Intervals = nil
	for _, in := range [][]Report{{a, wire}, {wire, a}} {
		mixed, err := Join(in...)
		if err != nil || mixed.Whole.Intervals != nil || mixed.Parts[1].Intervals != nil || mixed.Parts[0].Intervals == nil {
			t.Fatal("legacy input claimed complete")
		}
	}
	r.o.ObserveIngress = false
	off := r.report()
	if off.Whole.Intervals != nil || off.Parts[0].Intervals != nil || off.Parts[1].Intervals != nil {
		t.Fatal("not opted in")
	}
}

func TestIntervalMissingAndReversed(t *testing.T) {
	var r receiver
	var m marks
	for _, x := range []intervalPoint{
		{1, 1, 2, 4, true},
		{2, 2, 0, 70, false},
		{3, 3, 20, 71, true},
		{4, 4, 12, 72, true},
		{5, 5, 15, 73, true},
	} {
		r.interval(x, &m)
	}
	p := r.parts[0].intervals
	if p.UnknownPairs != 2 || p.ReversedPairs != 1 || p.KernelPairs != 1 || p.MaxKernelNS != 3 || p.Peak.ReadNS != 66 || p.Peak.Path != nil {
		t.Fatalf("unreliable pair was used %+v", p)
	}
}

func TestPeakSignedChanges(t *testing.T) {
	var r receiver
	var m marks
	r.interval(intervalPoint{1, 10, 15, 18, true}, &m)
	r.interval(intervalPoint{4, 50, 53, 55, true}, &m)
	x := r.parts[0].intervals
	if x.Peak.Sequence != "skipped" || *x.Peak.Path != (IntervalPath{AttemptsNS: 40, KernelNS: 38, BeforeNS: -2, AfterNS: -1}) {
		t.Fatal("frame hole or catch up lost")
	}
	r.interval(intervalPoint{3, 30, 85, 98, true}, &m)
	if x.Peak.Sequence != "reordered" || *x.Peak.Path != (IntervalPath{AttemptsNS: -20, KernelNS: 32, BeforeNS: 52, AfterNS: 11}) {
		t.Fatal("reorder or signed intervals lost")
	}
}
