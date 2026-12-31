package callset

import (
	"testing"
	"time"
)

func TestTimelyArrivalAcrossLoss(t *testing.T) {
	const ms = int64(time.Millisecond)
	r := Run{o: Options{Raw: true}}
	r.marks.add("cut", 100*ms)
	r.marks.add("return", 500*ms)
	c := &call{}
	r.calls = []*call{c}
	for i := range c.flows {
		f := &flow{tx: []txPart{{due: 1, sent: 1}, {due: 4, sent: 4}, {due: 1, sent: 1}}}
		c.flows[i] = f
		f.rx.note(0, 90*ms, 0, 101*ms, &r.marks)
		f.rx.note(2, 120*ms, 1, 180*ms+1, &r.marks) // one ns too late
		f.rx.note(1, 119*ms, 1, 181*ms, &r.marks)
		f.rx.note(3, 160*ms, 1, 220*ms, &r.marks) // exactly 60 ms
		f.rx.note(4, 490*ms, 1, 505*ms, &r.marks) // carried across return
		f.rx.note(5, 500*ms, 2, 510*ms, &r.marks)
	}
	a := r.report()
	if x := a.Parts[1]; x.FirstTimely == nil || x.FirstTimely.Max != 120 || x.FirstFresh.Max != 80 || x.TimelyDirections != 2 || x.Reordered != 2 || x.LateByTransit.Over60MS != 4 {
		t.Fatalf("cut %+v", x)
	}
	if x := a.Parts[2]; x.FirstTimely == nil || x.FirstTimely.Max != 10 || x.TimelyDirections != 2 {
		t.Fatalf("return %+v", x)
	}
	both, err := Join(a, a)
	if err != nil || both.Parts[1].TimelyDirections != 4 || both.Parts[1].FirstTimely.Max != 120 {
		t.Fatalf("join %v %+v", err, both)
	}
	c.flows[0].rx.parts[1].timelyAt = 0
	b := r.report()
	if b.Parts[1].FirstTimely != nil || b.Parts[1].TimelyDirections != 1 || b.Parts[1].FirstFresh == nil {
		t.Fatal("incomplete evidence hidden")
	}
	mixed, err := Join(a, b)
	if err != nil || mixed.Parts[1].FirstTimely != nil || mixed.Parts[1].FirstFresh == nil {
		t.Fatal("partial timing was joined as complete")
	}
	r.o.Raw = false
	short := r.report()
	if short.Parts[2].TimelySamples != nil || short.Parts[2].FirstTimely == nil {
		t.Fatal("unexpected non-raw timing")
	}
}

func TestTimelyRequiresForwardProgress(t *testing.T) {
	const ms = int64(time.Millisecond)
	var m marks
	m.add("loss", ms)
	var r receiver
	r.note(4, 2*ms, 1, 64*ms, &m)
	r.note(3, 30*ms, 1, 65*ms, &m)
	r.note(4, 40*ms, 1, 66*ms, &m)
	if r.part(1).timelyAt != 0 {
		t.Fatal("late, reordered or duplicate audio qualified")
	}
	r.note(5, 41*ms, 1, 70*ms, &m)
	if r.part(1).timelyAt != 70*ms {
		t.Fatal("fresh forward audio missing")
	}
}
