package callset

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	ingressOrigin = int64(1_700_000_000_000_000_000)
	ingressMS     = int64(time.Millisecond)
)

func atIngress(ns int64) ingressInstant {
	return ingressInstant{mono: ns, wall: ingressOrigin + ns}
}

func TestIngressDelayAttribution(t *testing.T) {
	const ms = ingressMS
	var g Ingress
	before := atIngress(70 * ms)
	// A packet may legitimately have arrived before its read started.
	g.observe(ingressOrigin, 0, ingressOrigin+60*ms, before, atIngress(130*ms))
	g.observe(ingressOrigin, 0, ingressOrigin+60*ms+1, before, atIngress(120*ms+1))
	g.observe(ingressOrigin, 10*ms, ingressOrigin+60*ms, before, atIngress(70*ms))
	g.observe(ingressOrigin, 10*ms, 0, before, atIngress(71*ms))
	g.observe(ingressOrigin, 10*ms, 0, before, atIngress(70*ms))
	want := Ingress{Samples: 3, Unavailable: 2, AlreadyLate: 1, LateAfterArrival: 1, LateUnknown: 1,
		Over60MSAtReceiver: 1, MaxReceiverDelayMS: 70}
	if g != want {
		t.Fatalf("got %+v, want %+v", g, want)
	}
}

func TestIngressUntrustedClocks(t *testing.T) {
	const ms = ingressMS
	const stamp = ingressOrigin + 55*ms
	start, end := atIngress(30*ms), atIngress(95*ms)
	shift := func(at ingressInstant, by int64) ingressInstant { at.wall += by; return at }
	for _, tc := range []struct {
		name          string
		stamp         int64
		before, after ingressInstant
	}{
		{"step before", stamp, shift(start, ms), end},
		{"step afterwards", stamp, start, shift(end, -ms)},
		{"step before and after", stamp, shift(start, ms), shift(end, ms)},
		{"relative drift", stamp, shift(start, -200000), shift(end, 200000)},
		{"backwards", stamp, atIngress(96 * ms), end},
		{"before origin", ingressOrigin - 1, start, end},
		{"before send", ingressOrigin + 9*ms, start, end},
		{"after read", ingressOrigin + 96*ms, start, end},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var g Ingress
			g.observe(ingressOrigin, 10*ms, tc.stamp, tc.before, tc.after)
			if g != (Ingress{ClockErrors: 1, LateUnknown: 1}) {
				t.Fatalf("trusted impossible delay: %+v", g)
			}
		})
	}
}

func TestIngressReportsAndJoin(t *testing.T) {
	const ms = ingressMS
	r := Run{o: Options{Raw: true, ObserveIngress: true}}
	r.marks.add("cut", 40*ms)
	c := &call{}
	r.calls = []*call{c}
	for i := range c.flows {
		f := &flow{tx: []txPart{{due: 1, sent: 1}, {due: 1, sent: 1}}}
		c.flows[i] = f
		first := f.rx.note(1, 55*ms, 1, 70*ms, &r.marks)
		// The packet in flight crosses the mark and arrives out of order.
		second := f.rx.note(0, 0, 0, 85*ms, &r.marks)
		if f.rx.note(0, 0, 0, 100*ms, &r.marks) != nil {
			t.Fatal("duplicate was counted")
		}
		if i == 0 {
			// The other socket lacked timestamp support.
			first.ingress = &Ingress{}
			first.ingress.observe(ingressOrigin, 55*ms, ingressOrigin+62*ms, atIngress(40*ms), atIngress(70*ms))
			second.ingress = &Ingress{}
			second.ingress.observe(ingressOrigin, 0, ingressOrigin+25*ms, atIngress(70*ms), atIngress(85*ms))
		}
	}
	a := r.report()
	if w := a.Whole; w.Heard != 4 || w.Lost != 0 || w.Twice != 2 || w.Reordered != 2 || w.Ingress == nil ||
		*w.Ingress != (Ingress{Samples: 2, Unavailable: 2, LateAfterArrival: 1, LateUnknown: 1, MaxReceiverDelayMS: 60}) {
		t.Fatalf("unexpected total %+v, ingress %+v", w, w.Ingress)
	}
	if a.Parts[0].Ingress.LateAfterArrival != 1 || a.Parts[1].Ingress.LateAfterArrival != 0 {
		t.Fatal("late frame attributed to the wrong phase")
	}
	wire, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var b Report
	if err := json.Unmarshal(wire, &b); err != nil {
		t.Fatal(err)
	}
	both, err := Join(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if g := both.Whole.Ingress; g == nil || g.Samples != 4 || g.Unavailable != 4 || g.MaxReceiverDelayMS != 60 ||
		g.AlreadyLate+g.LateAfterArrival+g.LateUnknown != both.Whole.LateByTransit.Over60MS {
		t.Fatalf("incorrect join: %+v", g)
	}
	b.Parts[1].Ingress = nil
	for _, reports := range [][]Report{{a, b}, {b, a}} {
		mixed, err := Join(reports...)
		if err != nil {
			t.Fatal(err)
		}
		if mixed.Parts[0].Ingress == nil || mixed.Parts[1].Ingress != nil || mixed.Whole.Ingress != nil ||
			mixed.Whole.LateByTransit.Over60MS != 4 {
			t.Fatalf("missing timing must remain unknown: %+v", mixed)
		}
	}
	r.o.ObserveIngress = false
	plain := r.report()
	off, err := json.Marshal(plain)
	if err != nil || strings.Contains(string(off), `"ingress"`) || *plain.Whole.LateByTransit != *a.Whole.LateByTransit {
		t.Fatalf("changed ordinary report: %s %v", off, err)
	}
}

func TestIngressCrossingNewMark(t *testing.T) {
	var m marks
	m.add("cut", 20*ingressMS)
	r := receiver{parts: make([]rxPart, 1, 1)}
	r.note(0, 0, 0, ingressMS, &m)
	p := r.note(1, 15*ingressMS, 0, 21*ingressMS, &m)
	if len(r.parts) != 2 || p != &r.parts[0] {
		t.Fatal("delay credited to stale storage after growing the gap report")
	}
}
