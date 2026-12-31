package callset

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

const diagnosticMark = int64(100*time.Millisecond + 777999*time.Nanosecond)

// Exercise the actual UDP write path on an isolated loopback socket. Supply
// synthetic arrival times so the test never depends on scheduling. The last
// frame is missing and the other two arrive out of order after the mark.
func diagnosticRun(t *testing.T, before int64) (*Run, *flow) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r := &Run{o: Options{Raw: true}}
	r.marks.add("loss", diagnosticMark)
	f := &flow{frame: 200, size: frameSize(usualFrame), every: tick, from: c, relay: c.LocalAddr().(*net.UDPAddr).AddrPort()}
	r.calls = []*call{{flows: [2]*flow{f, {}}}}
	buf := make([]byte, rtpHeader+f.size)
	sent := diagnosticMark - before
	for i := int64(2); i >= 0; i-- {
		now := sent - i*tick
		f.send(now-1234567, now, 0, buf)
	}
	if f.tx[0].sent != 3 {
		t.Fatal("could not send the reference frames")
	}
	f.rx.note(201, sent-tick, 0, diagnosticMark+1, &r.marks)
	f.rx.note(200, sent-2*tick, 0, diagnosticMark+2, &r.marks)
	return r, f
}

func TestMissingBySendTime(t *testing.T) {
	const ms = int64(time.Millisecond)
	for _, tc := range []struct {
		before int64
		want   MissingBySendTime
	}{
		{1, MissingBySendTime{Within1MS: 1, Within5MS: 1, Within20MS: 1}},
		{ms, MissingBySendTime{Within1MS: 1, Within5MS: 1, Within20MS: 1}},
		{ms + 1, MissingBySendTime{Within5MS: 1, Within20MS: 1}},
		{5 * ms, MissingBySendTime{Within5MS: 1, Within20MS: 1}},
		{5*ms + 1, MissingBySendTime{Within20MS: 1}},
		{20 * ms, MissingBySendTime{Within20MS: 1}},
		{20*ms + 1, MissingBySendTime{Earlier: 1}},
		{0, MissingBySendTime{Unresolved: 1}}, // mark and lookup raced
	} {
		r, _ := diagnosticRun(t, tc.before)
		report := r.report()
		for _, p := range []Part{report.Parts[0], report.Whole} {
			want := Diagnostics{MaxAttemptLatenessMS: 1.234567, MissingBySendTime: tc.want}
			if p.Lost != 1 || p.Reordered != 1 || p.Diagnostics == nil || *p.Diagnostics != want {
				t.Fatalf("%d ns: lost %d, reordered %d, diagnostics %+v, want %+v", tc.before, p.Lost, p.Reordered, p.Diagnostics, want)
			}
		}
	}
}

func TestUnresolvedMissingPackets(t *testing.T) {
	const before = int64(time.Millisecond)
	for _, tc := range []struct {
		name string
		edit func(*Run, *flow)
		want uint64
	}{
		{"two missing", func(r *Run, f *flow) {
			f.rx = receiver{}
			f.rx.note(201, diagnosticMark-before-tick, 0, diagnosticMark+1, &r.marks)
		}, 2},
		{"wrong", func(_ *Run, f *flow) { f.rx.parts[0].wrong++ }, 1},
		{"read stopped", func(_ *Run, f *flow) { f.rx.uncertain = true }, 1},
		{"duplicate", func(r *Run, f *flow) { f.rx.note(201, diagnosticMark-before-tick, 0, diagnosticMark+3, &r.marks) }, 1},
		{"frame outside part", func(_ *Run, f *flow) { f.rx.parts[0].packets.frame ^= 1 }, 1},
		{"wrong slot", func(_ *Run, f *flow) {
			f.rx.parts[0].packets.sent ^= uint64(diagnosticMark-before) ^ uint64(diagnosticMark-before-tick)
		}, 1},
		{"extra in another part", func(_ *Run, f *flow) { f.rx.part(1).received++ }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, f := diagnosticRun(t, before)
			tc.edit(r, f)
			p := r.report().Whole
			if p.Lost != tc.want || p.Diagnostics.MissingBySendTime != (MissingBySendTime{Unresolved: tc.want}) {
				t.Fatalf("lost %d: %+v", p.Lost, p.Diagnostics)
			}
		})
	}
}

func TestGeneratorDiagnosticsAndJoin(t *testing.T) {
	r, f := diagnosticRun(t, 1)
	due := f.tx[0].firstDue + 3*tick
	buf := make([]byte, rtpHeader+f.size)
	f.send(due, due+tick, 1, buf)         // skipped at the exact deadline
	f.send(due+tick, due+tick+10, 1, buf) // sent, never heard
	if err := f.from.Close(); err != nil {
		t.Fatal(err)
	}
	f.send(due+2*tick, due+2*tick+1, 1, buf) // socket failure
	f.send(due+3*tick, due+4*tick+1, 1, buf) // skipped by one extra ns
	report := r.report()
	p := report.Parts[1]
	want := Diagnostics{DeadlineMisses: 2, WriteErrors: 1, MaxAttemptLatenessMS: 20.000001,
		MissingBySendTime: MissingBySendTime{NoFollowingMark: 1}}
	if p.Due != 4 || p.Missed != 3 || p.Sent != 1 || p.Lost != 1 || *p.Diagnostics != want {
		t.Fatalf("generator counts %+v, diagnostics %+v", p, p.Diagnostics)
	}
	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var other Report
	if err := json.Unmarshal(wire, &other); err != nil {
		t.Fatal(err)
	}
	both, err := Join(report, other)
	if err != nil {
		t.Fatal(err)
	}
	want.DeadlineMisses, want.WriteErrors, want.MissingBySendTime.NoFollowingMark = 4, 2, 2
	if *both.Parts[1].Diagnostics != want {
		t.Fatalf("joined part %+v", both.Parts[1].Diagnostics)
	}
	want.MissingBySendTime.Within1MS = 2
	want.MissingBySendTime.Within5MS = 2
	want.MissingBySendTime.Within20MS = 2
	if *both.Whole.Diagnostics != want || both.Whole.Lost != 4 || both.Whole.Missed != 6 {
		t.Fatalf("joined whole %+v", both.Whole.Diagnostics)
	}
	// An older input lacks a diagnostic. Keep unaffected parts available.
	other.Parts[0].Diagnostics = nil
	mixed, err := Join(other, report)
	if err != nil {
		t.Fatal(err)
	}
	if mixed.Parts[0].Diagnostics != nil || mixed.Whole.Diagnostics != nil ||
		mixed.Parts[1].Diagnostics == nil || mixed.Whole.Lost != 4 {
		t.Fatalf("incomplete inputs: %+v", mixed)
	}
}
