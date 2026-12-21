package codec

import (
	"strings"
	"testing"
)

// bitAt reads bit i (MSB first) of p.
func bitAt(p []byte, i int) int { return int(p[i/8]>>(7-uint(i%8))) & 1 }

// pattern is a frame of K bits whose bit d(i) is 1 when i%3 == 0, and
// d(0) = 1.
func pattern(ft int) amrFrame {
	k := amrWBBits[ft]
	w := &bitWriter{}
	for i := 0; i < k; i++ {
		v := 0
		if i%3 == 0 {
			v = 1
		}
		w.write(v, 1)
	}
	return amrFrame{ft: ft, q: true, data: w.p}
}

// TestEVSCompactIO checks TS 26.445 A.2.1.2: a 3-bit CMR, then d(1) to
// d(K-1), then d(0), zero-padded; the payload size names the mode.
func TestEVSCompactIO(t *testing.T) {
	for ft := 0; ft <= 8; ft++ {
		f := pattern(ft)
		k := amrWBBits[ft]
		p := buildEVS([]amrFrame{f}, 2, false)
		if got, ok := evsIOCompact[len(p)*8]; !ok || got != ft {
			t.Fatalf("mode %d: %d bytes is not its compact size", ft, len(p))
		}
		if c := p[0] >> 5; c != 2 { // CMR 010: 12.65
			t.Fatalf("mode %d: CMR %03b", ft, c)
		}
		for i := 1; i < k; i++ { // d(i) at bit 3+i-1
			if bitAt(p, 3+i-1) != bitAt(f.data, i) {
				t.Fatalf("mode %d: d(%d) misplaced", ft, i)
			}
		}
		if bitAt(p, 3+k-1) != 1 {
			t.Fatalf("mode %d: d(0) is not after d(K-1)", ft)
		}
		for i := 3 + k; i < len(p)*8; i++ {
			if bitAt(p, i) != 0 {
				t.Fatalf("mode %d: padding bit %d set", ft, i)
			}
		}
		frames, req, err := parseEVS(p, false)
		if err != nil || len(frames) != 1 || req != 2 || frames[0].ft != ft || string(frames[0].data) != string(f.data) {
			t.Fatalf("mode %d: parsed %v req %d %+v", ft, err, req, frames)
		}
	}
	// 14.25 and 19.85 cannot be asked for in 3 bits: the next lower mode.
	if p := buildEVS([]amrFrame{pattern(2)}, 6, false); p[0]>>5 != 4 {
		t.Fatalf("request for 19.85 sent as %03b", p[0]>>5)
	}
}

// TestEVSHeaderFull: SID and multi-frame payloads use the CMR byte (T=001)
// and ToC bytes; the 56-bit SID is told apart from EVS Primary 2.8 by its
// first bit; other sizes avoid the compact ones.
func TestEVSHeaderFull(t *testing.T) {
	sid := pattern(9)
	p := buildEVS([]amrFrame{sid}, 2, false)
	if len(p) != 7 || p[0] != 0x92 || p[1] != 0x39 {
		t.Fatalf("SID payload % x", p)
	}
	frames, req, err := parseEVS(p, false)
	if err != nil || req != 2 || len(frames) != 1 || frames[0].ft != 9 || string(frames[0].data) != string(sid.data) {
		t.Fatalf("SID parse %v %d %+v", err, req, frames)
	}
	if fr, _, _ := parseEVS([]byte{0x00, 1, 2, 3, 4, 5, 6}, false); len(fr) != 1 || fr[0].ft != 14 {
		t.Fatalf("EVS Primary 2.8 not treated as lost: %+v", fr)
	}
	for a := 0; a <= 8; a++ {
		for b := 0; b <= 8; b++ {
			two := []amrFrame{pattern(a), pattern(b)}
			p := buildEVS(two, 8, false)
			if evsProtected(len(p) * 8) {
				t.Fatalf("modes %d+%d: %d bytes collide with a compact size", a, b, len(p))
			}
			if p[0] != 0x98 || p[1] != 0x70|byte(a) || p[2] != 0x30|byte(b) {
				t.Fatalf("modes %d+%d: header % x", a, b, p[:3])
			}
			got, req, err := parseEVS(p, false)
			if err != nil || req != 8 || len(got) != 2 || got[0].ft != a || got[1].ft != b ||
				string(got[0].data) != string(two[0].data) || string(got[1].data) != string(two[1].data) {
				t.Fatalf("modes %d+%d: %v %+v", a, b, err, got)
			}
		}
	}
	// hf-only: one frame still goes Header-Full, with no collision padding.
	p = buildEVS([]amrFrame{pattern(2)}, 2, true)
	if len(p) != 2+32 || p[0] != 0x92 || p[1] != 0x32 {
		t.Fatalf("hf-only payload % x", p[:2])
	}
	if got, _, err := parseEVS(p, true); err != nil || len(got) != 1 || got[0].ft != 2 {
		t.Fatalf("hf-only parse %v %+v", err, got)
	}
	// A Header-Full EVS Primary frame is skipped as lost, NO_DATA kept.
	prim := append([]byte{0x44, 0x0F}, make([]byte, 33)...) // ToC 13.2 (F set), ToC NO_DATA
	if got, _, err := parseEVS(prim, false); err != nil || len(got) != 2 || got[0].ft != 14 || got[1].ft != 15 {
		t.Fatalf("primary parse %v %+v", err, got)
	}
}

func TestEVSAnswerFmtp(t *testing.T) {
	got := EVSAnswerFmtp("br=13.2-24.4; bw=wb-swb;ch-send=1;dtx-recv=0;cmr=1")
	for _, want := range []string{"br=13.2-24.4", "bw=wb-swb", "ch-recv=1", "cmr=1", "evs-mode-switch=1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q lacks %s", got, want)
		}
	}
	if strings.Contains(got, "dtx-recv") || strings.Contains(got, "ch-send") {
		t.Fatalf("%q", got)
	}
	if got := EVSAnswerFmtp("evs-mode-switch=0"); got != "evs-mode-switch=0" {
		t.Fatalf("an offered evs-mode-switch was changed: %q", got)
	}
}
