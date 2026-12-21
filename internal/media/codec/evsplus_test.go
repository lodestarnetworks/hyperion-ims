package codec

import (
	"strings"
	"testing"
)

// goFake is a stand-in EVS implementation in Go for the payload and
// signalling tests: frames of the requested sizes holding a counter, and
// a record of what the decoder was given.
type goFake struct {
	params []encodeParams
	got    []fakeDecoded
}

type fakeDecoded struct {
	bits  int
	flags uint32
	first byte
}

func (f *goFake) newEncoder(rate int) (frameEncoder, error) { return &goFakeEnc{f: f}, nil }
func (f *goFake) newDecoder(rate int) (frameDecoder, error) { return &goFakeDec{f: f}, nil }

type goFakeEnc struct {
	f *goFake
	n byte
}

func (e *goFakeEnc) encode(pcm []int16, p encodeParams, out []byte) (int, bool, error) {
	e.f.params = append(e.f.params, p)
	bits := p.bitrate / 50
	if p.io {
		for m, r := range amrWBRates {
			if r == p.bitrate {
				bits = amrWBBits[m]
			}
		}
	} else if p.bitrate == 5900 {
		bits = 56 // a 2.8 kbit/s VBR frame
	}
	e.n++
	for i := range out[:(bits+7)/8] {
		out[i] = e.n & 0x7F // d(0) = 0, as EVS Primary 2.8 needs
	}
	return bits, p.io, nil
}

func (e *goFakeEnc) close() {}

type goFakeDec struct{ f *goFake }

func (d *goFakeDec) decode(frame []byte, bits int, flags uint32, pcm []int16) error {
	r := fakeDecoded{bits: bits, flags: flags}
	if len(frame) > 0 {
		r.first = frame[0]
	}
	d.f.got = append(d.f.got, r)
	return nil
}

func (d *goFakeDec) close() {}

func withGoFake(t *testing.T) *goFake {
	t.Helper()
	f := &goFake{}
	registerPlugin(&Plugin{Name: "EVS", Version: "Go stand-in", Path: "/test/go-fake-evs", impl: f})
	t.Cleanup(func() { UnregisterPlugin("EVS") })
	if !EVSFull() {
		t.Fatalf("the plug-in is not in use: %v", Missing())
	}
	return f
}

func newPlus(t *testing.T, fmtp string) (*evsPlus, *goFake) {
	t.Helper()
	f := withGoFake(t)
	c, err := New(Format{Name: "EVS", ClockRate: 16000, Fmtp: fmtp})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	e, ok := c.(*evsPlus)
	if !ok {
		t.Fatalf("New made a %T, not the plug-in codec", c)
	}
	f.params, f.got = nil, nil
	return e, f
}

// TestEVSPlusRates: the bit-rate, bandwidth and mode Hyperion sends follow
// the session's parameters (Table A.6), 13.2 kbit/s when allowed.
func TestEVSPlusRates(t *testing.T) {
	for _, c := range []struct {
		fmtp    string
		io      bool
		ioMode  int
		bitrate int
		bw      int
		ca      int
	}{
		{"", false, 0, 13200, bwWB, 0},
		{"br=5.9-24.4;bw=nb-swb", false, 0, 13200, bwSWB, 0},
		{"br=24.4", false, 0, 24400, bwWB, 0},
		{"br=32-128;bw=swb", false, 0, 32000, bwSWB, 0},
		{"br=7.2-9.6;bw=nb", false, 0, 9600, bwNB, 0},
		{"br=13.2;bw=wb;ch-aw-recv=3", false, 0, 13200, bwWB, 3},
		{"br-recv=16.4-64", false, 0, 16400, bwWB, 0},
		{"evs-mode-switch=1", true, 2, 0, 0, 0},
		{"evs-mode-switch=1;mode-set=0,1,2,8", true, 8, 0, 0, 0},
	} {
		e, f := newPlus(t, c.fmtp)
		if _, err := e.Encode(make([]int16, e.FrameSamples())); err != nil {
			t.Fatal(err)
		}
		p := f.params[0]
		switch {
		case c.io && (!p.io || p.bitrate != amrWBRates[c.ioMode]):
			t.Errorf("%q: sent %+v, want AMR-WB IO mode %d", c.fmtp, p, c.ioMode)
		case !c.io && (p.io || p.bitrate != c.bitrate || p.bandwidth != c.bw || p.caOffset != c.ca):
			t.Errorf("%q: sent %+v, want %d bit/s, bandwidth %d, channel-aware offset %d", c.fmtp, p, c.bitrate, c.bw, c.ca)
		}
	}
}

// TestEVSPlusPayloads: Compact for one frame, Header-Full for several, for
// hf-only and with cmr=1 (a CMR byte, NO_REQ, in every packet).
func TestEVSPlusPayloads(t *testing.T) {
	e, _ := newPlus(t, "br=13.2")
	p, _ := e.Encode(make([]int16, 320))
	if len(p) != 33 {
		t.Fatalf("13.2 kbit/s Compact payload: %d bytes", len(p))
	}
	frames, cmr, err := parseEVSPayload(p, false)
	if err != nil || len(frames) != 1 || frames[0].io || frames[0].index != 4 || cmr != noCMR {
		t.Fatalf("parsed %v %+v %+v", err, frames, cmr)
	}
	p, _ = e.Encode(make([]int16, 640))
	if len(p) != 2+66 || p[0] != 0x44 || p[1] != 0x04 {
		t.Fatalf("two frames: % x (%d bytes)", p[:2], len(p))
	}
	if frames, _, err := parseEVSPayload(p, false); err != nil || len(frames) != 2 || frames[1].index != 4 || len(frames[1].data) != 33 {
		t.Fatalf("two frames parsed %v %+v", err, frames)
	}
	e, _ = newPlus(t, "br=13.2;hf-only=1")
	if p, _ = e.Encode(make([]int16, 320)); len(p) != 34 || p[0] != 0x04 {
		t.Fatalf("hf-only: % x (%d bytes)", p[:2], len(p))
	}
	e, _ = newPlus(t, "br=24.4;cmr=1")
	if p, _ = e.Encode(make([]int16, 320)); len(p) != 63 || p[0] != 0xFF || p[1] != 0x06 {
		t.Fatalf("cmr=1: % x (%d bytes)", p[:2], len(p))
	}
	// SID frames of EVS Primary (48 bits) are Compact too; a 2.8 kbit/s
	// VBR frame is Compact when its first bit is 0, which it must be.
	for _, c := range []struct {
		bits, index int
	}{{48, evsSIDIdx}, {56, 0}} {
		f, err := frameOf(c.bits, false, make([]byte, 320))
		if err != nil || f.index != c.index {
			t.Fatalf("%d bits: %v %+v", c.bits, err, f)
		}
		p := buildEVSPayload([]evsFrame{f}, noCMR, false, false)
		if len(p)*8 != c.bits {
			t.Fatalf("%d bits sent as % x", c.bits, p)
		}
		if got, _, err := parseEVSPayload(p, false); err != nil || len(got) != 1 || got[0].io || got[0].index != c.index {
			t.Fatalf("%d bits parsed %v %+v", c.bits, err, got)
		}
	}
	bad := evsFrame{index: 0, data: []byte{0x80, 0, 0, 0, 0, 0, 0}}
	if p := buildEVSPayload([]evsFrame{bad}, noCMR, false, false); p[0] != 0x00 || len(p)*8 == 56 {
		t.Fatalf("a 2.8 frame starting with a 1 must go Header-Full: % x", p)
	}
	// AMR-WB IO in Compact form: a 3-bit CMR (none), d(1)..d(K-1), d(0).
	e, _ = newPlus(t, "evs-mode-switch=1")
	if p, _ = e.Encode(make([]int16, 320)); len(p) != 32 || p[0]>>5 != 7 {
		t.Fatalf("AMR-WB IO 12.65: % x (%d bytes)", p[:1], len(p))
	}
}

// TestEVSPlusRequests: codec mode requests from the far end are followed
// when the session allows them and ignored otherwise (Table A.3).
func TestEVSPlusRequests(t *testing.T) {
	frame := make([]byte, 33)
	hf := func(cmr byte) []byte { return append([]byte{cmr, 0x04}, frame...) }
	e, f := newPlus(t, "br=5.9-24.4;bw=nb-swb")
	send := func() encodeParams {
		f.params = nil
		if _, err := e.Encode(make([]int16, e.FrameSamples())); err != nil {
			t.Fatal(err)
		}
		return f.params[0]
	}
	for _, c := range []struct {
		cmr  byte
		want encodeParams
	}{
		{0x80 | 2<<4 | 6, encodeParams{bitrate: 24400, bandwidth: bwWB}},                            // WB 24.4
		{0x80 | 2<<4 | 7, encodeParams{bitrate: 24400, bandwidth: bwWB}},                            // WB 32: outside br, ignored
		{0x80 | 0<<4 | 3, encodeParams{bitrate: 9600, bandwidth: bwNB}},                             // NB 9.6
		{0x80 | 4<<4 | 6, encodeParams{bitrate: 9600, bandwidth: bwNB}},                             // FB: outside bw, ignored
		{0x80 | 3<<4 | 4, encodeParams{bitrate: 13200, bandwidth: bwSWB}},                           // SWB 13.2
		{0x80 | 5<<4 | 5, encodeParams{bitrate: 13200, bandwidth: bwWB, caOffset: 3, caHigh: true}}, // WB CA-H-O3
		{0xFF, encodeParams{bitrate: 13200, bandwidth: bwWB, caOffset: 3, caHigh: true}},            // NO_REQ
		{0x80 | 1<<4 | 1, encodeParams{bitrate: 8850, bandwidth: bwWB, io: true}},                   // AMR-WB IO 8.85
	} {
		if _, err := e.Decode(hf(c.cmr), nil); err != nil {
			t.Fatal(err)
		}
		if got := send(); got != c.want {
			t.Fatalf("after CMR %08b: sending %+v, want %+v", c.cmr, got, c.want)
		}
	}
	// A Compact AMR-WB IO frame's 3-bit CMR asks for an IO mode too.
	io := buildEVSPayload([]evsFrame{{io: true, index: 2, q: true, data: make([]byte, 32)}}, evsCMR{1, 0}, false, false)
	if _, err := e.Decode(io, nil); err != nil {
		t.Fatal(err)
	}
	if got := send(); !got.io || got.bitrate != 6600 {
		t.Fatalf("after a Compact CMR for 6.6: %+v", got)
	}
}

// TestEVSPlusDecodeFlags: lost, absent and damaged frames reach the
// plug-in as such; speech frames with their size.
func TestEVSPlusDecodeFlags(t *testing.T) {
	e, f := newPlus(t, "")
	p := []byte{0x80 | 7<<4 | 15, 0x40 | 0x04, 0x40 | evsLost, 0x40 | evsNoData, 0x20 | 0x02} // CMR NO_REQ; 13.2, lost, no data, IO 12.65 with Q=0
	p = append(p, make([]byte, 33+32)...)
	p[5] = 0x55
	pcm, err := e.Decode(p, nil)
	if err != nil || len(pcm) != 4*320 {
		t.Fatalf("decode: %v, %d samples", err, len(pcm))
	}
	want := []fakeDecoded{{264, 0, 0x55}, {0, frameLost, 0}, {0, frameNoData, 0}, {0, frameIO | frameLost, 0}}
	if len(f.got) != 4 {
		t.Fatalf("decoder calls %+v", f.got)
	}
	for i := range want {
		if f.got[i] != want[i] {
			t.Fatalf("frame %d: %+v, want %+v", i, f.got[i], want[i])
		}
	}
}

// TestEVSAnswerWithPlugin: with an EVS implementation, answers keep EVS
// Primary (no evs-mode-switch) and Hyperion offers the VoLTE ranges.
func TestEVSAnswerWithPlugin(t *testing.T) {
	if got := EVSAnswerFmtp("br=13.2-24.4"); !strings.Contains(got, "evs-mode-switch=1") && !EVSFull() {
		t.Fatalf("without a plug-in: %q", got)
	}
	withGoFake(t)
	if got := EVSAnswerFmtp("br=13.2-24.4;bw=nb-swb;ch-aw-recv=2;dtx-recv=0"); got != "br=13.2-24.4;bw=nb-swb" {
		t.Fatalf("answer %q", got)
	}
	if got := EVSAnswerFmtp("evs-mode-switch=1"); got != "evs-mode-switch=1" {
		t.Fatalf("an offered evs-mode-switch must stay: %q", got)
	}
	c, ok := Lookup("EVS")
	if !ok || c.Fmtp != evsOfferFmtp || !strings.HasPrefix(c.Source, "plug-in /test/go-fake-evs (Go stand-in)") {
		t.Fatalf("catalogue entry %+v", c)
	}
	if got := EVSSessionFmtp("br=13.2;ch-aw-recv=2", "br=13.2;evs-mode-switch=1"); got != "br=13.2;ch-aw-recv=2;evs-mode-switch=1" {
		t.Fatalf("session fmtp %q", got)
	}
	UnregisterPlugin("EVS")
	if EVSFull() {
		t.Fatal("still in use after UnregisterPlugin")
	}
}

func TestEVSPCMRate(t *testing.T) {
	for _, tc := range []struct {
		fmtp string
		rate int
	}{
		{"br=64;bw=nb-fb", 48000},
		{"br=13.2;bw=nb-fb", 32000},
		{"br=13.2;bw=wb", 16000},
		{"br=7.2;bw=nb", 8000},
		{"bw=nb-fb;evs-mode-switch=1", 16000},
		{"br=64;bw=nb-fb;bw-recv=wb", 16000},
	} {
		c, _ := newPlus(t, tc.fmtp)
		if c.SampleRate() != tc.rate || c.FrameSamples() != tc.rate/50 {
			t.Errorf("%s: got %d Hz and %d samples, want %d Hz", tc.fmtp, c.SampleRate(), c.FrameSamples(), tc.rate)
		}
	}
}
