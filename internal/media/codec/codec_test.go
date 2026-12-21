package codec

import (
	"bytes"
	"math"
	"os"
	"strings"
	"testing"
)

func init() {
	// Codec libraries unpacked outside the system paths (tests on hosts
	// where they are not installed).
	if d := os.Getenv("HYPERION_CODEC_DIR"); d != "" {
		SetLibraryDirs(strings.Split(d, ":"))
	}
}

// tone is a sine wave of the given frequency.
func tone(rate, hz, n int, amp float64) []int16 {
	out := make([]int16, n)
	for i := range out {
		out[i] = int16(amp * math.Sin(2*math.Pi*float64(hz)*float64(i)/float64(rate)))
	}
	return out
}

func rms(s []int16) float64 {
	sum := 0.0
	for _, v := range s {
		sum += float64(v) * float64(v)
	}
	return math.Sqrt(sum / float64(max(len(s), 1)))
}

// toneShare is the fraction of the signal's energy at hz (Goertzel).
func toneShare(s []int16, rate, hz int) float64 {
	k := 2 * math.Cos(2*math.Pi*float64(hz)/float64(rate))
	var s1, s2, total float64
	for _, v := range s {
		x := float64(v)
		s0 := x + k*s1 - s2
		s2, s1 = s1, s0
		total += x * x
	}
	power := s1*s1 + s2*s2 - k*s1*s2
	if total == 0 {
		return 0
	}
	return 2 * power / (float64(len(s)) * total)
}

// snr compares b with a at the best delay up to maxDelay samples.
func snr(a, b []int16, maxDelay int) (float64, int) {
	best, at := math.Inf(-1), 0
	for d := 0; d <= maxDelay; d++ {
		var sig, noise float64
		for i := 200; i+d < len(b) && i < len(a); i++ {
			x, y := float64(a[i]), float64(b[i+d])
			sig += x * x
			noise += (x - y) * (x - y)
		}
		if v := 10 * math.Log10(sig/math.Max(noise, 1)); v > best {
			best, at = v, d
		}
	}
	return best, at
}

func TestG711(t *testing.T) {
	if linearToAlaw(0) != 0xD5 || linearToUlaw(0) != 0xFF || ulawDec[0xFF] != 0 || alawDec[0xD5] != 8 {
		t.Fatalf("G.711 reference values: %#x %#x %d %d", linearToAlaw(0), linearToUlaw(0), ulawDec[0xFF], alawDec[0xD5])
	}
	for _, alaw := range []bool{true, false} {
		g := &g711{alaw: alaw}
		in := tone(8000, 1000, 8000, 12000)
		enc, _ := g.Encode(in)
		out, _ := g.Decode(enc, nil)
		if s, _ := snr(in, out, 0); s < 30 {
			t.Errorf("G.711 (A-law %v) round trip SNR %.1f dB", alaw, s)
		}
		for v := -32768; v < 32768; v += 7 {
			d := float64(g.decodeOne(g.encodeOne(int16(v))))
			if math.Abs(d-float64(v)) > math.Max(40, 0.07*math.Abs(float64(v))) {
				t.Fatalf("G.711 (A-law %v): %d decodes to %.0f", alaw, v, d)
			}
		}
	}
}

func (g *g711) encodeOne(s int16) byte { b, _ := g.Encode([]int16{s}); return b[0] }
func (g *g711) decodeOne(b byte) int16 { s, _ := g.Decode([]byte{b}, nil); return s[0] }

func TestG722RoundTrip(t *testing.T) {
	for _, hz := range []int{300, 1000, 3000, 6000} {
		g := newG722()
		in := tone(16000, hz, 16000, 10000)
		enc, _ := g.Encode(in)
		if len(enc) != len(in)/2 {
			t.Fatalf("64 kbit/s is one byte per two samples: %d bytes for %d samples", len(enc), len(in))
		}
		out, _ := newG722().Decode(enc, nil)
		s, delay := snr(in, out, 64)
		if s < 15 {
			t.Errorf("G.722 %d Hz: SNR %.1f dB at delay %d", hz, s, delay)
		}
		t.Logf("G.722 %d Hz: SNR %.1f dB (delay %d samples)", hz, s, delay)
	}
}

func TestResampler(t *testing.T) {
	up, _ := NewResampler(8000, 16000)
	out := up.Process(tone(8000, 1000, 8000, 10000), nil)
	if len(out) != 16000 || toneShare(out[400:], 16000, 1000) < 0.98 || math.Abs(rms(out[400:])/rms(tone(16000, 1000, 16000, 10000))-1) > 0.05 {
		t.Fatalf("8 to 16 kHz: %d samples, share %.3f, level %.0f", len(out), toneShare(out[400:], 16000, 1000), rms(out[400:]))
	}
	down, _ := NewResampler(16000, 8000)
	out = down.Process(tone(16000, 1000, 16000, 10000), nil)
	if len(out) != 8000 || toneShare(out[200:], 8000, 1000) < 0.98 {
		t.Fatalf("16 to 8 kHz: %d samples, share %.3f", len(out), toneShare(out[200:], 8000, 1000))
	}
	// A 6 kHz tone cannot be carried at 8 kHz and must not alias to 2 kHz.
	down, _ = NewResampler(16000, 8000)
	out = down.Process(tone(16000, 6000, 16000, 10000), nil)
	if r := rms(out[200:]); r > 300 {
		t.Fatalf("6 kHz leaks through the 8 kHz resampler at level %.0f", r)
	}
	if r, _ := NewResampler(8000, 8000); r != nil {
		t.Fatal("equal rates need no resampler")
	}
	// Odd-sized blocks give the same result as one block.
	in := tone(16000, 700, 3001, 9000)
	whole, _ := NewResampler(16000, 8000)
	want := whole.Process(in, nil)
	parts, _ := NewResampler(16000, 8000)
	var got []int16
	for _, n := range []int{1, 2, 333, 1000, 665, 1000} {
		got = parts.Process(in[:n], got)
		in = in[n:]
	}
	if len(got) != len(want) {
		t.Fatalf("blocks gave %d samples, one block %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sample %d differs: %d vs %d", i, got[i], want[i])
		}
	}
}

func TestAMRFraming(t *testing.T) {
	for _, wb := range []bool{false, true} {
		for _, octet := range []bool{false, true} {
			var frames []amrFrame
			types := []int{7, 2, 15, 8}
			if wb {
				types = []int{8, 2, 9, 15}
			}
			for i, ft := range types {
				bits, _ := frameBits(wb, ft)
				data := make([]byte, (bits+7)/8)
				for j := range data {
					data[j] = byte(i*31 + j*7)
				}
				if bits%8 != 0 && len(data) > 0 {
					data[len(data)-1] &= 0xFF << (8 - uint(bits%8)) // padding bits are zero
				}
				frames = append(frames, amrFrame{ft: ft, q: true, data: data})
			}
			p := buildAMR(frames, wb, octet)
			back, err := parseAMR(p, wb, octet)
			if err != nil || len(back) != len(frames) {
				t.Fatalf("wb=%v octet=%v: %v (%d frames)", wb, octet, err, len(back))
			}
			for i := range frames {
				if back[i].ft != frames[i].ft || !back[i].q || !bytes.Equal(back[i].data, frames[i].data) {
					t.Fatalf("wb=%v octet=%v frame %d: %+v, want %+v", wb, octet, i, back[i], frames[i])
				}
			}
		}
	}
	// Bandwidth-efficient AMR-WB 12.65: CMR 15, one TOC entry, 253 bits:
	// 4+6+253 = 263 bits, 33 bytes.
	if p := buildAMR([]amrFrame{{ft: 2, q: true, data: make([]byte, 32)}}, true, false); len(p) != 33 || p[0] != 0xF1 || p[1]>>6 != 1 {
		t.Fatalf("bandwidth-efficient layout: %d bytes, % x", len(p), p[:2])
	}
}

// TestLibraryCodecs sends a tone through every codec this host can load.
func TestLibraryCodecs(t *testing.T) {
	for _, name := range []string{"AMR", "AMR-WB", "EVS", "G729", "OPUS", "G722", "PCMA", "PCMU"} {
		t.Run(name, func(t *testing.T) {
			if _, ok := Lookup(name); !ok {
				t.Skipf("%s not available here: %s", name, Missing()[name])
			}
			for _, fmtp := range []string{"", "octet-align=1"} {
				if fmtp != "" && !strings.HasPrefix(name, "AMR") {
					continue
				}
				c, err := New(Format{Name: name, Fmtp: fmtp})
				if err != nil {
					t.Fatal(err)
				}
				rate, n := c.SampleRate(), c.FrameSamples()
				in := tone(rate, 1000, rate, 8000)
				var out []int16
				for i := 0; i+n*4 <= len(in); i += n * 4 { // 4 frames per packet
					p, err := c.Encode(in[i : i+n*4])
					if err != nil {
						t.Fatal(err)
					}
					if out, err = c.Decode(p, out); err != nil {
						t.Fatal(err)
					}
				}
				c.Close()
				tail := out[len(out)/2:]
				share, level := toneShare(tail, rate, 1000), rms(tail)/rms(in)
				// opencore-amrnb's encoder and decoder together play back about
				// 6 dB louder (the same library rtpengine, Asterisk and
				// FreeSWITCH use); every other codec is level-exact.
				hi := 1.6
				if name == "AMR" {
					hi = 2.2
				}
				if share < 0.8 || level < 0.4 || level > hi {
					t.Fatalf("%s (%s): 1 kHz share %.2f, level x%.2f", name, fmtp, share, level)
				}
				t.Logf("%s %s: %d Hz, 1 kHz share %.2f, level x%.2f", name, fmtp, rate, share, level)
			}
		})
	}
	t.Logf("available: %v, missing: %v", Names(), Missing())
}

// TestResamplerResponse: between a wideband and a narrowband leg the whole
// telephone band is kept (3.4 kHz within half a decibel) and what cannot be
// carried is removed instead of folding back: 4.5 kHz at 16 kHz would
// otherwise be heard as 3.5 kHz at 8 kHz, a harsh edge on sibilants.
func TestResamplerResponse(t *testing.T) {
	db := func(got, ref float64) float64 { return 20 * math.Log10(got/ref+1e-12) }
	for _, hz := range []int{300, 1000, 2000, 3000, 3400} {
		down, _ := NewResampler(16000, 8000)
		out := down.Process(tone(16000, hz, 16000, 10000), nil)
		if d := db(rms(out[400:]), rms(tone(8000, hz, 7600, 10000))); math.Abs(d) > 0.5 {
			t.Errorf("16 to 8 kHz changes %d Hz by %.2f dB", hz, d)
		}
		up, _ := NewResampler(8000, 16000)
		out = up.Process(tone(8000, hz, 8000, 10000), nil)
		if d := db(rms(out[800:]), rms(tone(16000, hz, 15200, 10000))); math.Abs(d) > 0.5 {
			t.Errorf("8 to 16 kHz changes %d Hz by %.2f dB", hz, d)
		}
		// The image of the tone above 4 kHz is gone.
		if share := toneShare(out[800:], 16000, hz); share < 0.999 {
			t.Errorf("8 to 16 kHz: only %.4f of the power of a %d Hz tone is the tone", share, hz)
		}
	}
	for _, hz := range []int{4400, 4600, 5000, 6000, 7000, 7900} {
		down, _ := NewResampler(16000, 8000)
		out := down.Process(tone(16000, hz, 16000, 10000), nil)
		if d := db(rms(out[400:]), rms(tone(16000, hz, 16000, 10000))); d > -55 {
			t.Errorf("16 to 8 kHz lets %d Hz fold back at %.1f dB", hz, d)
		}
	}
}

// TestAMRMode: the encoder's mode follows the session's mode-set, the
// configured AMR-WB rate when the session allows every mode, and in both
// cases what the far end says it can receive.
func TestAMRMode(t *testing.T) {
	defer SetAMRWBRate(0)
	for _, c := range []struct {
		name          string
		rate          int // SetAMRWBRate
		wb, octet     bool
		set           []int
		maxKbps, want int
	}{
		{"the VoLTE default", 0, true, false, nil, 0, 2},
		{"the default within a handset's usual limit", 0, true, false, nil, 41, 2},
		{"the top rate, nothing said about bandwidth", 23850, true, false, nil, 0, 8},
		{"the top rate into a 41 kbit/s bearer", 23850, true, false, nil, 41, 8},
		{"23.05 as configured", 23050, true, false, nil, 41, 7},
		{"the same, octet-aligned", 23850, true, true, nil, 41, 8},
		{"a 38 kbit/s limit", 23850, true, false, nil, 38, 6},
		{"the top rate into a 49 kbit/s bearer", 23850, true, false, nil, 49, 8},
		{"a handset sized for 12.65", 23850, true, false, nil, 30, 2},
		{"a mode-set is followed", 23850, true, false, []int{0, 1, 2}, 41, 2},
		{"its highest mode, whatever is configured", 0, true, false, []int{0, 1, 2, 3, 4, 5, 6, 7, 8}, 0, 8},
		{"lowered to fit", 0, true, false, []int{0, 1, 2, 3, 4, 5, 6, 7, 8}, 30, 2},
		{"only modes of the set", 23850, true, false, []int{0, 2, 8}, 38, 2},
		{"nothing fits: the lowest allowed", 23850, true, false, []int{2, 8}, 20, 2},
		{"an unknown rate is the default", 12345, true, false, nil, 0, 2},
		{"AMR: 12.2", 23850, false, false, nil, 0, 7},
		{"AMR into its usual 29 kbit/s", 0, false, false, nil, 29, 7},
		{"AMR with a mode-set", 0, false, false, []int{0, 2, 4}, 0, 4},
		{"AMR lowered to fit", 0, false, false, nil, 24, 4},
	} {
		SetAMRWBRate(c.rate)
		if got := amrMode(c.wb, c.octet, c.set, c.maxKbps); got != c.want {
			t.Errorf("%s: mode %d, want %d", c.name, got, c.want)
		}
	}
}

// TestAMRWBRateOnTheWire: with the codec library, the configured rate and
// the far end's b=AS decide the size of what is sent: 23.05 kbit/s into a
// 41 kbit/s bearer is 59 bytes a packet, a handset sized for 12.65 gets 33,
// and what is sent decodes to the tone that went in.
func TestAMRWBRateOnTheWire(t *testing.T) {
	if _, ok := Lookup("AMR-WB"); !ok {
		t.Skipf("AMR-WB not available here: %s", Missing()["AMR-WB"])
	}
	defer SetAMRWBRate(0)
	SetAMRWBRate(23050)
	in := tone(16000, 1000, 16000, 8000)
	for _, c := range []struct {
		maxKbps, bytes int
	}{{41, 59}, {30, 33}, {0, 59}} {
		enc, err := New(Format{Name: "AMR-WB", ClockRate: 16000, Fmtp: "mode-change-capability=2; max-red=0", MaxKbps: c.maxKbps})
		if err != nil {
			t.Fatal(err)
		}
		dec, _ := New(Format{Name: "AMR-WB", ClockRate: 16000})
		var out []int16
		for i := 0; i+320 <= len(in); i += 320 {
			p, err := enc.Encode(in[i : i+320])
			if err != nil {
				t.Fatal(err)
			}
			if len(p) != c.bytes {
				t.Fatalf("b=AS:%d: %d bytes a packet, want %d", c.maxKbps, len(p), c.bytes)
			}
			if out, err = dec.Decode(p, out); err != nil {
				t.Fatal(err)
			}
		}
		if share := toneShare(out[1600:], 16000, 1000); share < 0.9 {
			t.Fatalf("b=AS:%d: only %.2f of what was decoded is the tone", c.maxKbps, share)
		}
		enc.Close()
		dec.Close()
	}
}
