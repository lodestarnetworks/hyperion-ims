//go:build cgo && linux

package codec

import (
	"fmt"
	"math"
	"os"
	"testing"
)

func integrationEVSPlugin(t *testing.T) string {
	t.Helper()
	path := os.Getenv("HYPERION_EVS_TEST_PLUGIN")
	if path == "" {
		t.Skip("set HYPERION_EVS_TEST_PLUGIN to exercise an installed EVS codec")
	}
	return path
}

func TestInstalledLegacyAdapter(t *testing.T) {
	path := integrationEVSPlugin(t)
	if err := LoadPlugins([]string{path}); err != nil {
		t.Fatal(err)
	}
	defer UnregisterPlugin("EVS")
	if !EVSFull() {
		t.Fatalf("real EVS unavailable: %v", Missing())
	}
	for _, rate := range evsRates {
		t.Run(fmt.Sprint(rate), func(t *testing.T) { verifyLegacyAudio(t, fmt.Sprintf("br=%g;bw=wb", float64(rate)/1000), rate, false) })
	}
	for index, rate := range amrWBRates {
		t.Run(fmt.Sprintf("io%d", rate), func(t *testing.T) {
			verifyLegacyAudio(t, fmt.Sprintf("evs-mode-switch=1;mode-set=%d", index), rate, true)
		})
	}
}
func verifyLegacyAudio(t *testing.T, fmtp string, rate int, ioMode bool) {
	c, err := New(Format{Name: "EVS", Fmtp: fmtp})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	x, ok := c.(*evsPlus)
	if !ok {
		t.Fatalf("wrong codec %T", c)
	}
	var re, im, energy float64
	n := 0
	const f = 697.0
	for j := 0; j < 55; j++ {
		pcm := make([]int16, c.FrameSamples())
		for k := range pcm {
			pcm[k] = int16(8800 * math.Sin(2*math.Pi*f*float64(j*len(pcm)+k)/float64(c.SampleRate())))
		}
		wire, err := c.Encode(pcm)
		if err != nil {
			t.Fatal(err)
		}
		frames, _, err := parseEVSPayload(wire, x.hfOnly)
		if err != nil || len(frames) != 1 || frames[0].io != ioMode {
			t.Fatalf("wrong frame: %v", err)
		}
		if rate != 5900 && frames[0].bits() != rate/50 {
			t.Fatalf("got %d bits want %d", frames[0].bits(), rate/50)
		}
		output, err := c.Decode(wire, nil)
		if err != nil || len(output) != c.FrameSamples() {
			t.Fatalf("decode: %v", err)
		}
		if j < 10 {
			continue
		}
		for k, v := range output {
			phase := 2 * math.Pi * f * float64(j*len(output)+k) / float64(c.SampleRate())
			a := float64(v)
			re += a * math.Cos(phase)
			im += a * math.Sin(phase)
			energy += a * a
			n++
		}
	}
	rms := math.Sqrt(energy / float64(n))
	coh := 2 * (re*re + im*im) / (float64(n) * energy)
	t.Logf("mode=%d io=%v rms=%.0f fundamental_fraction=%.3f", rate, ioMode, rms, coh)
	if !(rms > 500 && coh > 0.35) {
		t.Fatalf("decoded signal does not reproduce source tone")
	}
}
func TestInstalledLegacyFullband(t *testing.T) {
	if err := LoadPlugins([]string{integrationEVSPlugin(t)}); err != nil {
		t.Fatal(err)
	}
	defer UnregisterPlugin("EVS")
	c, err := New(Format{Name: "EVS", Fmtp: "hf-only=1;cmr=-1;br=64;bw=nb-fb"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.SampleRate() != 48000 {
		t.Fatalf("PCM only %d Hz", c.SampleRate())
	}
	freqs := []float64{1000, 5000, 11000, 17000}
	amps := make([]complex128, len(freqs))
	n := 0
	for j := 0; j < 145; j++ {
		pcm := make([]int16, c.FrameSamples())
		for k := range pcm {
			v := 0.
			for _, f := range freqs {
				v += 3500 * math.Sin(2*math.Pi*f*float64(j*len(pcm)+k)/48000)
			}
			pcm[k] = int16(v)
		}
		payload, e := c.Encode(pcm)
		if e != nil || len(payload) != 161 {
			t.Fatalf("wire size=%d error=%v", len(payload), e)
		}
		decoded, e := c.Decode(payload, nil)
		if e != nil || len(decoded) != 960 {
			t.Fatalf("decoded %d %v", len(decoded), e)
		}
		if j < 20 {
			continue
		}
		n += len(decoded)
		for k, y := range decoded {
			for i, f := range freqs {
				s, co := math.Sincos(2 * math.Pi * f * float64(j*len(decoded)+k) / 48000)
				amps[i] += complex(float64(y)*co, float64(y)*s)
			}
		}
	}
	for i, a := range amps {
		gain := 2 * math.Hypot(real(a), imag(a)) / float64(n)
		t.Logf("frequency %.0f amplitude %.0f", freqs[i], gain)
		if gain < 40 {
			t.Fatalf("missing expected frequency")
		}
	}
}
