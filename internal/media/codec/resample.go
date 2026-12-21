package codec

import (
	"fmt"
	"math"
)

// Resampler converts between the supported PCM rates. For narrowband and
// wideband codecs it uses a 79-tap Kaiser-windowed sinc low-pass filter:
// flat to 3.4 kHz, 6 dB down at 3.85 kHz and 70 dB down from 4.3 kHz, so a
// narrowband leg keeps the whole telephone band of a wideband one and
// nothing above it folds back into the speech (a shorter filter lets
// sibilance alias, which is heard as a harsh edge on "s" sounds). It works
// on blocks in fixed point: going up, the filter is split into its even
// and odd phases so the inserted zeros are never multiplied.
type Resampler struct {
	rational *rationalResampler
	up       bool
	odd      bool    // down: a sample is waiting for its pair
	hist     []int32 // input history
	work     []int32
}

const (
	resampleTaps   = 79
	resampleCutoff = 3850.0 / 16000 // cycles per sample at 16 kHz
	resampleBeta   = 6.76           // Kaiser window for 70 dB
)

// halfBand holds the filter in Q15, with unity gain at DC.
var halfBand, hEven, hOdd = func() ([]int64, []int64, []int64) {
	h := make([]float64, resampleTaps)
	fc, m := resampleCutoff, float64(resampleTaps-1)
	i0 := besselI0(resampleBeta)
	sum := 0.0
	for n := range h {
		x := float64(n) - m/2
		sinc := 2 * fc
		if x != 0 {
			sinc = math.Sin(2*math.Pi*fc*x) / (math.Pi * x)
		}
		r := 2 * x / m
		h[n] = sinc * besselI0(resampleBeta*math.Sqrt(1-r*r)) / i0
		sum += h[n]
	}
	q := make([]int64, resampleTaps)
	var even, odd []int64
	// Each phase used going up is given exactly twice unity gain (the
	// inserted zeros halve it), so a steady level has no ripple at the
	// new sample rate.
	var se, so float64
	for n := range h {
		if n%2 == 0 {
			se += h[n]
		} else {
			so += h[n]
		}
	}
	for n := range h {
		q[n] = int64(math.Round(h[n] / sum * 32768))
		if n%2 == 0 {
			even = append(even, int64(math.Round(h[n]/se*32768)))
		} else {
			odd = append(odd, int64(math.Round(h[n]/so*32768)))
		}
	}
	return q, even, odd
}()

// besselI0 is the modified Bessel function of the first kind, order zero.
func besselI0(x float64) float64 {
	sum, term := 1.0, 1.0
	for n := 1; n < 64; n++ {
		term *= (x / 2) / float64(n)
		sum += term * term
		if term*term < 1e-18*sum {
			break
		}
	}
	return sum
}

// NewResampler returns a resampler between two rates, or nil when they are
// equal.
func NewResampler(from, to int) (*Resampler, error) {
	switch {
	case from == to:
		return nil, nil
	case from == 8000 && to == 16000:
		return &Resampler{up: true, hist: make([]int32, len(hEven)-1)}, nil
	case from == 16000 && to == 8000:
		return &Resampler{hist: make([]int32, resampleTaps-1)}, nil
	}
	if pcmRateSupported(from) && pcmRateSupported(to) {
		return &Resampler{rational: newRationalResampler(from, to)}, nil
	}
	return nil, fmt.Errorf("codec: cannot resample %d Hz to %d Hz", from, to)
}

func round15(acc int64) int16 {
	return clamp16(int32((acc + 1<<14) >> 15))
}

// Process appends the resampled input to out.
func (r *Resampler) Process(in []int16, out []int16) []int16 {
	if r == nil {
		return append(out, in...)
	}
	if r.rational != nil {
		return r.rational.process(in, out)
	}
	h := len(r.hist)
	r.work = append(r.work[:0], r.hist...)
	for _, s := range in {
		r.work = append(r.work, int32(s))
	}
	w := r.work
	if r.up {
		// For each input sample x[p]: y[2p] from the even taps, y[2p+1]
		// from the odd ones.
		for p := h; p < len(w); p++ {
			var e, o int64
			for k, c := range hEven {
				e += c * int64(w[p-k])
			}
			for k, c := range hOdd {
				o += c * int64(w[p-k])
			}
			out = append(out, round15(e), round15(o))
		}
	} else {
		// Keep every other filtered sample: the one completing each pair
		// (the first of this block when one was left waiting).
		start, waiting := h+1, 0
		if r.odd {
			start, waiting = h, 1
		}
		for p := start; p < len(w); p += 2 {
			var acc int64
			for k, c := range halfBand {
				acc += c * int64(w[p-k])
			}
			out = append(out, round15(acc))
		}
		r.odd = (waiting+len(in))%2 == 1
	}
	copy(r.hist, w[len(w)-h:])
	return out
}
