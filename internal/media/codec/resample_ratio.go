package codec

import "math"

// A causal polyphase FIR for sample-rate ratios other than the original
// 8/16 kHz half-band path. The phase accumulator is integer so splitting
// an RTP stream across arbitrary packet boundaries introduces no drift.
type rationalResampler struct {
	up, down   int
	phase, pos int
	// The history is mirrored so that one convolution reads a contiguous slice.
	history      []int16
	coefficients [][]int64
}

func pcmRateSupported(rate int) bool {
	return rate == 8000 || rate == 16000 || rate == 32000 || rate == 48000
}

func newRationalResampler(from, to int) *rationalResampler {
	a, b := from, to
	for b != 0 {
		a, b = b, a%b
	}
	up, down := to/a, from/a
	// Maintain approximately the same transition band relative to the
	// lower Nyquist frequency even at 48 to 8 kHz decimation.
	taps := 32*max(1, (down+up-1)/up) + 1
	delay := float64(taps-1) / 2
	cutoff := 0.46 * math.Min(1, float64(to)/float64(from))
	r := &rationalResampler{up: up, down: down, history: make([]int16, 2*taps), coefficients: make([][]int64, up)}
	for phase := range up {
		center := delay + float64(phase)/float64(up)
		kernel := make([]float64, taps)
		var sum float64
		for k := range taps {
			x := float64(k) - center
			sinc := 2 * cutoff
			if x != 0 {
				sinc = math.Sin(2*math.Pi*cutoff*x) / (math.Pi * x)
			}
			angle := 2 * math.Pi * float64(k) / float64(taps-1)
			kernel[k] = sinc * (0.42 - 0.5*math.Cos(angle) + 0.08*math.Cos(2*angle))
			sum += kernel[k]
		}
		coefficients := make([]int64, taps)
		for k, weight := range kernel {
			coefficients[k] = int64(math.Round(weight / sum * 32768))
		}
		r.coefficients[phase] = coefficients
	}
	return r
}

func (r *rationalResampler) process(in, out []int16) []int16 {
	taps := len(r.history) / 2
	for _, sample := range in {
		r.pos--
		if r.pos < 0 {
			r.pos = taps - 1
		}
		r.history[r.pos], r.history[r.pos+taps] = sample, sample
		r.phase += r.up
		for r.phase >= r.down {
			r.phase -= r.down
			history := r.history[r.pos : r.pos+taps]
			var acc int64
			for k, weight := range r.coefficients[r.phase] {
				acc += weight * int64(history[k])
			}
			out = append(out, round15(acc))
		}
	}
	return out
}
