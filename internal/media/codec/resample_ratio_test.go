package codec

import (
	"fmt"
	"math"
	"slices"
	"testing"
)

func TestEVSResampling(t *testing.T) {
	rates := []int{8000, 16000, 32000, 48000}
	for _, from := range rates {
		for _, to := range rates {
			t.Run(fmt.Sprintf("%d_to_%d", from, to), func(t *testing.T) {
				input := tone(from, 1000, from/2, 9000)
				r, err := NewResampler(from, to)
				if err != nil {
					t.Fatal(err)
				}
				output := r.Process(input, nil)
				if len(output) != to/2 || toneShare(output[to/100:], to, 1000) < 0.95 {
					t.Fatal("wrong length or passband signal")
				}
				r, _ = NewResampler(from, to)
				var blocks []int16
				for i := 0; i < len(input); i += 17 {
					blocks = r.Process(input[i:min(i+17, len(input))], blocks)
				}
				if !slices.Equal(output, blocks) {
					t.Fatal("packet boundaries changed the output")
				}
				if from <= to {
					return
				}
				stop := int((float64(to)/2 + float64(from)/2) / 2)
				r, _ = NewResampler(from, to)
				atten := r.Process(tone(from, stop, from/2, 9000), nil)[to/100:]
				var energy float64
				for _, v := range atten {
					energy += float64(v) * float64(v)
				}
				if rms := math.Sqrt(energy / float64(len(atten))); rms > 80 {
					t.Fatalf("aliased %d Hz, RMS %.1f", stop, rms)
				}
			})
		}
	}
}
