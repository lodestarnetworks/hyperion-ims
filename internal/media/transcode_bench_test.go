package media

import (
	"encoding/binary"
	"math"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// packets encodes one second of speech-band tones as 20 ms RTP packets.
func benchPackets(b *testing.B, name string, pt uint8, clock int) [][]byte {
	c, err := codec.New(codec.Format{Name: name})
	if err != nil {
		b.Skip(err)
	}
	defer c.Close()
	rate := c.SampleRate()
	per := rate / 50
	var out [][]byte
	for i := 0; i < 50; i++ {
		pcm := make([]int16, per)
		for j := range pcm {
			n := float64(i*per + j)
			pcm[j] = int16(5000*math.Sin(2*math.Pi*440*n/float64(rate)) + 2000*math.Sin(2*math.Pi*1700*n/float64(rate)))
		}
		payload, err := c.Encode(pcm)
		if err != nil {
			b.Fatal(err)
		}
		p := make([]byte, 12+len(payload))
		p[0], p[1] = 0x80, pt
		binary.BigEndian.PutUint16(p[2:], uint16(i))
		binary.BigEndian.PutUint32(p[4:], uint32(i*per*clock/rate))
		copy(p[12:], payload)
		out = append(out, p)
	}
	return out
}

// BenchmarkTranscode runs both directions of one call per iteration (20 ms
// of audio each way) and reports how many calls one core can carry.
func BenchmarkTranscode(b *testing.B) {
	type side struct {
		name  string
		pt    uint8
		clock int
	}
	pcma := side{"PCMA", 8, 8000}
	for _, other := range []side{{"AMR-WB", 104, 16000}, {"AMR", 97, 8000}, {"OPUS", 111, 48000}, {"G729", 18, 8000}, {"G722", 9, 8000}, {"PCMU", 0, 8000}} {
		b.Run(other.name+"-PCMA", func(b *testing.B) {
			if _, ok := codec.Lookup(other.name); !ok {
				b.Skip("not available")
			}
			fromOther := benchPackets(b, other.name, other.pt, other.clock)
			fromPCMA := benchPackets(b, "PCMA", pcma.pt, pcma.clock)
			cOther := sdp.Codec{PT: itoa(int(other.pt)), Name: other.name, Rate: other.clock}
			cPCMA := sdp.Codec{PT: "8", Name: "PCMA", Rate: 8000}
			x1, err := newXcoder(cOther, cPCMA, nil, nil, 20)
			if err != nil {
				b.Fatal(err)
			}
			x2, err := newXcoder(cPCMA, cOther, nil, nil, 20)
			if err != nil {
				b.Fatal(err)
			}
			defer x1.close()
			defer x2.close()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if len(x1.process(fromOther[i%50])) == 0 && i%50 != 0 {
					b.Fatal("no output")
				}
				x2.process(fromPCMA[i%50])
			}
			perCall := b.Elapsed().Seconds() / float64(b.N) // seconds of CPU per 20 ms of call
			b.ReportMetric(0.020/perCall, "calls/core")
		})
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	s := ""
	for v > 0 {
		s = string(rune('0'+v%10)) + s
		v /= 10
	}
	return s
}
