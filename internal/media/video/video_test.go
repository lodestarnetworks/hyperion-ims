package video

import (
	"encoding/binary"
	"math"
	"os"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
)

func init() {
	if d := os.Getenv("HYPERION_CODEC_DIR"); d != "" {
		codec.SetLibraryDirs(strings.Split(d, ":"))
	}
}

// scene is frame i of a moving test picture.
func scene(w, h, i int) *Picture {
	p := &Picture{W: w, H: h, Y: make([]byte, w*h), U: make([]byte, (w/2)*(h/2)), V: make([]byte, (w/2)*(h/2))}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			v := (x*255/w + y*128/h + i*3) % 256
			if x > 40+i*2 && x < 120+i*2 && y > 60 && y < 160 {
				v = 230
			}
			p.Y[y*w+x] = byte(v)
		}
	}
	for j := range p.U {
		p.U[j], p.V[j] = byte(100+i%50), byte(150-i%40)
	}
	return p
}

func psnr(a, b *Picture) float64 {
	if a.W != b.W || a.H != b.H {
		return 0
	}
	var se float64
	for i := range a.Y {
		d := float64(a.Y[i]) - float64(b.Y[i])
		se += d * d
	}
	if se == 0 {
		return 99
	}
	return 10 * math.Log10(255*255/(se/float64(len(a.Y))))
}

func rtp(pt uint8, seq uint16, ts, ssrc uint32, marker bool, payload []byte) []byte {
	b := make([]byte, 12+len(payload))
	b[0], b[1] = 0x80, pt
	if marker {
		b[1] |= 0x80
	}
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[4:], ts)
	binary.BigEndian.PutUint32(b[8:], ssrc)
	copy(b[12:], payload)
	return b
}

func need(t *testing.T, names ...string) {
	for _, n := range names {
		if ok, why := Supported(n); !ok {
			t.Skipf("%s not available here: %s", n, why)
		}
	}
}

// translate sends 60 frames of the scene encoded in `from` through a
// transcoder to `to`, decodes the output and compares it with the
// original; drop loses one input packet in the middle.
func translate(t *testing.T, from, to string, drop bool) {
	const w, h = 320, 240
	enc, err := NewEncoder(from, w, h, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	x, err := NewTranscoder(Format{Name: from, PT: 96}, Format{Name: to, PT: 97}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	dec, err := NewDecoder(to)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	dp := newDepack(to)
	var seq uint16 = 1000
	var picID uint16
	decoded, worst, outKeys := 0, 99.0, 0
	dropped := false
	sawPLI, forceNext := false, false
	recovered := 99.0 // worst PSNR of the last 15 frames
	for i := 0; i < 60; i++ {
		src := scene(w, h, i)
		ts := uint32(90000 + i*3000)
		frame, key, err := enc.Encode(src, ts, i == 0 || forceNext)
		forceNext = false
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && !key {
			t.Fatal("the first frame is not a keyframe")
		}
		payloads := Packetize(from, frame, picID)
		picID++
		for j, p := range payloads {
			pkt := rtp(96, seq, ts, 0xABCD, j == len(payloads)-1, p)
			seq++
			if drop && i == 30 && j == 0 && !dropped {
				dropped = true
				continue
			}
			for _, o := range x.Process(pkt) {
				if len(o) > 12+MTU {
					t.Fatalf("output packet of %d bytes", len(o))
				}
				if o[1]&0x7F != 97 || binary.BigEndian.Uint32(o[4:]) != ts {
					t.Fatalf("output header % x", o[:12])
				}
				f, k, ok := dp.push(o[12:], o[1]&0x80 != 0, ts, false)
				if !ok {
					continue
				}
				if k {
					outKeys++
				}
				pic, err := dec.Decode(f)
				if err != nil {
					t.Fatalf("frame %d: decoding the output: %v", i, err)
				}
				if pic == nil {
					continue
				}
				decoded++
				q := psnr(src, pic)
				if i >= 5 && q < worst {
					worst = q
				}
				if i >= 45 && q < recovered {
					recovered = q
				}
			}
		}
		if fb := x.Feedback(); fb != nil {
			if !KeyframeRequested(fb) || binary.BigEndian.Uint32(fb[16:]) != 0xABCD {
				t.Fatalf("feedback % x", fb)
			}
			sawPLI = true
			forceNext = true // the sender answers with a keyframe
		}
	}
	t.Logf("%s → %s (loss %v): %d frames out, %d keyframes, worst PSNR %.1f dB, last 15 frames %.1f dB, dropped %d",
		from, to, drop, decoded, outKeys, worst, recovered, x.Dropped.Load())
	if drop {
		// The transcoder asks its sender for a keyframe; its own output
		// lost nothing, so it needs none.
		if !sawPLI {
			t.Fatal("a lost packet did not make the transcoder ask for a keyframe")
		}
		if decoded < 50 || recovered < 28 {
			t.Fatalf("%d frames came out; after recovery %.1f dB", decoded, recovered)
		}
		return
	}
	if decoded < 58 || worst < 28 {
		t.Fatalf("%d frames decoded, worst PSNR %.1f dB", decoded, worst)
	}
	// The receiver asks for a keyframe: the next output frame is one.
	before := x.Keyframes.Load()
	x.RequestKeyframe()
	frame, _, _ := enc.Encode(scene(w, h, 61), 90000+61*3000, false)
	payloads := Packetize(from, frame, picID)
	for j, p := range payloads {
		x.Process(rtp(96, seq, 90000+61*3000, 0xABCD, j == len(payloads)-1, p))
		seq++
	}
	if x.Keyframes.Load() != before+1 {
		t.Fatal("a requested keyframe was not made")
	}
}

func TestTranscodeVP8ToH264(t *testing.T) {
	need(t, VP8, H264)
	translate(t, VP8, H264, false)
	translate(t, VP8, H264, true)
}

func TestTranscodeH264ToVP8(t *testing.T) {
	need(t, VP8, H264)
	translate(t, H264, VP8, false)
	translate(t, H264, VP8, true)
}

// TestH264Packetization: FU-A fragments rebuild the NAL unit; STAP-A is
// split.
func TestH264Packetization(t *testing.T) {
	big := make([]byte, 3000)
	big[0] = 0x65 // IDR slice
	for i := 1; i < len(big); i++ {
		big[i] = byte(i)
	}
	au := append(append(append([]byte{}, startCode...), 0x67, 1, 2, 3), append(startCode, big...)...)
	pkts := h264Pack(au, MTU)
	if len(pkts) != 4 || pkts[0][0] != 0x67 || pkts[1][0]&0x1F != 28 || pkts[1][1] != 0x85 || pkts[3][1] != 0x45 {
		t.Fatalf("packets: %d, % x", len(pkts), pkts[1][:2])
	}
	var d h264Depack
	var got []byte
	for i, p := range pkts {
		if f, key, ok := d.push(p, i == len(pkts)-1, 1, false); ok {
			if !key {
				t.Fatal("an IDR access unit is not a keyframe")
			}
			got = f
		}
	}
	if string(got) != string(au) {
		t.Fatalf("access unit differs: %d vs %d bytes", len(got), len(au))
	}
	stap := []byte{24, 0, 3, 0x67, 9, 9, 0, 2, 0x68, 7}
	if f, _, ok := (&h264Depack{}).push(stap, true, 5, false); !ok || len(nals(f)) != 2 {
		t.Fatalf("STAP-A: % x", f)
	}
}

func TestTranscodeH265(t *testing.T) {
	need(t, H265, VP8, H264)
	translate(t, H265, VP8, false)
	translate(t, VP8, H265, false)
	translate(t, H264, H265, true)
	translate(t, H265, H264, true)
}

// TestH265Packetization: fragmentation units rebuild the NAL unit with its
// two-byte header; aggregation packets are split.
func TestH265Packetization(t *testing.T) {
	big := make([]byte, 3000)
	big[0], big[1] = 19<<1, 1 // IDR_W_RADL
	for i := 2; i < len(big); i++ {
		big[i] = byte(i)
	}
	vps := []byte{32 << 1, 1, 0xAA, 0xBB}
	au := append(append(append([]byte{}, startCode...), vps...), append(startCode, big...)...)
	pkts := h265Pack(au, MTU)
	if len(pkts) != 4 || pkts[0][0] != 32<<1 || pkts[1][0]>>1&0x3F != 49 || pkts[1][2] != 0x80|19 || pkts[3][2] != 0x40|19 {
		t.Fatalf("packets: %d, % x", len(pkts), pkts[1][:3])
	}
	var d h265Depack
	var got []byte
	for i, p := range pkts {
		if f, key, ok := d.push(p, i == len(pkts)-1, 1, false); ok {
			if !key {
				t.Fatal("an IDR access unit is not a keyframe")
			}
			got = f
		}
	}
	if string(got) != string(au) {
		t.Fatalf("access unit differs: %d vs %d bytes", len(got), len(au))
	}
	ap := []byte{48 << 1, 1, 0, 4, 32 << 1, 1, 9, 9, 0, 3, 34 << 1, 1, 7}
	if f, key, ok := (&h265Depack{}).push(ap, true, 5, false); !ok || key || len(nals(f)) != 2 {
		t.Fatalf("aggregation packet: % x", f)
	}
	// A fragment whose start was lost spoils the access unit.
	if _, _, ok := (&h265Depack{}).push(pkts[2], true, 9, false); ok {
		t.Fatal("a fragment without its start made a frame")
	}
}
