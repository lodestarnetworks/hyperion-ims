package video

import (
	"bytes"
	"testing"
)

// TestDepacketizerEmptyNAL: start codes with nothing between them, inside
// a NAL unit's payload, delimit no NAL unit. Each of these packets used to
// panic (index out of range) while the access unit was finished, which
// ended the process from an MRF video conference or a relayed video call.
func TestDepacketizerEmptyNAL(t *testing.T) {
	for _, c := range []struct {
		name string
		p    [][]byte
	}{
		{H264, [][]byte{{0x41, 0, 0, 1, 0, 0, 1, 0x41}}},
		{H264, [][]byte{{0x41, 0, 0, 1, 0, 0, 0, 1, 0x41}}},
		{H264, [][]byte{{0x41, 0, 0, 1, 0, 0, 1}}},
		{H264, [][]byte{{0x18, 0, 4, 0x41, 0, 0, 1}}},                     // STAP-A
		{H264, [][]byte{{0x7c, 0x81, 0, 0, 1, 0, 0, 1}, {0x7c, 0x41, 1}}}, // FU-A
		{H265, [][]byte{{0x02, 0x01, 0, 0, 1, 0, 0, 1, 0x02, 0x01}}},
		{H265, [][]byte{{0x02, 0x01, 0, 0, 1, 0x26}}}, // a one-byte NAL unit
		{VP8, [][]byte{{0x10, 0, 0, 1, 0, 0, 1}}},
	} {
		d := NewDepacketizer(c.name)
		var frame []byte
		var ok bool
		for i, p := range c.p {
			frame, _, ok = d.Push(p, i == len(c.p)-1, 1000, false)
		}
		if !ok || len(frame) == 0 {
			t.Errorf("%s % x: no frame", c.name, c.p)
		}
	}
	if got := nals([]byte{0, 0, 1, 0, 0, 1, 0x41, 0, 0, 0, 1, 0, 0, 1, 0x42}); len(got) != 2 || !bytes.Equal(got[0], []byte{0x41}) || !bytes.Equal(got[1], []byte{0x42}) {
		t.Errorf("nals: % x", got)
	}
}

// FuzzDepacketizer feeds each codec's depacketizer arbitrary payloads: as
// one packet, split in two (fragments of one frame), and repeated across a
// timestamp change. No input may panic.
func FuzzDepacketizer(f *testing.F) {
	for _, seed := range [][]byte{
		{0x41, 0, 0, 1, 0, 0, 1, 0x41},
		{0x41, 0, 0, 1, 0, 0, 0, 1, 0x41},
		{0x18, 0, 4, 0x41, 0, 0, 1},
		{0x7c, 0x81, 0, 0, 1, 0, 0, 1, 0x7c, 0x41, 1},
		{0x02, 0x01, 0, 0, 1, 0, 0, 1, 0x02, 0x01},
		{0x60, 0x01, 0, 2, 0x26, 0x01, 0, 1, 0x26},
		{0x62, 0x01, 0x93, 0xaf, 0x62, 0x01, 0x53, 0, 0, 1},
		{0x90, 0x80, 0x80, 0x01, 0x10, 0x02, 0x9d},
		{0x10, 0, 0, 1, 0, 0, 1},
		{0x80},
		{},
	} {
		for _, name := range []uint8{0, 1, 2} {
			f.Add(name, seed, uint8(len(seed)/2), true)
		}
	}
	f.Fuzz(func(t *testing.T, codec uint8, p []byte, split uint8, marker bool) {
		name := []string{H264, H265, VP8}[int(codec)%3]
		d := NewDepacketizer(name)
		d.Push(p, marker, 1, false)
		k := min(int(split), len(p))
		d.Push(p[:k], false, 2, false)
		d.Push(p[k:], marker, 2, false)
		d.Push(p, false, 3, true)
		d.Push(p[k:], true, 3, false)
	})
}

// TestDepacketizerMemory: a frame that never ends (no marker bit, one
// timestamp) is held up to maxFrame and then dropped; nothing is held for
// a frame already broken, nor for VP8 packets of no frame. 20,000 packets
// of 1400 bytes used to grow each buffer to 27 MiB, without end.
func TestDepacketizerMemory(t *testing.T) {
	const pkts = 20000
	body := make([]byte, 1400)
	held := func(name string, n int) {
		t.Helper()
		if n > maxFrame {
			t.Errorf("%s: %d bytes held, more than %d", name, n, maxFrame)
		}
	}
	h := &h264Depack{}
	for range pkts {
		h.push(append([]byte{0x41}, body...), false, 1, false)
	}
	held("H.264 single NAL units", len(h.au)+len(h.fu))
	h = &h264Depack{}
	h.push(append([]byte{0x7c, 0x85}, body...), false, 1, false)
	for range pkts {
		h.push(append([]byte{0x7c, 0x05}, body...), false, 1, false)
	}
	held("H.264 FU-A", len(h.au)+len(h.fu))
	h = &h264Depack{}
	for range pkts {
		h.push(append([]byte{0x18, 0x05, 0x78, 0x41}, body...), false, 1, false) // STAP-A
	}
	held("H.264 STAP-A", len(h.au)+len(h.fu))
	h5 := &h265Depack{}
	for range pkts {
		h5.push(append([]byte{0x02, 0x01}, body...), false, 1, false)
	}
	held("H.265 single NAL units", len(h5.au)+len(h5.fu))
	h5 = &h265Depack{}
	h5.push(append([]byte{0x62, 0x01, 0x81}, body...), false, 1, false)
	for range pkts {
		h5.push(append([]byte{0x62, 0x01, 0x01}, body...), false, 1, false)
	}
	held("H.265 fragmentation units", len(h5.au)+len(h5.fu))
	h5 = &h265Depack{}
	for range pkts {
		h5.push(append([]byte{0x02, 0x01}, body...), false, 1, true)
	}
	if len(h5.au) > 0 {
		t.Errorf("H.265: %d bytes held for a broken frame", len(h5.au))
	}
	v := &vp8Depack{}
	v.push(append([]byte{0x10}, body...), false, 1, false)
	for range pkts {
		v.push(append([]byte{0x00}, body...), false, 1, false)
	}
	held("VP8, one frame", len(v.frame))
	v = &vp8Depack{}
	for i := range pkts {
		v.push(append([]byte{0x00}, body...), true, uint32(i), false)
	}
	if len(v.frame) > 0 {
		t.Errorf("VP8: %d bytes held of packets that start no frame", len(v.frame))
	}
	// A frame dropped for its size does not stop the next one.
	frame, _, ok := h.push([]byte{0x65, 0x88}, true, 2, false)
	if !ok || len(frame) != 6 {
		t.Errorf("H.264 after a dropped frame: %v, % x", ok, frame)
	}
	if frame, _, ok := v.push([]byte{0x10, 0x10, 0x02, 0x9d}, true, 99999, false); !ok || len(frame) != 3 {
		t.Errorf("VP8 after packets of no frame: %v, % x", ok, frame)
	}
	if frame, _, ok := v.push([]byte{0x00, 0x10, 0x02, 0x9d}, true, 100000, false); ok {
		t.Errorf("VP8: a frame without its first packet: % x", frame)
	}
}

// TestDepacketizerFrames: frames as the encoders make them still come out
// whole, one after another.
func TestDepacketizerFrames(t *testing.T) {
	au := append(append([]byte{0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, 0, 0, 0, 1, 0x68, 0xce}, 0, 0, 0, 1, 0x65), make([]byte, 5000)...)
	vp8 := append([]byte{0x10, 0x02, 0x9d, 0x01, 0x2a}, make([]byte, 5000)...)
	for _, c := range []struct {
		name  string
		frame []byte
	}{{H264, au}, {VP8, vp8}} {
		d := NewDepacketizer(c.name)
		for f := range 3 {
			pkts := Packetize(c.name, c.frame, uint16(f))
			var got []byte
			var ok bool
			for i, p := range pkts {
				got, _, ok = d.Push(p, i == len(pkts)-1, uint32(f*3000), false)
			}
			if !ok || !bytes.Equal(got, c.frame) {
				t.Fatalf("%s frame %d: %v, %d bytes of %d", c.name, f, ok, len(got), len(c.frame))
			}
		}
	}
}
