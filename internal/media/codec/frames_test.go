package codec

import (
	"errors"
	"testing"
	"time"
)

// noData is an AMR payload of n table of contents entries for frames
// that carry nothing (NO_DATA, frame type 15), with no room for more.
func noData(n int, octet bool) []byte {
	if octet {
		p := []byte{0xF0}
		for i := range n {
			b := byte(15<<3 | 0x04)
			if i < n-1 {
				b |= 0x80
			}
			p = append(p, b)
		}
		return p
	}
	w := &bitWriter{}
	w.write(15, 4)
	for i := range n {
		e := 15<<1 | 1
		if i < n-1 {
			e |= 0x20
		}
		w.write(e, 6)
	}
	return w.p
}

// TestPayloadFrameLimit: a payload holds at most 240 ms of frames. A
// 1400-byte payload of NO_DATA entries used to decode to 1866 frames
// (37 s of audio), translated into 1866 packets.
func TestPayloadFrameLimit(t *testing.T) {
	for _, wb := range []bool{false, true} {
		for _, octet := range []bool{false, true} {
			if f, err := parseAMR(noData(12, octet), wb, octet); err != nil || len(f) != 12 {
				t.Errorf("wb=%v octet=%v: 12 frames: %v, %d", wb, octet, err, len(f))
			}
			for _, n := range []int{13, 1400, 1866} {
				if f, err := parseAMR(noData(n, octet), wb, octet); !errors.Is(err, errTooManyFrames) {
					t.Errorf("wb=%v octet=%v: %d frames: %v, %d", wb, octet, n, err, len(f))
				}
			}
		}
	}
	// EVS Header-Full: a ToC byte per frame (F bit 0x40), NO_DATA in
	// AMR-WB IO mode (0x20 | 15).
	evs := func(n int) []byte {
		var p []byte
		for i := range n {
			b := byte(0x20 | 15)
			if i < n-1 {
				b |= 0x40
			}
			p = append(p, b)
		}
		return p
	}
	if f, _, err := parseEVSPayload(evs(12), true); err != nil || len(f) != 12 {
		t.Errorf("EVS, 12 frames: %v, %d", err, len(f))
	}
	for _, n := range []int{13, 1400} {
		if f, _, err := parseEVSPayload(evs(n), true); !errors.Is(err, errTooManyFrames) {
			t.Errorf("EVS, %d frames: %v, %d", n, err, len(f))
		}
	}
	// Through the codec, where there is one.
	if c, err := New(Format{Name: "AMR", ClockRate: 8000}); err == nil {
		defer c.Close()
		if pcm, err := c.Decode(noData(1400, false), nil); err == nil || len(pcm) != 0 {
			t.Errorf("AMR decoded %d samples of a 1400-entry payload (%v)", len(pcm), err)
		}
		if pcm, err := c.Decode(noData(12, false), nil); err != nil || len(pcm) != 12*160 {
			t.Errorf("AMR, 12 frames: %d samples (%v)", len(pcm), err)
		}
	}
}

// TestG729PayloadLengths: frames of 10 bytes and at most one 2-byte
// comfort noise frame at the end (RFC 3551 section 4.5.6). A 1-byte
// remainder used to be given to the library as a comfort noise frame,
// which reads 2 bytes: one past the payload.
func TestG729PayloadLengths(t *testing.T) {
	c, err := New(Format{Name: "G729", ClockRate: 8000})
	if err != nil {
		t.Skip(err)
	}
	for _, n := range []int{1, 3, 9, 11, 21, 25 * 10} {
		if pcm, err := c.Decode(make([]byte, n), nil); err == nil {
			t.Errorf("%d bytes: %d samples", n, len(pcm))
		}
	}
	for n, want := range map[int]int{2: 80, 10: 80, 12: 160, 20: 160, 240: 1920, 242: 2000} {
		if pcm, err := c.Decode(make([]byte, n), nil); err != nil || len(pcm) != want {
			t.Errorf("%d bytes: %d samples (%v), want %d", n, len(pcm), err, want)
		}
	}
	c.Close()
	if _, err := c.Decode(make([]byte, 10), nil); err == nil {
		t.Error("a closed G.729 decoded")
	}
	if _, err := c.Encode(make([]int16, 80)); err == nil {
		t.Error("a closed G.729 encoded")
	}
}

// TestClosedOpus: a closed Opus codec refuses work rather than handing
// the library a freed state.
func TestClosedOpus(t *testing.T) {
	c, err := New(Format{Name: "OPUS", ClockRate: 48000})
	if err != nil {
		t.Skip(err)
	}
	if b, err := c.Encode(nil); err != nil || len(b) != 0 {
		t.Errorf("no audio encoded to %d bytes (%v)", len(b), err)
	}
	c.Close()
	if _, err := c.Decode([]byte{0xF8, 0xFF, 0xFE}, nil); err == nil {
		t.Error("a closed Opus decoded")
	}
	if _, err := c.Encode(make([]int16, 320)); err == nil {
		t.Error("a closed Opus encoded")
	}
}

// TestPace: a stream decodes what plays in real time (and a quarter
// more), after a two-second burst, and nothing beyond.
func TestPace(t *testing.T) {
	t0 := time.Now()
	var p Pace
	// Twenty minutes of 20 ms packets, a little early (a fast clock) and
	// in bursts (a network that held them back).
	now := t0
	for i := range 60000 {
		if i%50 == 0 {
			now = now.Add(time.Second / 2)
		}
		if !p.Allow(now) {
			t.Fatalf("packet %d of a call's stream refused", i)
		}
		p.Spend(160, 8000)
		if i%50 == 49 {
			now = now.Add(time.Second/2 - 5*time.Millisecond)
		}
	}
	// Packets of 240 ms as fast as they come: two seconds, and then what
	// the time that passes allows.
	var q Pace
	decoded := time.Duration(0)
	for i := range 10000 {
		now := t0.Add(time.Duration(i) * time.Millisecond) // 1000 a second for 10 s
		if q.Allow(now) {
			q.Spend(240*8, 8000)
			decoded += 240 * time.Millisecond
		}
	}
	if limit := 2*time.Second + 10*time.Second*5/4 + 240*time.Millisecond; decoded > limit {
		t.Fatalf("decoded %v in 10 s, more than %v", decoded, limit)
	}
	// Tiny packets count as 2.5 ms each.
	var r Pace
	n := 0
	for r.Allow(t0) {
		r.Spend(1, 8000)
		n++
	}
	if n > 801 {
		t.Fatalf("%d one-sample packets at once", n)
	}
}
