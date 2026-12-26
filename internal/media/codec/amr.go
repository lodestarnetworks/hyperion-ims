package codec

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
)

// AMR and AMR-WB RTP payloads (RFC 4867): a codec mode request, a table of
// contents and the speech frames, either octet-aligned or packed
// bit-by-bit (bandwidth-efficient, the VoLTE default). The codec libraries
// take and give frames in the storage format of RFC 4867 section 5: one
// header byte (frame type, quality) and the speech bits padded to octets.

// Speech bits per frame type; frame types not listed carry no speech.
var (
	amrNBBits = map[int]int{0: 95, 1: 103, 2: 118, 3: 134, 4: 148, 5: 159, 6: 204, 7: 244, 8: 39, 15: 0}
	amrWBBits = map[int]int{0: 132, 1: 177, 2: 253, 3: 285, 4: 317, 5: 365, 6: 397, 7: 461, 8: 477, 9: 40, 14: 0, 15: 0}
)

// amrFrame is one frame of a payload: type, quality and speech bits
// (left-aligned, octet-padded).
type amrFrame struct {
	ft   int
	q    bool
	data []byte
}

func frameBits(wb bool, ft int) (int, bool) {
	if wb {
		b, ok := amrWBBits[ft]
		return b, ok
	}
	b, ok := amrNBBits[ft]
	return b, ok
}

// bitReader reads big-endian bit fields.
type bitReader struct {
	p   []byte
	pos int
}

func (r *bitReader) read(n int) (int, error) {
	if r.pos+n > len(r.p)*8 {
		return 0, errors.New("amr: payload too short")
	}
	v := 0
	for i := 0; i < n; i++ {
		v = v<<1 | int(r.p[(r.pos+i)/8]>>(7-uint((r.pos+i)%8)))&1
	}
	r.pos += n
	return v, nil
}

type bitWriter struct {
	p   []byte
	pos int
}

func (w *bitWriter) write(v, n int) {
	for i := n - 1; i >= 0; i-- {
		if w.pos/8 >= len(w.p) {
			w.p = append(w.p, 0)
		}
		if v>>uint(i)&1 == 1 {
			w.p[w.pos/8] |= 1 << (7 - uint(w.pos%8))
		}
		w.pos++
	}
}

// parseAMR splits an RTP payload into frames.
func parseAMR(p []byte, wb, octet bool) ([]amrFrame, error) {
	r := &bitReader{p: p}
	type toc struct {
		ft int
		q  bool
	}
	var tocs []toc
	if octet {
		r.pos = 8 // CMR and reserved bits
		for {
			b, err := r.read(8)
			if err != nil {
				return nil, err
			}
			tocs = append(tocs, toc{ft: b >> 3 & 0x0F, q: b>>2&1 == 1})
			if len(tocs) > maxFrames {
				return nil, errTooManyFrames
			}
			if b&0x80 == 0 {
				break
			}
		}
	} else {
		if _, err := r.read(4); err != nil { // CMR
			return nil, err
		}
		for {
			e, err := r.read(6)
			if err != nil {
				return nil, err
			}
			tocs = append(tocs, toc{ft: e >> 1 & 0x0F, q: e&1 == 1})
			if len(tocs) > maxFrames {
				return nil, errTooManyFrames
			}
			if e&0x20 == 0 {
				break
			}
		}
	}
	frames := make([]amrFrame, 0, len(tocs))
	for _, t := range tocs {
		bits, ok := frameBits(wb, t.ft)
		if !ok {
			return nil, fmt.Errorf("amr: frame type %d", t.ft)
		}
		w := &bitWriter{p: make([]byte, 0, (bits+7)/8)}
		for left := bits; left > 0; {
			n := min(left, 16)
			v, err := r.read(n)
			if err != nil {
				return nil, err
			}
			w.write(v, n)
			left -= n
		}
		if octet && r.pos%8 != 0 {
			r.pos += 8 - r.pos%8
		}
		frames = append(frames, amrFrame{ft: t.ft, q: t.q, data: w.p})
	}
	return frames, nil
}

// buildAMR makes an RTP payload of frames, with no mode request.
func buildAMR(frames []amrFrame, wb, octet bool) []byte {
	w := &bitWriter{}
	if octet {
		w.write(0xF0, 8)
		for i, f := range frames {
			b := f.ft<<3 | 0x04 // Q=1
			if !f.q {
				b &^= 0x04
			}
			if i < len(frames)-1 {
				b |= 0x80
			}
			w.write(b, 8)
		}
		for _, f := range frames {
			for _, b := range f.data {
				w.write(int(b), 8)
			}
		}
		return w.p
	}
	w.write(15, 4)
	for i, f := range frames {
		e := f.ft<<1 | 1
		if !f.q {
			e &^= 1
		}
		if i < len(frames)-1 {
			e |= 0x20
		}
		w.write(e, 6)
	}
	for _, f := range frames {
		bits, _ := frameBits(wb, f.ft)
		r := &bitReader{p: f.data}
		for left := bits; left > 0; {
			n := min(left, 16)
			v, _ := r.read(n)
			w.write(v, n)
			left -= n
		}
	}
	return w.p
}

// storage turns a frame into the codec libraries' input.
func (f amrFrame) storage() []byte {
	h := byte(f.ft<<3) | 0x04
	if !f.q {
		h &^= 0x04
	}
	return append([]byte{h}, f.data...)
}

// fromStorage reads a frame produced by a codec library.
func fromStorage(b []byte, wb bool) (amrFrame, error) {
	if len(b) == 0 {
		return amrFrame{}, errors.New("amr: empty frame")
	}
	ft := int(b[0]>>3) & 0x0F
	bits, ok := frameBits(wb, ft)
	if !ok || len(b) < 1+(bits+7)/8 {
		return amrFrame{}, fmt.Errorf("amr: bad encoder frame (type %d, %d bytes)", ft, len(b))
	}
	return amrFrame{ft: ft, q: b[0]&0x04 != 0, data: append([]byte(nil), b[1:1+(bits+7)/8]...)}, nil
}

// amr is an AMR or AMR-WB codec over the native libraries.
type amr struct {
	wb, octet bool
	mode      int
	dec, enc  amrNative
}

// amrNative is a decoder or encoder instance of a codec library.
type amrNative interface {
	decode(frame []byte, out []int16) // storage format in, 160 or 320 samples out
	encode(mode int, pcm []int16) ([]byte, error)
	close()
}

// AMR's bit rates by mode (AMR-WB's are amrWBRates, with EVS).
var amrNBRates = []int{4750, 5150, 5900, 6700, 7400, 7950, 10200, 12200}

// amrSpeechModes is the number of speech modes: AMR 0 to 7, AMR-WB 0 to 8
// (the next frame type is SID, which carries no speech). The libraries
// take an encoder mode as a table index, so no other value reaches them.
func amrSpeechModes(wb bool) int {
	if wb {
		return len(amrWBRates)
	}
	return len(amrNBRates)
}

// amrFrameSamples is the PCM of one 20 ms frame (8 or 16 kHz).
func amrFrameSamples(wb bool) int {
	if wb {
		return 320
	}
	return 160
}

// amrWBRate is the rate the AMR-WB encoder aims for when the session names
// no mode-set: 12.65 kbit/s, the VoLTE default (GSMA IR.92), unless set.
var amrWBRate atomic.Int64

// SetAMRWBRate sets the bit rate the AMR-WB encoder uses when a session
// allows every mode (no mode-set): one of the codec's nine rates, 6600 to
// 23850 bit/s; anything else restores the default, 12650. The higher
// rates sound better and need the bearer to match: the encoder stays
// within what the far end says it can receive (b=AS) whatever is set.
func SetAMRWBRate(bps int) {
	if !slices.Contains(amrWBRates[:], bps) {
		bps = 12650
	}
	amrWBRate.Store(int64(bps))
}

// AMRWBRates lists the rates SetAMRWBRate accepts.
func AMRWBRates() []int { return slices.Clone(amrWBRates[:]) }

// amrMode picks the encoder's mode: the highest of the session's mode-set,
// or without one the configured rate (AMR: 12.2 kbit/s), in both cases
// lowered until the stream fits what the far end can receive. maxKbps is
// its b=AS, which counts the RTP payload plus 40 bytes of IPv4, UDP and
// RTP headers per 20 ms packet (TS 26.114): handsets size it for the top
// mode they accept, 30 for AMR-WB at 12.65 kbit/s and 41 for 23.85.
func amrMode(wb, octet bool, set []int, maxKbps int) int {
	rates := amrNBRates
	want := len(rates) - 1
	if wb {
		rates = amrWBRates[:]
		target := int(amrWBRate.Load())
		if target == 0 {
			target = 12650
		}
		if want = slices.Index(rates, target); want < 0 {
			want = 2
		}
	}
	// Only the codec's speech modes count; a set naming none of them is no
	// set.
	set = slices.DeleteFunc(slices.Clone(set), func(m int) bool { return m < 0 || m >= len(rates) })
	allowed := func(m int) bool { return len(set) == 0 || slices.Contains(set, m) }
	if len(set) > 0 {
		want = slices.Max(set)
	}
	fits := func(m int) bool {
		if maxKbps <= 0 {
			return true
		}
		bits, _ := frameBits(wb, m)
		payload := (bits + 10 + 7) / 8 // bandwidth-efficient: CMR, one table entry, the frame
		if octet {
			payload = 2 + (bits+7)/8
		}
		return (payload+40)*8*50 <= maxKbps*1000
	}
	for m := want; m >= 0; m-- {
		if allowed(m) && fits(m) {
			return m
		}
	}
	// Nothing fits: the lowest mode the session allows.
	for m := range rates {
		if allowed(m) {
			return m
		}
	}
	return want
}

// checkAMR refuses session parameters the codec cannot honour.
func checkAMR(p map[string]string) error {
	if p["crc"] == "1" || p["robust-sorting"] == "1" || (p["interleaving"] != "" && p["interleaving"] != "0") {
		return fmt.Errorf("%w: AMR with crc, robust sorting or interleaving", ErrUnsupported)
	}
	return nil
}

func newAMR(wb bool, fmtp string, maxKbps int) (Codec, error) {
	p := fmtpParams(fmtp)
	if err := checkAMR(p); err != nil {
		return nil, err
	}
	a := &amr{wb: wb, octet: p["octet-align"] == "1"}
	a.mode = amrMode(wb, a.octet, modeSet(p["mode-set"], amrSpeechModes(wb)), maxKbps)
	var err error
	if a.dec, err = openAMR(wb, false); err != nil {
		return nil, err
	}
	if a.enc, err = openAMR(wb, true); err != nil {
		a.dec.close()
		return nil, err
	}
	return a, nil
}

func (a *amr) SampleRate() int {
	if a.wb {
		return 16000
	}
	return 8000
}

func (a *amr) FrameSamples() int { return a.SampleRate() / 50 }

func (a *amr) Close() {
	a.dec.close()
	a.enc.close()
}

func (a *amr) Decode(p []byte, out []int16) ([]int16, error) {
	frames, err := parseAMR(p, a.wb, a.octet)
	if err != nil {
		return out, err
	}
	n := a.FrameSamples()
	for _, f := range frames {
		start := len(out)
		out = append(out, make([]int16, n)...)
		a.dec.decode(f.storage(), out[start:])
	}
	return out, nil
}

func (a *amr) Encode(pcm []int16) ([]byte, error) {
	n := a.FrameSamples()
	var frames []amrFrame
	for i := 0; i+n <= len(pcm); i += n {
		b, err := a.enc.encode(a.mode, pcm[i:i+n])
		if err != nil {
			return nil, err
		}
		f, err := fromStorage(b, a.wb)
		if err != nil {
			return nil, err
		}
		frames = append(frames, f)
	}
	return buildAMR(frames, a.wb, a.octet), nil
}
