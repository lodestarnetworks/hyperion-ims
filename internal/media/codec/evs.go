package codec

import (
	"errors"
	"fmt"
	"strings"
)

// EVS (3GPP TS 26.441) has an AMR-WB interoperable (IO) mode whose frames
// carry the same bits as AMR-WB. Without an EVS implementation (a codec
// plug-in, see evsplus.go), Hyperion terminates EVS sessions with the
// AMR-WB libraries: it asks the far end for AMR-WB IO frames
// (evs-mode-switch=1 in SDP, and a codec mode request for an IO mode in
// every packet, which an EVS sender must obey) and packs and unpacks them
// in the EVS RTP payload format (TS 26.445 Annex A):
//
//   - Compact format: one frame, its size naming the mode. EVS Primary
//     frames as the encoder produced them; AMR-WB IO frames as a 3-bit CMR,
//     the speech bits d(1)...d(K-1), then d(0), zero-padded to an octet.
//   - Header-Full format: an optional CMR byte, ToC bytes, frames
//     octet-aligned as RFC 4867's octet-aligned mode; used for SID (AMR-WB
//     IO), for several frames, for codec mode requests and when hf-only=1.
//     Sizes that collide with the Compact sizes get zero bytes appended.
//
// In that mode EVS Primary frames are treated as lost and concealed; they
// only arrive from a sender that ignores the request, or before it takes
// effect. Quality is AMR-WB's (wideband).

// Compact AMR-WB IO payload sizes in bits, by AMR-WB frame type (Table A.1).
var evsIOCompact = map[int]int{136: 0, 184: 1, 256: 2, 288: 3, 320: 4, 368: 5, 400: 6, 464: 7, 480: 8}

// Compact EVS Primary sizes in bits, by frame type index (56 is the
// special case of A.2.1.3).
var evsPrimaryCompact = map[int]int{48: 12, 144: 1, 160: 2, 192: 3, 264: 4, 328: 5, 488: 6, 640: 7, 960: 8, 1280: 9, 1920: 10, 2560: 11}

// EVS Primary bits per frame, by frame type index (Table A.4): 2.8 to
// 128 kbit/s, SID, a value for future use, SPEECH_LOST and NO_DATA.
var evsPrimaryBits = [16]int{56, 144, 160, 192, 264, 328, 488, 640, 960, 1280, 1920, 2560, 48, -1, 0, 0}

// Frame type indices that carry no speech (Tables A.4 and A.5).
const (
	evsLost   = 14
	evsNoData = 15
	evsSIDIdx = 12 // EVS Primary SID
)

// The 3-bit Compact CMR (Table A.2): code -> AMR-WB IO mode (-1: none),
// and the code that asks for a mode (14.25 and 19.85 map to the next
// lower mode).
var (
	evsCMR3        = [8]int{0, 1, 2, 4, 5, 7, 8, -1}
	evsCMR3ForMode = [9]int{0, 1, 2, 2, 3, 4, 4, 5, 6}
)

func evsProtected(bits int) bool {
	_, io := evsIOCompact[bits]
	_, prim := evsPrimaryCompact[bits]
	return io || prim || bits == 56
}

// evsFrame is one frame of an EVS payload.
type evsFrame struct {
	io    bool   // an AMR-WB IO frame
	index int    // frame type index: Table A.4 (Primary) or A.5 (AMR-WB IO)
	q     bool   // AMR-WB IO: the quality bit (false: damaged)
	data  []byte // the frame's bits, d(0) first, octet-padded; nil without speech
}

// bits is the frame's size in bits (0 for SPEECH_LOST and NO_DATA).
func (f evsFrame) bits() int {
	if f.io {
		return amrWBBits[f.index]
	}
	if f.index < 0 || f.index > 15 || evsPrimaryBits[f.index] < 0 {
		return 0
	}
	return evsPrimaryBits[f.index]
}

// evsCMR is a codec mode request: the T and D fields of Table A.3
// (t = -1: none).
type evsCMR struct{ t, d int }

var (
	noCMR    = evsCMR{-1, -1}
	evsNoReq = evsCMR{7, 15} // NO_REQ
)

// parseEVSPayload splits an EVS RTP payload into frames and the codec
// mode request it carries.
func parseEVSPayload(p []byte, hfOnly bool) ([]evsFrame, evsCMR, error) {
	if len(p) == 0 {
		return nil, noCMR, errors.New("evs: empty payload")
	}
	bits := len(p) * 8
	if !hfOnly {
		if bits == 56 && p[0]&0x80 == 0 { // EVS Primary 2.8 (A.2.1.3)
			return []evsFrame{{index: 0, data: append([]byte(nil), p...)}}, noCMR, nil
		}
		if idx, ok := evsPrimaryCompact[bits]; ok {
			return []evsFrame{{index: idx, data: append([]byte(nil), p...)}}, noCMR, nil
		}
		if ft, ok := evsIOCompact[bits]; ok {
			r := &bitReader{p: p}
			c, _ := r.read(3)
			k := amrWBBits[ft]
			rest, err := readBits(r, k-1) // d(1)...d(K-1)
			if err != nil {
				return nil, noCMR, err
			}
			d0, err := r.read(1)
			if err != nil {
				return nil, noCMR, err
			}
			w := &bitWriter{p: make([]byte, 0, (k+7)/8)}
			w.write(d0, 1)
			rr := &bitReader{p: rest}
			for left := k - 1; left > 0; {
				n := min(left, 16)
				v, _ := rr.read(n)
				w.write(v, n)
				left -= n
			}
			cmr := noCMR
			if m := evsCMR3[c]; m >= 0 {
				cmr = evsCMR{1, m}
			}
			return []evsFrame{{io: true, index: ft, q: true, data: w.p}}, cmr, nil
		}
	}
	// Header-Full: CMR byte, ToC bytes, frames.
	cmr, pos := noCMR, 0
	if p[0]&0x80 != 0 {
		cmr = evsCMR{int(p[0]>>4) & 7, int(p[0]) & 0x0F}
		pos = 1
	}
	var frames []evsFrame
	for {
		if pos >= len(p) {
			return nil, noCMR, errors.New("evs: payload ends in the table of contents")
		}
		b := p[pos]
		pos++
		if b&0x80 != 0 {
			return nil, noCMR, errors.New("evs: CMR byte inside the table of contents")
		}
		frames = append(frames, evsFrame{io: b&0x20 != 0, q: b&0x10 != 0, index: int(b & 0x0F)})
		if len(frames) > maxFrames {
			return nil, noCMR, errTooManyFrames
		}
		if b&0x40 == 0 {
			break
		}
	}
	for i := range frames {
		f := &frames[i]
		var k int
		if f.io {
			n, ok := amrWBBits[f.index]
			if !ok {
				return nil, noCMR, fmt.Errorf("evs: AMR-WB IO frame type %d", f.index)
			}
			k = n
		} else {
			if evsPrimaryBits[f.index] < 0 {
				return nil, noCMR, fmt.Errorf("evs: primary frame type %d", f.index)
			}
			k = evsPrimaryBits[f.index]
		}
		if k == 0 {
			continue
		}
		if pos+(k+7)/8 > len(p) {
			return nil, noCMR, fmt.Errorf("evs: payload too short for frame type %d", f.index)
		}
		data, err := readBits(&bitReader{p: p, pos: pos * 8}, k)
		if err != nil {
			return nil, noCMR, err
		}
		f.data = data
		pos += (k + 7) / 8
	}
	return frames, cmr, nil
}

// buildEVSPayload packs frames with a codec mode request (noCMR: none):
// Compact when one speech frame is sent and the request fits (none for
// EVS Primary, an AMR-WB IO mode for IO frames), Header-Full otherwise.
// With forceCMR the Header-Full format and a CMR byte are always used.
func buildEVSPayload(frames []evsFrame, cmr evsCMR, forceCMR, hfOnly bool) []byte {
	allNoData := true
	for _, f := range frames {
		if f.index != evsNoData {
			allNoData = false
		}
	}
	if len(frames) == 0 || allNoData {
		return nil
	}
	if len(frames) == 1 && !hfOnly && !forceCMR {
		f := frames[0]
		switch {
		case !f.io && f.index <= evsSIDIdx && cmr.t < 0 && !(f.index == 0 && f.data[0]&0x80 != 0):
			return append([]byte(nil), f.data[:f.bits()/8]...)
		case f.io && f.index <= 8 && (cmr.t < 0 || cmr.t == 1 && cmr.d >= 0 && cmr.d <= 8):
			code := 7 // no request
			if cmr.t == 1 {
				code = evsCMR3ForMode[cmr.d]
			}
			k := amrWBBits[f.index]
			w := &bitWriter{}
			w.write(code, 3)
			r := &bitReader{p: f.data, pos: 1}
			for left := k - 1; left > 0; {
				n := min(left, 16)
				v, _ := r.read(n)
				w.write(v, n)
				left -= n
			}
			w.write(int(f.data[0]>>7), 1)
			for size := (3 + k + 7) / 8; len(w.p) < size; {
				w.p = append(w.p, 0)
			}
			return w.p
		}
	}
	var out []byte
	switch {
	case cmr.t >= 0:
		out = append(out, 0x80|byte(cmr.t&7)<<4|byte(cmr.d&0x0F))
	case forceCMR:
		out = append(out, 0xFF) // NO_REQ
	}
	for i, f := range frames {
		b := byte(f.index & 0x0F)
		if f.io {
			b |= 0x20
			if f.q || f.index >= evsLost {
				b |= 0x10
			}
		}
		if i < len(frames)-1 {
			b |= 0x40
		}
		out = append(out, b)
	}
	for _, f := range frames {
		if k := f.bits(); k > 0 {
			out = append(out, f.data[:(k+7)/8]...)
		}
	}
	if !hfOnly {
		// Size collision avoidance (A.2.2.1.4.2). 56 bits are allowed for
		// a payload starting with a CMR byte (an AMR-WB IO SID with CMR,
		// told apart from EVS Primary 2.8 by its first bit).
		for evsProtected(len(out)*8) && !(len(out)*8 == 56 && out[0]&0x80 != 0) {
			out = append(out, 0)
		}
	}
	return out
}

// lostFrame stands for a frame this host cannot decode (concealed).
var lostFrame = amrFrame{ft: 14}

// evs is an EVS codec in AMR-WB IO mode.
type evs struct {
	*amr
	hfOnly  bool
	want    int          // the AMR-WB IO mode we ask to receive
	allowed map[int]bool // mode-set (nil: all)
}

func newEVS(fmtp string) (Codec, error) {
	p := fmtpParams(fmtp)
	inner := ""
	if ms := p["mode-set"]; ms != "" {
		inner = "mode-set=" + ms
	}
	c, err := newAMR(true, inner, 0)
	if err != nil {
		return nil, err
	}
	e := &evs{amr: c.(*amr), hfOnly: p["hf-only"] == "1"}
	if ms := modeSet(p["mode-set"], len(amrWBRates)); len(ms) > 0 {
		e.allowed = map[int]bool{}
		for _, m := range ms {
			e.allowed[m] = true
		}
	}
	e.want = e.mode
	return e, nil
}

// obey applies the far end's request for what it receives.
func (e *evs) obey(mode int) {
	if mode < 0 || mode > 8 {
		return
	}
	for m := mode; m >= 0; m-- {
		if e.allowed == nil || e.allowed[m] {
			e.mode = m
			return
		}
	}
}

func (e *evs) Decode(p []byte, out []int16) ([]int16, error) {
	frames, req, err := parseEVS(p, e.hfOnly)
	if err != nil {
		return out, err
	}
	e.obey(req)
	n := e.FrameSamples()
	for _, f := range frames {
		start := len(out)
		out = append(out, make([]int16, n)...)
		e.dec.decode(f.storage(), out[start:])
	}
	return out, nil
}

func (e *evs) Encode(pcm []int16) ([]byte, error) {
	n := e.FrameSamples()
	var frames []amrFrame
	for i := 0; i+n <= len(pcm); i += n {
		b, err := e.enc.encode(e.mode, pcm[i:i+n])
		if err != nil {
			return nil, err
		}
		f, err := fromStorage(b, true)
		if err != nil {
			return nil, err
		}
		frames = append(frames, f)
	}
	return buildEVS(frames, e.want, e.hfOnly), nil
}

// readBits copies n bits from r into a left-aligned byte slice.
func readBits(r *bitReader, n int) ([]byte, error) {
	w := &bitWriter{p: make([]byte, 0, (n+7)/8)}
	for left := n; left > 0; {
		k := min(left, 16)
		v, err := r.read(k)
		if err != nil {
			return nil, err
		}
		w.write(v, k)
		left -= k
	}
	if len(w.p) < (n+7)/8 {
		w.p = append(w.p, make([]byte, (n+7)/8-len(w.p))...)
	}
	return w.p, nil
}

// parseEVS splits an EVS payload into AMR-WB frames (EVS Primary frames
// become lost frames) and returns the far end's codec mode request for an
// AMR-WB IO mode (-1: none).
func parseEVS(p []byte, hfOnly bool) ([]amrFrame, int, error) {
	frames, cmr, err := parseEVSPayload(p, hfOnly)
	if err != nil {
		return nil, -1, err
	}
	req := -1
	if cmr.t == 1 && cmr.d >= 0 && cmr.d <= 8 {
		req = cmr.d
	}
	out := make([]amrFrame, 0, len(frames))
	for _, f := range frames {
		switch {
		case f.io:
			out = append(out, amrFrame{ft: f.index, q: f.q, data: f.data})
		case f.index == evsNoData:
			out = append(out, amrFrame{ft: 15})
		default:
			out = append(out, lostFrame)
		}
	}
	return out, req, nil
}

// buildEVS packs AMR-WB IO frames, asking for mode want: Compact for one
// speech frame, Header-Full (with a CMR byte) otherwise or with hf-only.
func buildEVS(frames []amrFrame, want int, hfOnly bool) []byte {
	if want < 0 || want > 8 {
		want = 2
	}
	ef := make([]evsFrame, len(frames))
	for i, f := range frames {
		ef[i] = evsFrame{io: true, index: f.ft, q: f.q, data: f.data}
	}
	return buildEVSPayload(ef, evsCMR{1, want}, false, hfOnly)
}

// EVSAnswerFmtp is the fmtp of an SDP answer accepting an EVS offer with
// fmtp offered (TS 26.445 A.3.3.1): what the offer fixes is kept and the
// send and receive variants swap sides. Without an EVS implementation the
// session starts in AMR-WB IO mode unless the offer said otherwise; with
// one (a plug-in) it starts as the offer says, normally in EVS Primary.
// Hyperion asks for no channel-aware mode and keeps DTX towards itself.
func EVSAnswerFmtp(offered string) string {
	var out []string
	has := false
	for _, kv := range strings.Split(offered, ";") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		switch k {
		case "evs-mode-switch":
			has = true
		case "dtx-recv", "ch-aw-recv":
			continue
		case "br-send", "br-recv", "bw-send", "bw-recv", "ch-send", "ch-recv":
			if strings.HasSuffix(k, "-send") {
				k = strings.TrimSuffix(k, "-send") + "-recv"
			} else {
				k = strings.TrimSuffix(k, "-recv") + "-send"
			}
		}
		out = append(out, k+"="+strings.TrimSpace(v))
	}
	if !has && !EVSFull() {
		out = append(out, "evs-mode-switch=1")
	}
	return strings.Join(out, ";")
}

// EVSSessionFmtp is what an EVS codec for a session Hyperion answered
// needs: the offer's parameters (its ch-aw-recv and dtx-recv bind what
// Hyperion sends), with evs-mode-switch as the answer set it.
func EVSSessionFmtp(offered, answered string) string {
	if _, ok := fmtpParams(offered)["evs-mode-switch"]; ok {
		return offered
	}
	v, ok := fmtpParams(answered)["evs-mode-switch"]
	if !ok {
		return offered
	}
	if strings.TrimSpace(offered) == "" {
		return "evs-mode-switch=" + v
	}
	return offered + ";evs-mode-switch=" + v
}
