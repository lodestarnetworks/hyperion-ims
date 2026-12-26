package codec

import (
	"fmt"
	"strconv"
	"strings"
)

// evsPlus is EVS through a codec plug-in (a licensed EVS implementation,
// see hyperion_codec.h): EVS Primary and AMR-WB IO frames both ways.
// Hyperion does the payload format (TS 26.445 Annex A), picks the bit-rate
// and audio bandwidth the session allows (br, bw and their -send and -recv
// variants, Table A.6), follows the far end's codec mode requests
// (Table A.3) and sends channel-aware mode when the far end asks for it
// (ch-aw-recv). It does not use DTX, which a sender may always leave off.
type evsPlus struct {
	enc        frameEncoder
	dec        frameDecoder
	rate       int // PCM sample rate
	hfOnly     bool
	cmrParam   int          // the session's cmr parameter: -1, 0 or 1
	rates      []int        // EVS Primary bit-rates the session allows, ascending
	bwLo, bwHi int          // audio bandwidths the session allows
	ioAllowed  map[int]bool // AMR-WB IO modes (mode-set); nil: all
	caOffset   int          // channel-aware offset the far end asked for (0: none)

	// What is sent now.
	io      bool
	ioMode  int
	bitrate int
	bw      int
	caHigh  bool
	buf     []byte
}

// EVS Primary bit-rates in bit/s (5900 is source-controlled VBR), in the
// order of the D field of Table A.3.
var evsRates = [12]int{5900, 7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000}

// The bit-rates each audio bandwidth allows (Table A.6): NB, WB, SWB, FB.
var (
	evsBWMin = [4]int{5900, 5900, 9600, 16400}
	evsBWMax = [4]int{24400, 128000, 128000, 128000}
)

// AMR-WB IO bit-rates by mode.
var amrWBRates = [9]int{6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850}

const (
	bwNB = iota
	bwWB
	bwSWB
	bwFB
)

// parseKbps reads an EVS bit-rate in kbit/s ("13.2", "8") as bit/s.
func parseKbps(s string) (int, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, false
	}
	v := int(f*1000 + 0.5)
	for _, r := range evsRates {
		if r == v {
			return v, true
		}
	}
	return 0, false
}

// parseRange reads "br1" or "br1-br2".
func parseRange(s string) (int, int, bool) {
	a, b, pair := strings.Cut(s, "-")
	lo, ok := parseKbps(a)
	if !ok {
		return 0, 0, false
	}
	if !pair {
		return lo, lo, true
	}
	hi, ok := parseKbps(b)
	if !ok || hi < lo {
		return 0, 0, false
	}
	return lo, hi, true
}

// parseBandwidth reads nb, wb, swb, fb, nb-wb, nb-swb or nb-fb.
func parseBandwidth(s string) (int, int, bool) {
	names := map[string]int{"nb": bwNB, "wb": bwWB, "swb": bwSWB, "fb": bwFB}
	a, b, pair := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "-")
	lo, ok := names[a]
	if !ok {
		return 0, 0, false
	}
	if !pair {
		return lo, lo, true
	}
	hi, ok := names[b]
	if !ok || hi < lo {
		return 0, 0, false
	}
	return lo, hi, true
}

// pcmBandwidth is the widest bandwidth PCM at rate can carry.
func pcmBandwidth(rate int) int {
	switch {
	case rate >= 48000:
		return bwFB
	case rate >= 32000:
		return bwSWB
	case rate >= 16000:
		return bwWB
	}
	return bwNB
}

func newEVSPlus(fmtp string, pl *Plugin) (Codec, error) {
	// The RTP clock stays at 16 kHz at every EVS bandwidth. Choose the
	// PCM rate separately, within the negotiated range and the plug-in's
	// capabilities. An offer with no bandwidth keeps the wideband default.
	params := fmtpParams(fmtp)
	e := &evsPlus{rate: 16000, buf: make([]byte, 320)}
	if params["bw"] != "" || params["bw-send"] != "" || params["bw-recv"] != "" {
		e.rate = 48000
	}
	e.configure(fmtp)
	lo, hi := e.bwLo, e.bw
	if e.io {
		lo, hi = bwWB, bwWB
	}
	var err error
	for bw := hi; bw >= lo; bw-- {
		if !e.io && e.pickRate(bw) == 0 {
			continue
		}
		rate := [...]int{8000, 16000, 32000, 48000}[bw]
		e.enc, err = pl.impl.newEncoder(rate)
		if err != nil {
			continue
		}
		e.dec, err = pl.impl.newDecoder(rate)
		if err != nil {
			e.enc.close()
			continue
		}
		e.rate, e.bw, e.bitrate = rate, bw, e.pickRate(bw)
		return e, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("EVS: no common PCM bandwidth and bit-rate")
}

// configure reads the session's parameters. Direction-specific variants
// (br-send, br-recv...) narrow the range whichever side wrote them, so
// what Hyperion sends fits the session from either point of view. Values
// out of their range (TS 26.445 A.3.2) are ignored: a mode-set keeps only
// AMR-WB IO modes, and one naming none is no mode-set (the plug-in is
// never asked for a rate that does not exist).
func (e *evsPlus) configure(fmtp string) {
	p := fmtpParams(fmtp)
	ms := modeSet(p["mode-set"], len(amrWBRates))
	e.hfOnly = p["hf-only"] == "1"
	if v, err := strconv.Atoi(p["cmr"]); err == nil && v >= -1 && v <= 1 {
		e.cmrParam = v
	}
	lo, hi := evsRates[0], evsRates[len(evsRates)-1]
	narrowed := false
	for _, k := range []string{"br", "br-send", "br-recv"} {
		if a, b, ok := parseRange(p[k]); ok {
			if max(lo, a) <= min(hi, b) {
				lo, hi = max(lo, a), min(hi, b)
				narrowed = true
			} else if !narrowed {
				lo, hi = a, b
			}
		}
	}
	e.bwLo, e.bwHi = bwNB, bwFB
	for _, k := range []string{"bw", "bw-send", "bw-recv"} {
		if a, b, ok := parseBandwidth(p[k]); ok && max(e.bwLo, a) <= min(e.bwHi, b) {
			e.bwLo, e.bwHi = max(e.bwLo, a), min(e.bwHi, b)
		}
	}
	e.rates = nil
	for _, r := range evsRates {
		if r < lo || r > hi {
			continue
		}
		for bw := e.bwLo; bw <= e.bwHi; bw++ {
			if r >= evsBWMin[bw] && r <= evsBWMax[bw] {
				e.rates = append(e.rates, r)
				break
			}
		}
	}
	// AMR-WB IO: the highest mode of the mode-set, else 12.65 kbit/s.
	e.ioMode = 2
	if len(ms) > 0 {
		e.ioAllowed = map[int]bool{}
		for _, m := range ms {
			e.ioAllowed[m] = true
		}
		e.ioMode = ms[len(ms)-1]
	}
	switch v, _ := strconv.Atoi(p["ch-aw-recv"]); v {
	case 2, 3, 5, 7:
		e.caOffset = v
	}
	// The bandwidth sent: as wide as the PCM carries, within the session.
	e.bw = min(max(pcmBandwidth(e.rate), e.bwLo), e.bwHi)
	if e.caOffset != 0 && e.bwLo <= bwSWB && e.bw >= bwWB {
		e.bw = min(e.bw, bwSWB)
	}
	for e.bw > e.bwLo && e.pickRate(e.bw) == 0 {
		e.bw--
	}
	e.bitrate = e.pickRate(e.bw)
	e.io = p["evs-mode-switch"] == "1" || e.bitrate == 0
}

// pickRate chooses the bit-rate for a bandwidth: 13.2 kbit/s (the VoLTE
// default, and enough for what transcoding carries) when allowed, else
// the next higher, else the highest below. 0 when none fits.
func (e *evsPlus) pickRate(bw int) int {
	var fit []int
	for _, r := range e.rates {
		if r >= evsBWMin[bw] && r <= evsBWMax[bw] && r != 5900 {
			fit = append(fit, r)
		}
	}
	if len(fit) == 0 {
		for _, r := range e.rates {
			if r == 5900 && bw <= bwWB {
				return r
			}
		}
		return 0
	}
	for _, r := range fit {
		if r >= 13200 {
			return r
		}
	}
	return fit[len(fit)-1]
}

func (e *evsPlus) allowed(rate int) bool {
	for _, r := range e.rates {
		if r == rate {
			return true
		}
	}
	return false
}

// obey applies the far end's codec mode request (Table A.3); requests the
// session does not allow are ignored (A.2.2.1.1).
func (e *evsPlus) obey(c evsCMR) {
	switch c.t {
	case 1: // AMR-WB IO
		for m := min(c.d, 8); m >= 0 && c.d <= 8; m-- {
			if e.ioAllowed == nil || e.ioAllowed[m] {
				e.io, e.ioMode = true, m
				return
			}
		}
	case 0, 2, 3, 4: // EVS Primary NB, WB, SWB, FB
		bw := map[int]int{0: bwNB, 2: bwWB, 3: bwSWB, 4: bwFB}[c.t]
		if c.d < 0 || c.d >= len(evsRates) || bw < e.bwLo || bw > e.bwHi {
			return
		}
		rate := evsRates[c.d]
		if rate < evsBWMin[bw] || rate > evsBWMax[bw] || !e.allowed(rate) {
			return
		}
		e.io, e.bitrate = false, rate
		e.bw = min(max(min(bw, pcmBandwidth(e.rate)), e.bwLo), e.bwHi)
	case 5, 6: // channel-aware mode at 13.2 kbit/s, WB or SWB
		bw := bwWB
		if c.t == 6 {
			bw = bwSWB
		}
		if c.d < 0 || c.d > 7 || bw < e.bwLo || bw > e.bwHi || !e.allowed(13200) {
			return
		}
		e.io, e.bitrate = false, 13200
		e.bw = min(max(min(bw, pcmBandwidth(e.rate)), e.bwLo), e.bwHi)
		e.caOffset = [4]int{2, 3, 5, 7}[c.d&3]
		e.caHigh = c.d&4 != 0
	}
}

func (e *evsPlus) params() encodeParams {
	if e.io {
		// configure and obey keep the mode within the table; the check
		// keeps an index out of range from ever ending the process.
		mode := e.ioMode
		if mode < 0 || mode >= len(amrWBRates) {
			mode = 2
		}
		return encodeParams{bitrate: amrWBRates[mode], bandwidth: bwWB, io: true}
	}
	p := encodeParams{bitrate: e.bitrate, bandwidth: e.bw}
	if e.bitrate == 13200 && e.caOffset > 0 && (e.bw == bwWB || e.bw == bwSWB) {
		p.caOffset, p.caHigh = e.caOffset, e.caHigh
	}
	return p
}

func (e *evsPlus) SampleRate() int   { return e.rate }
func (e *evsPlus) FrameSamples() int { return e.rate / 50 }

func (e *evsPlus) Close() {
	e.enc.close()
	e.dec.close()
}

func (e *evsPlus) Decode(payload []byte, out []int16) ([]int16, error) {
	frames, cmr, err := parseEVSPayload(payload, e.hfOnly)
	if err != nil {
		return out, err
	}
	e.obey(cmr)
	n := e.FrameSamples()
	for _, f := range frames {
		start := len(out)
		out = append(out, make([]int16, n)...)
		var flags uint32
		if f.io {
			flags |= frameIO
		}
		bits, data := f.bits(), f.data
		switch {
		case f.index == evsNoData:
			flags, bits, data = flags|frameNoData, 0, nil
		case f.index == evsLost || f.io && !f.q || bits == 0:
			flags, bits, data = flags|frameLost, 0, nil
		}
		if err := e.dec.decode(data, bits, flags, out[start:]); err != nil {
			clear(out[start:])
		}
	}
	return out, nil
}

// frameOf identifies a frame the plug-in produced by its size.
func frameOf(bits int, io bool, b []byte) (evsFrame, error) {
	if bits == 0 {
		return evsFrame{index: evsNoData}, nil
	}
	data := append([]byte(nil), b[:(bits+7)/8]...)
	if io {
		for ft := 0; ft <= 9; ft++ {
			if amrWBBits[ft] == bits {
				return evsFrame{io: true, index: ft, q: true, data: data}, nil
			}
		}
		return evsFrame{}, fmt.Errorf("evs plug-in: %d bits is no AMR-WB IO frame", bits)
	}
	for idx := 0; idx <= evsSIDIdx; idx++ {
		if evsPrimaryBits[idx] == bits {
			return evsFrame{index: idx, data: data}, nil
		}
	}
	return evsFrame{}, fmt.Errorf("evs plug-in: %d bits is no EVS Primary frame", bits)
}

func (e *evsPlus) Encode(pcm []int16) ([]byte, error) {
	n := e.FrameSamples()
	var frames []evsFrame
	for i := 0; i+n <= len(pcm); i += n {
		bits, io, err := e.enc.encode(pcm[i:i+n], e.params(), e.buf)
		if err != nil {
			return nil, err
		}
		f, err := frameOf(bits, io, e.buf)
		if err != nil {
			return nil, err
		}
		frames = append(frames, f)
	}
	cmr := noCMR
	if e.cmrParam == 1 {
		cmr = evsNoReq // a CMR byte in every packet
	}
	return buildEVSPayload(frames, cmr, e.cmrParam == 1, e.hfOnly), nil
}
