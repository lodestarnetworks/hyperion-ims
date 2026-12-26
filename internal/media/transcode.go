package media

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// ErrNoCodec is returned when an offer leaves the receiving party no codec
// it accepts, even with transcoding (a SIP 488).
var ErrNoCodec = errors.New("media: no codec in common, even with transcoding")

func isTE(c sdp.Codec) bool { return strings.EqualFold(c.Name, "telephone-event") }

// isAudioCodec excludes DTMF, comfort noise and redundancy formats.
func isAudioCodec(c sdp.Codec) bool {
	switch strings.ToUpper(c.Name) {
	case "TELEPHONE-EVENT", "CN", "RED", "":
		return false
	}
	return true
}

// keepCarrierCodecs retains the payload numbers and fmtp negotiated by the
// carrier. Its offer order is adjusted to the site's codec preference. An
// answer whose selected speech format is outside the profile is unusable.
func keepCarrierCodecs(m *sdp.Media, allowed []string, offer bool) error {
	selected := firstAudio(m)
	m.KeepOnly(allowed, true)
	first := firstAudio(m)
	if first == nil || (!offer && (selected == nil || first.PT != selected.PT)) {
		return ErrNoCodec
	}
	if offer {
		codecs := m.Codecs()
		formats := make([]string, 0, len(codecs))
		for _, name := range allowed {
			for _, c := range codecs {
				if strings.EqualFold(c.Name, name) && !slices.Contains(formats, c.PT) {
					formats = append(formats, c.PT)
				}
			}
		}
		for _, c := range codecs {
			if !isAudioCodec(c) && !slices.Contains(formats, c.PT) {
				formats = append(formats, c.PT)
			}
		}
		m.Formats = formats
	}
	return nil
}

// transcodable reports whether the relay can decode and encode a format.
func transcodable(c sdp.Codec) bool {
	_, ok := asTranscoded(c)
	return ok
}

// asTranscoded returns a format as the relay decodes or encodes it, and
// whether it can: a codec this host has, at an RTP clock rate it can
// translate, with parameters it can honour (codec.Check). An rtpmap
// without a rate, or with 0 or a value that is not a number, means the
// codec's own. G.722's RTP clock is 8000 although it samples at 16 kHz
// (RFC 3551 section 4.5.2); a party that writes G722/16000 keeps the clock
// it wrote, which is the one its stack times packets with. Any other rate
// is not the codec this host implements, and only that payload type is
// left out. The translation divides by the clock rate.
func asTranscoded(c sdp.Codec) (sdp.Codec, bool) {
	info, ok := codec.Lookup(c.Name)
	if !ok {
		return c, false
	}
	switch {
	case c.Rate == 0:
		c.Rate = info.ClockRate
	case c.Rate == info.ClockRate:
	case strings.EqualFold(info.Name, "G722") && c.Rate == 16000:
	default:
		return c, false
	}
	return c, codec.Check(codec.Format{Name: info.Name, ClockRate: info.ClockRate, Fmtp: c.Fmtp}) == nil
}

// codecList describes a media line's formats for a log: "9 G722/16000".
func codecList(m *sdp.Media) string {
	var b strings.Builder
	for i, c := range m.Codecs() {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %s/%d", c.PT, c.Name, c.Rate)
		if c.Fmtp != "" {
			fmt.Fprintf(&b, " (%s)", c.Fmtp)
		}
	}
	return b.String()
}

// lacks reports whether an audio offer has none of the named codecs.
func lacks(m *sdp.Media, names []string) bool {
	for _, c := range m.Codecs() {
		for _, n := range names {
			if strings.EqualFold(c.Name, n) {
				return false
			}
		}
	}
	return true
}

// negotiation is a stream's outstanding offer as the relay saw and changed it.
type negotiation struct {
	fromCaller bool
	offered    []sdp.Codec  // the offerer's formats, as it sent them
	added      map[int]bool // payload types the relay added
	ptime      string       // the offerer's a=ptime
	// The answer as handled so far: the same answer can come again (a 183
	// and then the 200 OK) and must be treated the same way.
	answered   bool
	transcodes bool
	chosenPT   int
}

// negotiateOffer rewrites an offer's formats: with a list for the receiving
// party (a trunk), only those codecs, transcoded when the offerer lacks
// them; otherwise the offerer's codecs followed by those the relay can
// transcode to: all of them, or with only (not nil) just the ones it
// names, in its order.
func (st *stream) negotiateOffer(s *sdp.Session, m *sdp.Media, fromCaller bool, allowed, only []string) error {
	offered := m.Codecs()
	n := &negotiation{fromCaller: fromCaller, offered: offered, added: map[int]bool{}}
	n.ptime, _ = s.Attr(m, "ptime")
	used := map[int]bool{}
	canDecode := false
	for _, c := range offered {
		pt, _ := strconv.Atoi(c.PT)
		used[pt] = true
		if isAudioCodec(c) && transcodable(c) {
			canDecode = true
		}
	}
	hasName := func(name string) (sdp.Codec, bool) {
		for _, c := range offered {
			if strings.EqualFold(c.Name, name) {
				return c, true
			}
		}
		return sdp.Codec{}, false
	}
	nextPT := 96
	allocPT := func() int {
		for used[nextPT] && nextPT < 127 {
			nextPT++
		}
		used[nextPT] = true
		return nextPT
	}
	type extra struct {
		info codec.Info
		pt   int
	}
	var extras []extra
	addCodec := func(info codec.Info) {
		pt := info.StaticPT
		if pt < 0 || used[pt] {
			pt = allocPT()
		}
		used[pt] = true
		extras = append(extras, extra{info, pt})
	}
	keep := map[string]bool{} // payload types of the offerer that stay
	if allowed != nil {
		for _, name := range allowed {
			if c, ok := hasName(name); ok {
				for _, oc := range offered {
					if strings.EqualFold(oc.Name, c.Name) {
						keep[oc.PT] = true
					}
				}
				continue
			}
			if info, ok := codec.Lookup(name); ok && canDecode {
				addCodec(info)
			}
		}
	} else {
		for _, c := range offered {
			keep[c.PT] = true
		}
		if canDecode {
			add := codec.Available()
			if only != nil {
				add = nil
				for _, name := range only {
					if info, ok := codec.Lookup(name); ok {
						add = append(add, info)
					}
				}
			}
			for _, info := range add {
				// Without a plug-in EVS is only taken from callers that
				// offer it alone (it runs in AMR-WB IO mode; AMR-WB itself
				// is surer).
				if _, ok := hasName(info.Name); !ok && (info.Name != "EVS" || codec.EVSFull()) {
					addCodec(info)
				}
			}
		}
	}
	// DTMF: keep the offerer's telephone-event at every rate still in use
	// and add it at the rates the relay brings in.
	rates := map[int]bool{}
	for _, c := range offered {
		if keep[c.PT] && isAudioCodec(c) {
			rates[c.Rate] = true
		}
	}
	for _, e := range extras {
		rates[e.info.ClockRate] = true
	}
	teRates := map[int]bool{}
	offeredTE := false
	for _, c := range offered {
		if isTE(c) {
			offeredTE = true
			if rates[c.Rate] {
				keep[c.PT] = true
				teRates[c.Rate] = true
			}
		}
	}
	audio := 0
	for _, c := range offered {
		if keep[c.PT] && isAudioCodec(c) {
			audio++
		}
	}
	if audio+len(extras) == 0 {
		return ErrNoCodec
	}
	m.RemoveFormats(func(c sdp.Codec) bool { return !keep[c.PT] })
	// Codecs first, then DTMF at the clock rates the added codecs need.
	for _, e := range extras {
		addFormat(m, e.pt, e.info.Name, e.info.ClockRate, e.info.Channels, e.info.Fmtp)
		n.added[e.pt] = true
	}
	for _, e := range extras {
		if offeredTE && !teRates[e.info.ClockRate] {
			pt := allocPT()
			addFormat(m, pt, "telephone-event", e.info.ClockRate, 0, "0-15")
			n.added[pt] = true
			teRates[e.info.ClockRate] = true
		}
	}
	st.neg = n
	return nil
}

// addFormat appends a payload format with its rtpmap and fmtp.
func addFormat(m *sdp.Media, pt int, name string, rate, channels int, fmtp string) {
	p := strconv.Itoa(pt)
	m.Formats = append(m.Formats, p)
	rtpmap := fmt.Sprintf("rtpmap:%s %s/%d", p, rtpName(name), rate)
	if channels > 1 {
		rtpmap += "/" + strconv.Itoa(channels)
	}
	m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: rtpmap})
	if fmtp != "" {
		m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: "fmtp:" + p + " " + fmtp})
	}
}

// rtpName is the conventional spelling of an encoding name in rtpmap.
func rtpName(name string) string {
	switch strings.ToUpper(name) {
	case "OPUS":
		return "opus"
	case "TELEPHONE-EVENT":
		return "telephone-event"
	}
	return strings.ToUpper(name)
}

// negotiateAnswer looks at the answer to the stream's offer. When the
// answerer chose a codec the relay added, the offerer gets an answer with
// its own codec and the stream transcodes; otherwise media passes through
// and the answer is cleaned of anything the offerer did not offer.
func (st *stream) negotiateAnswer(s *sdp.Session, m *sdp.Media, fromCaller bool) error {
	n := st.neg
	if n == nil || n.fromCaller == fromCaller {
		return nil // not an answer to an offer the relay saw
	}
	answered := m.Codecs()
	var chosen *sdp.Codec
	for i := range answered {
		if isAudioCodec(answered[i]) {
			chosen = &answered[i]
			break
		}
	}
	if chosen == nil {
		return nil
	}
	pt, _ := strconv.Atoi(chosen.PT)
	if !n.added[pt] {
		// Passthrough: drop what the relay added from the answer.
		m.RemoveFormats(func(c sdp.Codec) bool {
			p, _ := strconv.Atoi(c.PT)
			return n.added[p]
		})
		st.setTranscoders(nil, nil)
		n.answered, n.transcodes = true, false
		return nil
	}
	// The answerer's codec is one the relay added, at the rate it wrote;
	// an answer that changes the rate to one the codec does not have, or
	// names none, gets the codec's own: the payload type is the relay's,
	// and its mapping does not change in an answer (RFC 3264 section 8.3.2).
	theirs, ok := asTranscoded(*chosen)
	if !ok {
		own := *chosen
		own.Rate = 0
		theirs, ok = asTranscoded(own)
	}
	if !ok {
		return ErrNoCodec
	}
	chosen = &theirs
	// Transcoding: the offerer's own best codec that this host handles
	// (EVS in AMR-WB IO mode only when nothing else is; with an EVS
	// plug-in, EVS like any other codec), at the codec's clock rate.
	evsFull := codec.EVSFull()
	var mine *sdp.Codec
	for _, c := range n.offered {
		if c, ok := asTranscoded(c); ok && isAudioCodec(c) && (evsFull || !strings.EqualFold(c.Name, "EVS")) {
			mine = &c
			break
		}
	}
	for _, c := range n.offered {
		if c, ok := asTranscoded(c); ok && mine == nil && strings.EqualFold(c.Name, "EVS") {
			mine = &c
		}
	}
	if mine == nil {
		return ErrNoCodec
	}
	// The codec instance reads the session's parameters; for EVS the
	// answer has its own (EVSAnswerFmtp), and the offer's bind what
	// Hyperion sends (EVSSessionFmtp).
	session := *mine
	if strings.EqualFold(mine.Name, "EVS") {
		answer := *mine
		answer.Fmtp = codec.EVSAnswerFmtp(mine.Fmtp)
		session.Fmtp = codec.EVSSessionFmtp(mine.Fmtp, answer.Fmtp)
		mine = &answer
	}
	var myTE, theirTE *sdp.Codec
	for i := range n.offered {
		if isTE(n.offered[i]) && (myTE == nil || n.offered[i].Rate == mine.Rate) {
			myTE = &n.offered[i]
		}
	}
	for i := range answered {
		if isTE(answered[i]) && (theirTE == nil || answered[i].Rate == chosen.Rate) {
			theirTE = &answered[i]
		}
	}
	theirPtime, _ := s.Attr(m, "ptime")
	// Build the answer the offerer receives.
	m.RemoveFormats(func(sdp.Codec) bool { return true })
	m.DelAttr("ptime")
	m.DelAttr("maxptime")
	addFormat(m, atoi(mine.PT), mine.Name, mine.Rate, atoi(mine.Params), mine.Fmtp)
	if myTE != nil {
		addFormat(m, atoi(myTE.PT), "telephone-event", myTE.Rate, 0, myTE.Fmtp)
	}
	if n.ptime != "" {
		m.SetAttr("ptime", n.ptime)
	}
	if n.answered && n.transcodes && n.chosenPT == pt && st.xc[0].Load() != nil {
		return nil // the same answer again: the translation runs on
	}
	n.answered, n.transcodes, n.chosenPT = true, true, pt
	// Offerer to answerer, and back.
	toAnswerer, err := newXcoder(session, *chosen, myTE, theirTE, ptimeOf(theirPtime))
	if err != nil {
		return err
	}
	toOfferer, err := newXcoder(*chosen, session, theirTE, myTE, ptimeOf(n.ptime))
	if err != nil {
		toAnswerer.close()
		return err
	}
	toOfferer.pass = offeredPTs(n.offered, func(c sdp.Codec) bool { return isAudioCodec(c) })
	if n.fromCaller {
		st.setTranscoders(toAnswerer, toOfferer) // caller->callee, callee->caller
	} else {
		st.setTranscoders(toOfferer, toAnswerer)
	}
	return nil
}

func atoi(s string) int { v, _ := strconv.Atoi(s); return v }

func ptimeOf(v string) int {
	if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && p >= 10 && p <= 120 {
		return p
	}
	return 20
}

// setTranscoders installs (or with nil removes) the translation for each
// direction: aToB for media from the caller, bToA for media from the callee.
func (st *stream) setTranscoders(aToB, bToA *xcoder) {
	if old := st.xc[0].Swap(aToB); old != nil {
		old.close()
	}
	if old := st.xc[1].Swap(bToA); old != nil {
		old.close()
	}
	st.kernelSync()
}

// Transcoding describes a stream's translation for the console.
func (st *stream) transcoding() string {
	a, b := st.xc[0].Load(), st.xc[1].Load()
	if a == nil || b == nil {
		return ""
	}
	return a.inName + " ↔ " + a.outName
}

// ---------------------------------------------------------------- RTP translation

// xcoder translates one direction of a stream: RTP of one codec in, RTP of
// another out, through PCM (resampled between 8 and 16 kHz as needed).
// DTMF events (RFC 4733) are carried across, re-timed for the other clock.
type xcoder struct {
	mu              sync.Mutex
	inName, outName string
	inPT, outPT     uint8
	dec, enc        codec.Codec
	rs              *codec.Resampler
	inClock         int // RTP clock of the input codec
	outClock        int
	outRate         int // PCM rate of the encoder
	outSamples      int // PCM samples per output packet
	teIn, teOut     int // telephone-event payload types (-1: none)
	teInClock       int
	teOutClock      int

	ssrc     uint32
	seq      uint16
	outTS    uint32 // timestamp of the next output packet
	pcm      []int16
	started  bool
	lastIn   uint32 // RTP timestamp after the last input audio packet
	marker   bool
	evIn     uint32 // input timestamp of the DTMF event being relayed
	evOut    uint32
	evActive bool
	pace     codec.Pace // how much audio the stream may have decoded

	video *video.Transcoder // a video stream's translation instead
	spec  XcodeSpec         // how it was made (to make it again on another node)
	// pass are formats the receiving party takes as they are: an answerer
	// may send one of the offerer's own codecs although its answer chose
	// another (browsers send the first codec of the offer they support);
	// such packets go through untouched.
	pass   map[uint8]bool
	passed atomic.Int64 // when a packet last went through untouched
}

// passing reports whether packets went through untouched lately (the
// receiver's RTCP then belongs to the sender).
func (x *xcoder) passing() bool {
	t := x.passed.Load()
	return t != 0 && time.Since(time.Unix(0, t)) < 3*time.Second
}

// offeredPTs are the payload types of the offerer's own media formats.
func offeredPTs(offered []sdp.Codec, keep func(sdp.Codec) bool) map[uint8]bool {
	out := map[uint8]bool{}
	for _, c := range offered {
		if keep(c) {
			out[uint8(atoi(c.PT))] = true
		}
	}
	return out
}

// XcodeSpec is how a stream's translation in one direction was made.
type XcodeSpec struct {
	From   sdp.Codec  `json:"from"`
	To     sdp.Codec  `json:"to"`
	FromTE *sdp.Codec `json:"from_te,omitempty"`
	ToTE   *sdp.Codec `json:"to_te,omitempty"`
	Ptime  int        `json:"ptime,omitempty"`
	Video  bool       `json:"video,omitempty"`
	Kbps   int        `json:"kbps,omitempty"`
}

// make builds the translation again.
func (s XcodeSpec) make() (*xcoder, error) {
	if !s.Video {
		return newXcoder(s.From, s.To, s.FromTE, s.ToTE, s.Ptime)
	}
	t, err := video.NewTranscoder(video.Format{Name: s.From.Name, PT: uint8(atoi(s.From.PT)), Fmtp: s.From.Fmtp},
		video.Format{Name: s.To.Name, PT: uint8(atoi(s.To.PT)), Fmtp: s.To.Fmtp}, s.Kbps)
	if err != nil {
		return nil, err
	}
	return &xcoder{inName: video.Name(s.From.Name), outName: video.Name(s.To.Name), video: t, spec: s}, nil
}

func newXcoder(from, to sdp.Codec, fromTE, toTE *sdp.Codec, ptime int) (*xcoder, error) {
	// Timestamps are converted between the two clocks (negotiation gives
	// every format its codec's rate; a snapshot from another node might
	// not).
	if from.Rate <= 0 || to.Rate <= 0 {
		return nil, fmt.Errorf("media: no RTP clock rate to translate %s/%d to %s/%d", from.Name, from.Rate, to.Name, to.Rate)
	}
	dec, err := codec.New(codec.Format{Name: from.Name, ClockRate: from.Rate, Fmtp: from.Fmtp})
	if err != nil {
		return nil, err
	}
	enc, err := codec.New(codec.Format{Name: to.Name, ClockRate: to.Rate, Fmtp: to.Fmtp, MaxKbps: to.AS})
	if err != nil {
		dec.Close()
		return nil, err
	}
	rs, err := codec.NewResampler(dec.SampleRate(), enc.SampleRate())
	if err != nil {
		dec.Close()
		enc.Close()
		return nil, err
	}
	frame := enc.FrameSamples()
	samples := ptime * enc.SampleRate() / 1000
	if samples < frame {
		samples = frame
	}
	samples -= samples % frame
	x := &xcoder{inName: strings.ToUpper(from.Name), outName: strings.ToUpper(to.Name), inPT: uint8(atoi(from.PT)), outPT: uint8(atoi(to.PT)),
		dec: dec, enc: enc, rs: rs, inClock: from.Rate, outClock: to.Rate, outRate: enc.SampleRate(), outSamples: samples,
		teIn: -1, teOut: -1, ssrc: rand.Uint32(), seq: uint16(rand.Uint32()), outTS: rand.Uint32(), marker: true}
	if fromTE != nil && toTE != nil {
		x.teIn, x.teOut, x.teInClock, x.teOutClock = atoi(fromTE.PT), atoi(toTE.PT), fromTE.Rate, toTE.Rate
	}
	x.spec = XcodeSpec{From: from, To: to, FromTE: fromTE, ToTE: toTE, Ptime: ptime}
	return x, nil
}

func (x *xcoder) close() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.video != nil {
		x.video.Close()
	}
	if x.dec != nil {
		x.dec.Close()
		x.enc.Close()
		x.dec, x.enc = nil, nil
	}
}

// rtpPayload returns the offset and end of an RTP packet's payload.
func rtpPayload(p []byte) (int, int, bool) {
	if len(p) < 12 || p[0]>>6 != 2 {
		return 0, 0, false
	}
	off := 12 + 4*int(p[0]&0x0F)
	if p[0]&0x10 != 0 { // header extension
		if len(p) < off+4 {
			return 0, 0, false
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(p[off+2:]))
	}
	end := len(p)
	if p[0]&0x20 != 0 && end > 0 { // padding
		end -= int(p[end-1])
	}
	if off > end {
		return 0, 0, false
	}
	return off, end, true
}

// process translates one input packet into zero or more output packets.
// A panic while translating (a fault in a codec or depacketizer) ends this
// translation only: it is logged, the codecs are closed and this
// direction's packets are dropped from then on, instead of the panic
// ending the process and every call with it.
func (x *xcoder) process(p []byte) (out [][]byte) {
	defer safe.Handle(nil, "media transcoder", func(any) {
		out = nil
		x.close()
		slog.Warn("media translation stopped after a panic", "from", x.inName, "to", x.outName)
	})
	if len(p) >= 12 && x.pass[p[1]&0x7F] {
		x.passed.Store(time.Now().UnixNano())
		return [][]byte{p}
	}
	if x.video != nil {
		return x.video.Process(p)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.dec == nil {
		return nil
	}
	off, end, ok := rtpPayload(p)
	if !ok {
		return nil
	}
	pt := int(p[1] & 0x7F)
	ts := binary.BigEndian.Uint32(p[4:8])
	switch {
	case pt == int(x.inPT):
		return x.audio(p[off:end], ts)
	case pt == x.teIn && x.teOut >= 0:
		return x.dtmf(p, p[off:end], ts)
	}
	return nil // comfort noise, unknown formats, DTMF the far end cannot take
}

// maxPacketAudio is the most audio one input packet may give: more than
// the codecs' own bounds on a payload (240 ms), so it only stops what
// none of them should give.
const maxPacketAudio = 300 * time.Millisecond

func (x *xcoder) audio(payload []byte, ts uint32) [][]byte {
	if !x.pace.Allow(time.Now()) {
		return nil // faster than any call's audio plays
	}
	pcm, err := x.dec.Decode(payload, nil)
	rate := x.dec.SampleRate()
	x.pace.Spend(len(pcm), rate)
	if err != nil || len(pcm) == 0 || time.Duration(len(pcm))*time.Second > maxPacketAudio*time.Duration(rate) {
		return nil
	}
	ticks := uint32(len(pcm) * x.inClock / rate) // input duration in its RTP clock
	if x.started {
		// A gap (silence suppression, a lost burst) moves the output clock
		// on by the same time and starts a new talkspurt.
		if gap := int32(ts - x.lastIn); gap > 0 && gap < int32(x.inClock)*10 {
			x.outTS += uint32(int64(gap) * int64(x.outClock) / int64(max(x.inClock, 1)))
			x.marker = true
			x.pcm = x.pcm[:0]
		}
	}
	x.started = true
	x.lastIn = ts + ticks
	x.pcm = x.rs.Process(pcm, x.pcm)
	var out [][]byte
	for len(x.pcm) >= x.outSamples {
		payload, err := x.enc.Encode(x.pcm[:x.outSamples])
		x.pcm = x.pcm[x.outSamples:]
		if err != nil {
			continue
		}
		out = append(out, x.packet(x.outPT, x.marker, x.outTS, payload))
		x.marker = false
		x.outTS += uint32(x.outSamples * x.outClock / x.outRate)
	}
	return out
}

// dtmf carries a telephone-event packet across: same event, timestamp on
// the output clock, duration scaled to the other DTMF clock.
func (x *xcoder) dtmf(p, payload []byte, ts uint32) [][]byte {
	if len(payload) < 4 {
		return nil
	}
	if !x.evActive || ts != x.evIn {
		x.evIn, x.evActive = ts, true
		x.evOut = x.outTS
		if x.started {
			x.evOut = x.outTS + uint32(int64(int32(ts-x.lastIn))*int64(x.outClock)/int64(max(x.inClock, 1)))
		}
	}
	ev := append([]byte(nil), payload[:4]...)
	dur := uint32(binary.BigEndian.Uint16(ev[2:4]))
	dur = dur * uint32(x.teOutClock) / uint32(max(x.teInClock, 1))
	binary.BigEndian.PutUint16(ev[2:4], uint16(min(dur, 0xFFFF)))
	return [][]byte{x.packet(uint8(x.teOut), p[1]&0x80 != 0, x.evOut, ev)}
}

func (x *xcoder) packet(pt uint8, marker bool, ts uint32, payload []byte) []byte {
	b := make([]byte, 12+len(payload))
	b[0] = 0x80
	b[1] = pt & 0x7F
	if marker {
		b[1] |= 0x80
	}
	binary.BigEndian.PutUint16(b[2:], x.seq)
	binary.BigEndian.PutUint32(b[4:], ts)
	binary.BigEndian.PutUint32(b[8:], x.ssrc)
	copy(b[12:], payload)
	x.seq++
	return b
}
