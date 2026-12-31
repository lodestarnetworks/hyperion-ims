package media

// Audio the relay plays into a call itself, in the codec the receiving
// party uses (and SRTP when it uses it):
//
//   - the hold announcement, played to a party put on hold while what the
//     holding party sends is held back (rtpengine's play_media with
//     block-egress);
//   - ringback, played to the caller while the callee's early media is
//     silent (carriers that answer 183 with SDP and send nothing, or
//     silence, until the far end answers). The callee's first audible
//     audio ends it.

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// AudioSource makes a fresh source for each use (sources keep their
// position).
type AudioSource func() mrf.Source

// Kinds of generated audio.
const (
	genHold     = 1
	genRingback = 2
)

// ringbackWait is how long the callee's early media may stay silent before
// the relay plays ringback.
var ringbackWait = 500 * time.Millisecond

// audibleRMS is the level (of 32767) above which a packet counts as sound;
// silence and comfort noise sit far below, a ringback tone far above.
const audibleRMS = 250

// The clocks that pace generated audio: genAfter ends the wait before it
// plays (ringback's), genTicker gives each packet's turn. startGen hands
// each generator the ones set when it starts; tests replace them to end
// the wait and give each turn themselves.
var (
	genAfter  = time.After
	genTicker = func(d time.Duration) (<-chan time.Time, func()) {
		t := time.NewTicker(d)
		return t.C, t.Stop
	}
)

type generator struct {
	st      *stream
	side    int // the party hearing the audio
	kind    int
	stop    chan struct{}
	once    sync.Once
	playing atomic.Bool
	ended   atomic.Bool
	after   func(time.Duration) <-chan time.Time
	ticker  func(time.Duration) (<-chan time.Time, func())

	mu       sync.Mutex
	decoders map[uint8]codec.Codec
	loud     int // consecutive audible packets from the far end
}

// SetAudio sets what the relay plays: the hold announcement (nil: none)
// and the ringback for silent early media (nil: UK ringback).
func (r *Relay) SetAudio(hold, ringback AudioSource) {
	r.mu.Lock()
	r.holdAudio, r.ringback = hold, ringback
	r.mu.Unlock()
}

func (r *Relay) audio() (hold, ringback AudioSource) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hold, ringback = r.holdAudio, r.ringback
	if ringback == nil {
		ringback = func() mrf.Source { s, _ := mrf.Tone("ringback"); return s }
	}
	return hold, ringback
}

// startGen plays a source to one party of a stream after wait. A
// generator of the same kind already running is kept.
func (st *stream) startGen(side, kind int, src mrf.Source, wait time.Duration) {
	f := st.sendFmt[side].Load()
	if f == nil || src == nil {
		return
	}
	if cur := st.gen[side].Load(); cur != nil && !cur.ended.Load() {
		if cur.kind == kind {
			return
		}
		cur.halt()
	}
	g := &generator{st: st, side: side, kind: kind, stop: make(chan struct{}), decoders: map[uint8]codec.Codec{},
		after: genAfter, ticker: genTicker}
	// With nothing to wait for the other party's audio is held back from
	// this moment, not from whenever the generator's goroutine first
	// runs: a packet could slip through in between.
	g.playing.Store(wait <= 0)
	st.gen[side].Store(g)
	st.kernelSync() // the relay plays to the party: packets come back to it
	format := *f
	safe.Go(nil, "relay audio", func() { g.run(src, format, wait) })
}

// stopGen ends the generator playing to a party (of the kind given, or
// any with 0).
func (st *stream) stopGen(side, kind int) {
	if g := st.gen[side].Load(); g != nil && (kind == 0 || g.kind == kind) {
		g.halt()
	}
}

func (g *generator) halt() {
	g.once.Do(func() { close(g.stop) })
}

func (g *generator) finish() {
	g.ended.Store(true)
	g.halt()
	if g.st.gen[g.side].CompareAndSwap(g, nil) {
		g.st.kernelSync()
	}
	g.mu.Lock()
	for pt, d := range g.decoders {
		d.Close()
		delete(g.decoders, pt)
	}
	g.mu.Unlock()
}

func (g *generator) run(src mrf.Source, f sdp.Codec, wait time.Duration) {
	defer g.finish()
	enc, err := codec.New(codec.Format{Name: f.Name, ClockRate: f.Rate, Fmtp: f.Fmtp, MaxKbps: f.AS})
	if err != nil {
		return // a codec this host cannot encode: nothing is played
	}
	defer enc.Close()
	if wait > 0 {
		select {
		case <-g.stop:
			return
		case <-g.after(wait):
		}
	}
	g.playing.Store(true)
	rate := enc.SampleRate()
	n := rate / 50
	pcm := make([]int16, n)
	ssrc, seq, ts := rand.Uint32(), uint16(rand.Uint32()), rand.Uint32()
	clock := f.Rate
	if clock <= 0 {
		clock = 8000
	}
	pt := uint8(atoi(f.PT))
	marker := true
	var scratch []byte
	pkt := make([]byte, 0, 1500)
	tick, stopTicks := g.ticker(20 * time.Millisecond)
	defer stopTicks()
	for {
		select {
		case <-g.stop:
			return
		case <-tick:
		}
		got := src.Read(pcm, rate)
		clear(pcm[got:])
		if payload, err := enc.Encode(pcm); err == nil && len(payload) > 0 {
			pkt = pkt[:12]
			pkt[0] = 0x80
			pkt[1] = pt & 0x7F
			if marker {
				pkt[1] |= 0x80
				marker = false
			}
			binary.BigEndian.PutUint16(pkt[2:], seq)
			binary.BigEndian.PutUint32(pkt[4:], ts)
			binary.BigEndian.PutUint32(pkt[8:], ssrc)
			pkt = append(pkt, payload...)
			g.st.send(g.side, 0, pkt, true, &scratch)
			seq++
		}
		ts += uint32(clock / 50)
		if got < n {
			return // the source ended
		}
	}
}

// blocks tells whether an RTP packet for the party hearing the generator is
// held back. Ringback ends at the far end's first audible audio.
func (g *generator) blocks(p []byte) bool {
	if g.ended.Load() {
		return false
	}
	if g.kind == genRingback && g.audible(p) {
		g.halt()
		return false
	}
	return g.playing.Load()
}

// audible decodes a packet and tells whether it carries sound (two packets
// in a row above the threshold). Formats the relay cannot decode count as
// sound, so their media is never held back.
func (g *generator) audible(p []byte) bool {
	off, end, ok := rtpPayload(p)
	if !ok {
		return false
	}
	pt := p[1] & 0x7F
	f, known := g.st.formatOf(pt)
	if !known {
		return true
	}
	if !isAudioCodec(f) {
		return false // telephone-event, comfort noise
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended.Load() {
		return false
	}
	d := g.decoders[pt]
	if d == nil {
		var err error
		if d, err = codec.New(codec.Format{Name: f.Name, ClockRate: f.Rate, Fmtp: f.Fmtp}); err != nil {
			return true
		}
		g.decoders[pt] = d
	}
	pcm, err := d.Decode(p[off:end], nil)
	if err != nil {
		return true
	}
	if rms(pcm) >= audibleRMS {
		g.loud++
	} else {
		g.loud = 0
	}
	return g.loud >= 2
}

func rms(pcm []int16) float64 {
	if len(pcm) == 0 {
		return 0
	}
	var sum float64
	for _, v := range pcm {
		sum += float64(v) * float64(v)
	}
	return math.Sqrt(sum / float64(len(pcm)))
}

// Answered ends ringback for silent early media on an anchoring: the call
// was answered (the 200 OK may carry no SDP when the answer came early).
func (r *Relay) Answered(key string) {
	r.mu.Lock()
	sess := r.sessions[key]
	r.mu.Unlock()
	if sess == nil {
		return
	}
	sess.mu.Lock()
	sess.answered = true
	for _, st := range sess.streams {
		st.stopGen(0, genRingback)
	}
	sess.mu.Unlock()
	r.recordAnswered(sess)
}
