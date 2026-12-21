package video

import (
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Format is one side's negotiated video format.
type Format struct {
	Name string
	PT   uint8
	Fmtp string
}

type depacketizer interface {
	push(p []byte, marker bool, ts uint32, lost bool) (frame []byte, key, ok bool)
}

// Transcoder translates one direction of a video stream.
type Transcoder struct {
	mu      sync.Mutex
	in, out Format
	kbps    int
	dec     Decoder
	enc     Encoder
	depack  depacketizer

	ssrc     uint32
	seq      uint16
	picID    uint16
	srcSSRC  uint32
	lastSeq  int // -1 before the first packet
	haveKey  bool
	forceKey atomic.Bool
	needKey  bool
	lastPLI  time.Time
	closed   bool

	// Counters for the console.
	Frames, Keyframes, Dropped atomic.Uint64
}

// NewTranscoder makes a transcoder from one format to another at about
// kbps (the encoder starts with the first decoded picture).
func NewTranscoder(in, out Format, kbps int) (*Transcoder, error) {
	in.Name, out.Name = Name(in.Name), Name(out.Name)
	dec, err := NewDecoder(in.Name)
	if err != nil {
		return nil, err
	}
	if ok, why := Supported(out.Name); !ok {
		dec.Close()
		return nil, &unsupported{out.Name, why}
	}
	if kbps <= 0 {
		kbps = 768
	}
	t := &Transcoder{in: in, out: out, kbps: kbps, dec: dec, ssrc: rand.Uint32(), seq: uint16(rand.Uint32()), picID: uint16(rand.Uint32()) & 0x7FFF,
		lastSeq: -1, needKey: true}
	t.depack = newDepack(in.Name)
	return t, nil
}

type unsupported struct{ name, why string }

func (u *unsupported) Error() string { return "video: cannot encode " + u.name + ": " + u.why }

// Names describes the translation ("VP8 → H264").
func (t *Transcoder) Names() (string, string) { return t.in.Name, t.out.Name }

// RequestKeyframe makes the next output frame a keyframe (the receiver
// asked).
func (t *Transcoder) RequestKeyframe() { t.forceKey.Store(true) }

// Process translates one RTP packet of the input format into zero or more
// RTP packets of the output format.
func (t *Transcoder) Process(pkt []byte) [][]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || len(pkt) < 12 || pkt[0]>>6 != 2 {
		return nil
	}
	off := 12 + 4*int(pkt[0]&0x0F)
	if pkt[0]&0x10 != 0 {
		if len(pkt) < off+4 {
			return nil
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(pkt[off+2:]))
	}
	end := len(pkt)
	if pkt[0]&0x20 != 0 && end > 0 {
		end -= int(pkt[end-1])
	}
	if off > end || pkt[1]&0x7F != t.in.PT {
		return nil
	}
	marker := pkt[1]&0x80 != 0
	seq := binary.BigEndian.Uint16(pkt[2:])
	ts := binary.BigEndian.Uint32(pkt[4:])
	t.srcSSRC = binary.BigEndian.Uint32(pkt[8:])
	lost := t.lastSeq >= 0 && seq != uint16(t.lastSeq+1)
	if t.lastSeq >= 0 && int16(seq-uint16(t.lastSeq)) <= 0 {
		return nil // late or repeated
	}
	t.lastSeq = int(seq)
	frame, key, ok := t.depack.push(pkt[off:end], marker, ts, lost)
	if lost {
		t.needKey = true
	}
	if !ok {
		return nil
	}
	if !t.haveKey && !key {
		t.Dropped.Add(1)
		t.needKey = true
		return nil // nothing to decode until a keyframe
	}
	if key {
		t.haveKey, t.needKey = true, false
	}
	pic, err := t.dec.Decode(frame)
	if err != nil {
		t.Dropped.Add(1)
		t.needKey = true
		return nil
	}
	if pic == nil {
		return nil
	}
	if t.enc == nil || pic.W != t.encW() || pic.H != t.encH() {
		if t.enc != nil {
			t.enc.Close()
		}
		enc, err := NewEncoder(t.out.Name, pic.W, pic.H, t.kbps)
		if err != nil {
			t.Dropped.Add(1)
			return nil
		}
		t.enc = &sized{Encoder: enc, w: pic.W, h: pic.H}
		t.forceKey.Store(true)
	}
	out, isKey, err := t.enc.Encode(pic, ts, t.forceKey.Swap(false))
	if err != nil || len(out) == 0 {
		return nil
	}
	t.Frames.Add(1)
	if isKey {
		t.Keyframes.Add(1)
	}
	payloads := Packetize(t.out.Name, out, t.picID)
	if t.out.Name == VP8 {
		t.picID = (t.picID + 1) & 0x7FFF
	}
	pkts := make([][]byte, 0, len(payloads))
	for i, p := range payloads {
		b := make([]byte, 12+len(p))
		b[0], b[1] = 0x80, t.out.PT&0x7F
		if i == len(payloads)-1 {
			b[1] |= 0x80
		}
		binary.BigEndian.PutUint16(b[2:], t.seq)
		binary.BigEndian.PutUint32(b[4:], ts)
		binary.BigEndian.PutUint32(b[8:], t.ssrc)
		copy(b[12:], p)
		t.seq++
		pkts = append(pkts, b)
	}
	return pkts
}

func (t *Transcoder) encW() int { return t.enc.(*sized).w }
func (t *Transcoder) encH() int { return t.enc.(*sized).h }

// sized remembers an encoder's picture size.
type sized struct {
	Encoder
	w, h int
}

// Feedback returns an RTCP packet asking the sender for a keyframe when
// the decoder needs one (at most every 300 ms), or nil.
func (t *Transcoder) Feedback() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.needKey || t.srcSSRC == 0 || time.Since(t.lastPLI) < 300*time.Millisecond {
		return nil
	}
	t.lastPLI = time.Now()
	return pli(t.ssrc, t.srcSSRC)
}

// Close releases the codecs.
func (t *Transcoder) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	t.dec.Close()
	if t.enc != nil {
		t.enc.Close()
	}
}
