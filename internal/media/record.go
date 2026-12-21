package media

// Call recording. The relay decodes what each party sends (whatever the
// codec: G.711, G.722, AMR, AMR-WB, Opus, G.729) and writes a stereo WAV:
// the caller on the left channel, the callee on the right. Audio is placed
// by RTP timestamp, so lost or late packets leave silence where they
// belong instead of shifting the rest of the call. While the call lasts
// each side goes to its own raw file; the WAV is assembled when the call
// ends.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// maxRecording bounds one recording (a stuck timestamp cannot fill a disk).
const maxRecording = 8 * time.Hour

type recSide struct {
	f       *os.File
	dec     codec.Codec
	rs      *codec.Resampler
	pt      int
	clock   int
	ssrc    uint32
	ts0     uint32
	base    int64 // sample index of ts0
	started bool
	end     int64 // samples written up to
	pcm     []int16
	out     []int16
}

type recorder struct {
	mu     sync.Mutex
	path   string
	rate   int
	start  time.Time
	sides  [2]*recSide
	closed bool
}

func newRecorder(path string, rate int) (*recorder, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	rec := &recorder{path: path, rate: rate, start: time.Now()}
	for i, suffix := range []string{".caller.raw", ".callee.raw"} {
		f, err := os.OpenFile(path+suffix, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o640)
		if err != nil {
			rec.abort()
			return nil, err
		}
		rec.sides[i] = &recSide{f: f, pt: -1}
	}
	return rec, nil
}

// write records one RTP packet from a party (side 0 the caller).
func (rec *recorder) write(side int, pkt []byte, format func(pt uint8) (sdp.Codec, bool)) {
	off, end, ok := rtpPayload(pkt)
	if !ok || off >= end {
		return
	}
	pt := int(pkt[1] & 0x7f)
	ts := binary.BigEndian.Uint32(pkt[4:8])
	ssrc := binary.BigEndian.Uint32(pkt[8:12])
	c, ok := format(uint8(pt))
	if !ok || !isAudioCodec(c) || strings.EqualFold(c.Name, "CN") {
		return // DTMF events, comfort noise, unknown formats
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	s := rec.sides[side]
	if rec.closed || s == nil {
		return
	}
	if s.dec == nil || s.pt != pt {
		if s.dec != nil {
			s.dec.Close()
			s.dec = nil
		}
		dec, err := codec.New(codec.Format{Name: c.Name, ClockRate: c.Rate, Fmtp: c.Fmtp})
		if err != nil {
			return // no decoder here for this codec: that party stays silent
		}
		rs, err := codec.NewResampler(dec.SampleRate(), rec.rate)
		if err != nil {
			dec.Close()
			return
		}
		s.dec, s.rs, s.pt, s.clock = dec, rs, pt, c.Rate
	}
	if !s.started || ssrc != s.ssrc {
		s.started, s.ssrc, s.ts0 = true, ssrc, ts
		s.base = int64(time.Since(rec.start)) * int64(rec.rate) / int64(time.Second)
	}
	at := s.base + int64(int32(ts-s.ts0))*int64(rec.rate)/int64(s.clock)
	if at < 0 || at > int64(maxRecording/time.Second)*int64(rec.rate) {
		return
	}
	var err error
	s.pcm, err = s.dec.Decode(pkt[off:end], s.pcm[:0])
	if err != nil || len(s.pcm) == 0 {
		return
	}
	s.out = s.rs.Process(s.pcm, s.out[:0])
	buf := make([]byte, 2*len(s.out))
	for i, v := range s.out {
		binary.LittleEndian.PutUint16(buf[2*i:], uint16(v))
	}
	if _, err := s.f.WriteAt(buf, at*2); err == nil && at+int64(len(s.out)) > s.end {
		s.end = at + int64(len(s.out))
	}
}

func (rec *recorder) abort() {
	for i, s := range rec.sides {
		if s == nil {
			continue
		}
		if s.dec != nil {
			s.dec.Close()
		}
		if s.f != nil {
			s.f.Close()
			_ = os.Remove(s.f.Name())
		}
		rec.sides[i] = nil
	}
}

// finish assembles the WAV and returns its path ("" when nothing was
// heard).
func (rec *recorder) finish() (string, error) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.closed {
		return "", nil
	}
	rec.closed = true
	defer rec.abort()
	a, b := rec.sides[0], rec.sides[1]
	frames := max(a.end, b.end)
	if frames == 0 {
		return "", nil
	}
	tmp := rec.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return "", err
	}
	w := bufio.NewWriterSize(f, 256<<10)
	dataLen := uint32(frames * 4)
	hdr := make([]byte, 44)
	copy(hdr[0:], "RIFF")
	binary.LittleEndian.PutUint32(hdr[4:], 36+dataLen)
	copy(hdr[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(hdr[16:], 16)
	binary.LittleEndian.PutUint16(hdr[20:], 1) // PCM
	binary.LittleEndian.PutUint16(hdr[22:], 2) // stereo
	binary.LittleEndian.PutUint32(hdr[24:], uint32(rec.rate))
	binary.LittleEndian.PutUint32(hdr[28:], uint32(rec.rate*4))
	binary.LittleEndian.PutUint16(hdr[32:], 4)
	binary.LittleEndian.PutUint16(hdr[34:], 16)
	copy(hdr[36:], "data")
	binary.LittleEndian.PutUint32(hdr[40:], dataLen)
	_, _ = w.Write(hdr)
	const chunk = 32 << 10 // frames per pass
	la, lb := make([]byte, chunk*2), make([]byte, chunk*2)
	out := make([]byte, chunk*4)
	for pos := int64(0); pos < frames; pos += chunk {
		n := min(int64(chunk), frames-pos)
		readAt(a.f, la[:n*2], pos*2)
		readAt(b.f, lb[:n*2], pos*2)
		for i := int64(0); i < n; i++ {
			copy(out[i*4:], la[i*2:i*2+2])
			copy(out[i*4+2:], lb[i*2:i*2+2])
		}
		if _, err := w.Write(out[:n*4]); err != nil {
			f.Close()
			return "", err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return rec.path, os.Rename(tmp, rec.path)
}

// readAt fills b from f at off; what is past the end (or never written)
// is silence.
func readAt(f *os.File, b []byte, off int64) {
	n, err := f.ReadAt(b, off)
	if err != nil && !errors.Is(err, io.EOF) {
		n = 0
	}
	clear(b[n:])
}

// ---------------------------------------------------------------- relay side

// SetRecording sets where recordings go and their sample rate.
func (r *Relay) SetRecording(dir string, rate int) {
	if rate != 8000 && rate != 16000 && rate != 48000 {
		rate = 16000
	}
	r.mu.Lock()
	r.recDir, r.recRate = dir, rate
	r.mu.Unlock()
}

// ErrNoRecording is returned when recording is not set up or the call has
// no audio here.
var ErrNoRecording = errors.New("media: no recording for this call")

// StartRecording records a live anchoring's audio; it returns the file the
// recording will be in when the call ends.
func (r *Relay) StartRecording(key string) (string, error) {
	r.mu.Lock()
	sess, dir, rate := r.sessions[key], r.recDir, r.recRate
	r.mu.Unlock()
	if sess == nil || dir == "" {
		return "", ErrNoRecording
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for _, st := range sess.streams {
		if cur := st.rec.Load(); cur != nil {
			return cur.path, nil
		}
		if !st.audio {
			continue
		}
		name := safeName(sess.callID)
		if name == "" {
			name = safeName(key)
		}
		now := time.Now().UTC()
		path := filepath.Join(dir, now.Format("2006-01-02"), now.Format("150405")+"-"+name+".wav")
		rec, err := newRecorder(path, rate)
		if err != nil {
			return "", err
		}
		st.rec.Store(rec)
		st.kernelSync() // recording needs every packet here
		return path, nil
	}
	return "", ErrNoRecording
}

func safeName(s string) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			return r
		}
		return '_'
	}, s)
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// ExpireRecordings removes recordings older than days and empty day
// directories; it returns how many files went.
func ExpireRecordings(dir string, days int) int {
	if dir == "" || days <= 0 {
		return 0
	}
	cut := time.Now().AddDate(0, 0, -days)
	n := 0
	entries, _ := os.ReadDir(dir)
	for _, d := range entries {
		if !d.IsDir() {
			continue
		}
		sub := filepath.Join(dir, d.Name())
		files, _ := os.ReadDir(sub)
		left := 0
		for _, f := range files {
			info, err := f.Info()
			if err == nil && info.ModTime().Before(cut) && strings.HasSuffix(f.Name(), ".wav") {
				if os.Remove(filepath.Join(sub, f.Name())) == nil {
					n++
					continue
				}
			}
			left++
		}
		if left == 0 {
			_ = os.Remove(sub)
		}
	}
	return n
}

// RecordingPath resolves a recording's name (as call records give it) under
// dir, refusing anything outside it.
func RecordingPath(dir, name string) (string, error) {
	clean := filepath.Clean("/" + name)
	p := filepath.Join(dir, clean)
	if dir == "" || !strings.HasPrefix(p, filepath.Clean(dir)+string(os.PathSeparator)) || !strings.HasSuffix(p, ".wav") {
		return "", fmt.Errorf("media: no such recording")
	}
	return p, nil
}
