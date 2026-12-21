package mrf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"time"
)

// Audio is a mono 16-bit PCM clip at its own sample rate.
type Audio struct {
	Rate int
	PCM  []int16
}

// Duration is the clip's length.
func (a Audio) Duration() time.Duration {
	if a.Rate == 0 {
		return 0
	}
	return time.Duration(len(a.PCM)) * time.Second / time.Duration(a.Rate)
}

// At returns the clip converted to a sample rate.
func (a Audio) At(rate int) Audio {
	if a.Rate == rate || len(a.PCM) == 0 {
		return Audio{Rate: rate, PCM: a.PCM}
	}
	return Audio{Rate: rate, PCM: Resample(a.PCM, a.Rate, rate)}
}

// ---------------------------------------------------------------- WAV

var errWAV = errors.New("mrf: not a WAV file this server can read")

// ReadWAV reads a RIFF WAVE file: 8 or 16-bit linear PCM, A-law or μ-law,
// mono or stereo (mixed down), any sample rate.
func ReadWAV(r io.Reader) (Audio, error) {
	b, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return Audio{}, err
	}
	if len(b) < 12 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return Audio{}, errWAV
	}
	var format, channels, bits int
	var rate int
	var data []byte
	for p := 12; p+8 <= len(b); {
		id, size := string(b[p:p+4]), int(binary.LittleEndian.Uint32(b[p+4:]))
		body := b[p+8:]
		if size > len(body) {
			size = len(body)
		}
		switch id {
		case "fmt ":
			if size < 16 {
				return Audio{}, errWAV
			}
			format = int(binary.LittleEndian.Uint16(body))
			channels = int(binary.LittleEndian.Uint16(body[2:]))
			rate = int(binary.LittleEndian.Uint32(body[4:]))
			bits = int(binary.LittleEndian.Uint16(body[14:]))
			if format == 0xFFFE && size >= 26 { // WAVE_FORMAT_EXTENSIBLE: the sub-format's first word
				format = int(binary.LittleEndian.Uint16(body[24:]))
			}
		case "data":
			data = body[:size]
		}
		p += 8 + size + size%2
	}
	if data == nil || channels < 1 || channels > 2 || rate < 4000 || rate > 192000 {
		return Audio{}, errWAV
	}
	var pcm []int16
	switch {
	case format == 1 && bits == 16:
		for i := 0; i+1 < len(data); i += 2 {
			pcm = append(pcm, int16(binary.LittleEndian.Uint16(data[i:])))
		}
	case format == 1 && bits == 8:
		for _, v := range data {
			pcm = append(pcm, int16(int(v)-128)<<8)
		}
	case format == 6 && bits == 8: // A-law
		for _, v := range data {
			pcm = append(pcm, alaw2linear(v))
		}
	case format == 7 && bits == 8: // μ-law
		for _, v := range data {
			pcm = append(pcm, ulaw2linear(v))
		}
	default:
		return Audio{}, fmt.Errorf("%w (format %d, %d bits)", errWAV, format, bits)
	}
	if channels == 2 {
		mono := make([]int16, len(pcm)/2)
		for i := range mono {
			mono[i] = int16((int32(pcm[2*i]) + int32(pcm[2*i+1])) / 2)
		}
		pcm = mono
	}
	return Audio{Rate: rate, PCM: pcm}, nil
}

// LoadWAV reads a WAV file.
func LoadWAV(path string) (Audio, error) {
	f, err := os.Open(path)
	if err != nil {
		return Audio{}, err
	}
	defer f.Close()
	return ReadWAV(f)
}

// WAV encodes the clip as a 16-bit mono WAV file.
func (a Audio) WAV() []byte {
	var b bytes.Buffer
	n := len(a.PCM) * 2
	b.WriteString("RIFF")
	_ = binary.Write(&b, binary.LittleEndian, uint32(36+n))
	b.WriteString("WAVEfmt ")
	for _, v := range []any{uint32(16), uint16(1), uint16(1), uint32(a.Rate), uint32(a.Rate * 2), uint16(2), uint16(16)} {
		_ = binary.Write(&b, binary.LittleEndian, v)
	}
	b.WriteString("data")
	_ = binary.Write(&b, binary.LittleEndian, uint32(n))
	_ = binary.Write(&b, binary.LittleEndian, a.PCM)
	return b.Bytes()
}

// SaveWAV writes the clip atomically.
func (a Audio) SaveWAV(path string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, a.WAV(), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func alaw2linear(v byte) int16 {
	v ^= 0x55
	t := int16(v&0x0F) << 4
	seg := (v & 0x70) >> 4
	switch seg {
	case 0:
		t += 8
	case 1:
		t += 0x108
	default:
		t += 0x108
		t <<= seg - 1
	}
	if v&0x80 != 0 {
		return t
	}
	return -t
}

func ulaw2linear(v byte) int16 {
	v = ^v
	t := (int16(v&0x0F) << 3) + 0x84
	t <<= (v & 0x70) >> 4
	if v&0x80 != 0 {
		return 0x84 - t
	}
	return t - 0x84
}

// ---------------------------------------------------------------- resampling

// Resample converts PCM between any two rates with a Kaiser-windowed sinc
// interpolator: 32 zero crossings either side at the lower of the two
// rates, about 80 dB of rejection, flat to within a few hundred hertz of
// the lower Nyquist frequency. Going down, nothing above the new Nyquist
// frequency folds back into the speech band (an 8 kHz call keeps 3.4 kHz
// of a 24 kHz recording, and none of its sibilance as noise). It is meant
// for prompts and clips prepared ahead of playing.
func Resample(in []int16, from, to int) []int16 {
	if from == to || len(in) == 0 || from <= 0 || to <= 0 {
		return in
	}
	k := resampleKernel(from, to)
	n := int(int64(len(in)) * int64(k.up) / int64(k.down))
	out := make([]int16, n)
	for i := range out {
		// Output sample i sits at input position i*down/up.
		pos := int64(i) * int64(k.down)
		c, phase := int(pos/int64(k.up)), int(pos%int64(k.up))
		taps := k.taps[phase]
		first := c - k.half + 1
		lo, hi := 0, len(taps)
		if first < 0 {
			lo = -first
		}
		if over := first + len(taps) - len(in); over > 0 {
			hi -= over
		}
		var acc float64
		for j := lo; j < hi; j++ {
			acc += float64(in[first+j]) * taps[j]
		}
		out[i] = clampF(acc)
	}
	return out
}

// kernel holds the interpolation filter of one pair of rates: for each
// position an output sample can take between two input samples (up of
// them), the weights of the 2*half input samples around it.
type kernel struct {
	up, down, half int
	taps           [][]float64
}

var kernels sync.Map // [2]int{from, to} -> *kernel

const (
	resampleCrossings = 32   // zero crossings of the sinc either side
	resampleBeta      = 8.0  // Kaiser window: about 80 dB
	resampleCutoff    = 0.94 // of the lower Nyquist frequency
	resampleMaxPhases = 4096
)

func resampleKernel(from, to int) *kernel {
	key := [2]int{from, to}
	if v, ok := kernels.Load(key); ok {
		return v.(*kernel)
	}
	g := gcdInt(from, to)
	up, down := to/g, from/g
	// Rates with no small common measure are taken to the nearest of
	// 4096 positions: the error is far below a sample.
	for up > resampleMaxPhases {
		up, down = (up+1)/2, (down+1)/2
	}
	// The cut-off as a fraction of the input's Nyquist frequency.
	fc := resampleCutoff * math.Min(1, float64(to)/float64(from))
	half := int(math.Ceil(resampleCrossings / fc))
	k := &kernel{up: up, down: down, half: half, taps: make([][]float64, up)}
	i0 := bessel0(resampleBeta)
	for phase := range k.taps {
		frac := float64(phase) / float64(up)
		taps := make([]float64, 2*half)
		var sum float64
		for j := range taps {
			// The input sample j of this window is x samples before
			// the output position.
			x := frac + float64(half-1-j)
			s := fc
			if x != 0 {
				s = math.Sin(math.Pi*fc*x) / (math.Pi * x)
			}
			r := x / float64(half)
			w := 0.0
			if r > -1 && r < 1 {
				w = bessel0(resampleBeta*math.Sqrt(1-r*r)) / i0
			}
			taps[j] = s * w
			sum += taps[j]
		}
		for j := range taps {
			taps[j] /= sum // exactly unity at DC for every position
		}
		k.taps[phase] = taps
	}
	v, _ := kernels.LoadOrStore(key, k)
	return v.(*kernel)
}

// bessel0 is the modified Bessel function of the first kind, order zero.
func bessel0(x float64) float64 {
	sum, term := 1.0, 1.0
	for n := 1; n < 64; n++ {
		term *= (x / 2) / float64(n)
		sum += term * term
		if term*term < 1e-18*sum {
			break
		}
	}
	return sum
}

func gcdInt(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func clampF(v float64) int16 {
	switch {
	case v > 32767:
		return 32767
	case v < -32768:
		return -32768
	}
	return int16(math.Round(v))
}

// ---------------------------------------------------------------- sources

// Source produces audio for an endpoint to send. Read fills pcm at the
// given rate and returns how many samples it wrote; fewer than len(pcm)
// means the source has ended.
type Source interface {
	Read(pcm []int16, rate int) int
}

// clipSource plays a clip once, or in a loop.
type clipSource struct {
	clip Audio
	loop bool
	mu   sync.Mutex
	conv map[int][]int16
	pos  int
}

// Clip returns a source playing a clip once.
func Clip(a Audio) Source { return &clipSource{clip: a, conv: map[int][]int16{}} }

// Loop returns a source repeating a clip until stopped.
func Loop(a Audio) Source { return &clipSource{clip: a, loop: true, conv: map[int][]int16{}} }

func (c *clipSource) Read(pcm []int16, rate int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	data, ok := c.conv[rate]
	if !ok {
		data = c.clip.At(rate).PCM
		c.conv[rate] = data
	}
	if len(data) == 0 {
		return 0
	}
	n := 0
	for n < len(pcm) {
		if c.pos >= len(data) {
			if !c.loop {
				break
			}
			c.pos = 0
		}
		k := copy(pcm[n:], data[c.pos:])
		n += k
		c.pos += k
	}
	return n
}

// silence plays nothing for a while.
type silence struct{ left time.Duration }

// Silence returns a source of d of silence.
func Silence(d time.Duration) Source { return &silence{left: d} }

func (s *silence) Read(pcm []int16, rate int) int {
	n := int(s.left * time.Duration(rate) / time.Second)
	if n > len(pcm) {
		n = len(pcm)
	}
	for i := 0; i < n; i++ {
		pcm[i] = 0
	}
	s.left -= time.Duration(n) * time.Second / time.Duration(rate)
	return n
}

// Sequence plays sources one after another.
func Sequence(srcs ...Source) Source { return &sequence{srcs: srcs} }

type sequence struct {
	srcs []Source
}

func (s *sequence) Read(pcm []int16, rate int) int {
	n := 0
	for n < len(pcm) && len(s.srcs) > 0 {
		k := s.srcs[0].Read(pcm[n:], rate)
		n += k
		if n < len(pcm) {
			s.srcs = s.srcs[1:]
		}
	}
	return n
}

// ---------------------------------------------------------------- tones

// ToneStep is one step of a cadence: frequencies (none for a pause) for a
// duration.
type ToneStep struct {
	Freqs []float64
	Dur   time.Duration
}

// tones are the call progress tones and signals, by name. UK tones follow
// SIN 350 / ITU-T E.180, US ones ANSI T1.401.
var tones = map[string]struct {
	steps []ToneStep
	loop  bool
	level float64
}{
	"ringback":     {[]ToneStep{{[]float64{400, 450}, 400 * ms}, {nil, 200 * ms}, {[]float64{400, 450}, 400 * ms}, {nil, 2000 * ms}}, true, 0.25},
	"ringback-us":  {[]ToneStep{{[]float64{440, 480}, 2000 * ms}, {nil, 4000 * ms}}, true, 0.25},
	"busy":         {[]ToneStep{{[]float64{400}, 375 * ms}, {nil, 375 * ms}}, true, 0.3},
	"congestion":   {[]ToneStep{{[]float64{400}, 400 * ms}, {nil, 350 * ms}, {[]float64{400}, 225 * ms}, {nil, 525 * ms}}, true, 0.3},
	"dial":         {[]ToneStep{{[]float64{350, 450}, 1000 * ms}}, true, 0.25},
	"unobtainable": {[]ToneStep{{[]float64{400}, 1000 * ms}}, true, 0.3},
	"waiting":      {[]ToneStep{{[]float64{400}, 100 * ms}, {nil, 2500 * ms}}, true, 0.3},
	"beep":         {[]ToneStep{{[]float64{1000}, 250 * ms}}, false, 0.35},
	"pip":          {[]ToneStep{{[]float64{1000}, 100 * ms}, {nil, 900 * ms}}, false, 0.35},
	"sit":          {[]ToneStep{{[]float64{950}, 330 * ms}, {[]float64{1400}, 330 * ms}, {[]float64{1800}, 330 * ms}, {nil, 1000 * ms}}, false, 0.3},
	"error":        {[]ToneStep{{[]float64{480}, 150 * ms}, {nil, 100 * ms}, {[]float64{480}, 150 * ms}, {nil, 300 * ms}}, false, 0.3},
	"ok":           {[]ToneStep{{[]float64{880}, 120 * ms}, {[]float64{1320}, 180 * ms}, {nil, 200 * ms}}, false, 0.3},
}

const ms = time.Millisecond

// ToneNames lists the built-in tones.
func ToneNames() []string {
	var out []string
	for k := range tones {
		out = append(out, k)
	}
	return out
}

// Tone returns a named tone ("ringback", "busy", "beep", "sit" ...), or a
// steady tone written as "tone:440" or "tone:350+440". ok is false for an
// unknown name.
func Tone(name string) (Source, bool) {
	name = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "tone:")
	if t, ok := tones[name]; ok {
		return &toneSource{steps: t.steps, loop: t.loop, level: t.level}, true
	}
	var fs []float64
	for _, p := range strings.Split(name, "+") {
		var f float64
		if _, err := fmt.Sscanf(p, "%g", &f); err != nil || f < 20 || f > 4000 {
			return nil, false
		}
		fs = append(fs, f)
	}
	return &toneSource{steps: []ToneStep{{fs, time.Second}}, loop: true, level: 0.25}, true
}

// Tones returns a source playing the steps once.
func Tones(steps ...ToneStep) Source { return &toneSource{steps: steps, level: 0.3} }

type toneSource struct {
	steps []ToneStep
	loop  bool
	level float64
	step  int
	pos   int // samples into the step
	phase []float64
}

func (t *toneSource) Read(pcm []int16, rate int) int {
	n := 0
	for n < len(pcm) {
		if t.step >= len(t.steps) {
			if !t.loop || len(t.steps) == 0 {
				return n
			}
			t.step = 0
		}
		st := t.steps[t.step]
		total := int(st.Dur * time.Duration(rate) / time.Second)
		if len(t.phase) < len(st.Freqs) {
			t.phase = make([]float64, len(st.Freqs))
		}
		amp := 32767 * t.level / math.Max(1, float64(len(st.Freqs)))
		for n < len(pcm) && t.pos < total {
			var v float64
			for i, f := range st.Freqs {
				v += math.Sin(t.phase[i])
				t.phase[i] += 2 * math.Pi * f / float64(rate)
				if t.phase[i] > 2*math.Pi {
					t.phase[i] -= 2 * math.Pi
				}
			}
			pcm[n] = clampF(v * amp)
			n++
			t.pos++
		}
		if t.pos >= total {
			t.step++
			t.pos = 0
		}
	}
	return n
}

// ---------------------------------------------------------------- queue

// Queue is a source fed with audio from elsewhere (the other party of a
// bridge, an echo): Push adds samples at the queue's rate and Read plays
// them, or silence while empty. It never ends, and drops the oldest audio
// beyond its maximum delay.
type Queue struct {
	mu   sync.Mutex
	rate int
	buf  []int16
	max  int
}

// NewQueue makes a queue holding audio at rate, at most maxDelay of it.
func NewQueue(rate int, maxDelay time.Duration) *Queue {
	return &Queue{rate: rate, max: int(maxDelay * time.Duration(rate) / time.Second)}
}

// Push appends samples.
func (q *Queue) Push(pcm []int16) {
	q.mu.Lock()
	q.buf = append(q.buf, pcm...)
	if over := len(q.buf) - q.max; over > 0 {
		q.buf = append(q.buf[:0], q.buf[over:]...)
	}
	q.mu.Unlock()
}

// Read implements Source; rate must be the queue's.
func (q *Queue) Read(pcm []int16, rate int) int {
	q.mu.Lock()
	n := copy(pcm, q.buf)
	q.buf = append(q.buf[:0], q.buf[n:]...)
	q.mu.Unlock()
	for i := n; i < len(pcm); i++ {
		pcm[i] = 0
	}
	return len(pcm)
}
