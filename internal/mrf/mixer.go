package mrf

import (
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
)

// Mixer mixes any number of parties at 16 kHz: each hears everyone but
// themselves (N-1 mixing), in their own codec and rate.
type Mixer struct {
	mu    sync.Mutex
	parts map[*Endpoint]*mixPart
	stop  chan struct{}
	once  sync.Once
}

type mixPart struct {
	in, out *Queue
	rate    int
	up      *codec.Resampler // party rate -> 16 kHz
	down    *codec.Resampler // 16 kHz -> party rate
}

const mixRate = 16000

// NewMixer starts a mixer.
func NewMixer() *Mixer {
	m := &Mixer{parts: map[*Endpoint]*mixPart{}, stop: make(chan struct{})}
	go m.run()
	return m
}

// Add joins an endpoint.
func (m *Mixer) Add(e *Endpoint) {
	rate := e.Rate()
	p := &mixPart{in: NewQueue(mixRate, 200*time.Millisecond), out: NewQueue(rate, 200*time.Millisecond), rate: rate}
	p.up, _ = codec.NewResampler(rate, mixRate)
	p.down, _ = codec.NewResampler(mixRate, rate)
	var buf []int16
	e.SetSink(func(pcm []int16) {
		if p.up != nil {
			buf = p.up.Process(pcm, buf[:0])
			p.in.Push(buf)
			return
		}
		p.in.Push(pcm)
	})
	e.Play(p.out)
	m.mu.Lock()
	m.parts[e] = p
	m.mu.Unlock()
}

// Remove takes an endpoint out.
func (m *Mixer) Remove(e *Endpoint) {
	m.mu.Lock()
	_, ok := m.parts[e]
	delete(m.parts, e)
	m.mu.Unlock()
	if ok {
		e.SetSink(nil)
		e.Stop()
	}
}

// Count is the number of parties.
func (m *Mixer) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.parts)
}

// Close stops mixing.
func (m *Mixer) Close() { m.once.Do(func() { close(m.stop) }) }

func (m *Mixer) run() {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	const n = mixRate / 50
	frames := map[*mixPart][]int16{}
	sum := make([]int32, n)
	var out, res []int16
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
		}
		m.mu.Lock()
		parts := make([]*mixPart, 0, len(m.parts))
		for _, p := range m.parts {
			parts = append(parts, p)
		}
		m.mu.Unlock()
		clear(sum)
		for _, p := range parts {
			f := frames[p]
			if len(f) != n {
				f = make([]int16, n)
				frames[p] = f
			}
			p.in.Read(f, mixRate)
			for i, v := range f {
				sum[i] += int32(v)
			}
		}
		for _, p := range parts {
			f := frames[p]
			if cap(out) < n {
				out = make([]int16, n)
			}
			out = out[:n]
			for i := range out {
				v := sum[i] - int32(f[i])
				switch {
				case v > 32767:
					v = 32767
				case v < -32768:
					v = -32768
				}
				out[i] = int16(v)
			}
			if p.down != nil {
				res = p.down.Process(out, res[:0])
				p.out.Push(res)
			} else {
				p.out.Push(out)
			}
		}
		for p := range frames {
			found := false
			for _, q := range parts {
				found = found || q == p
			}
			if !found {
				delete(frames, p)
			}
		}
	}
}
