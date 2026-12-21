package mrf

import (
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
)

// VideoMixer is a conference's video (continuous presence): each party's
// video is decoded, and each party is sent the others' pictures side by
// side in a grid, encoded in its own codec at its own bandwidth. A party
// joining or asking for one gets a keyframe; a party whose video cannot
// be decoded is asked for one.
type VideoMixer struct {
	W, H, FPS int

	mu    sync.Mutex
	parts []*vpart
	stop  chan struct{}
	once  sync.Once
}

type vpart struct {
	side  *VideoSide
	mu    sync.Mutex
	dec   video.Decoder
	pic   *video.Picture
	enc   video.Encoder
	codec string
	key   atomic.Bool
	ts    uint32
}

// NewVideoMixer starts a mixer making 640x480 pictures at 15 a second.
func NewVideoMixer() *VideoMixer {
	m := &VideoMixer{W: 640, H: 480, FPS: 15, stop: make(chan struct{})}
	go m.run()
	return m
}

// Add joins a party's video.
func (m *VideoMixer) Add(v *VideoSide) error {
	dec, err := video.NewDecoder(v.Codec())
	if err != nil {
		return err
	}
	p := &vpart{side: v, dec: dec, codec: v.Codec(), ts: uint32(time.Now().UnixNano() / 11111)}
	p.key.Store(true)
	v.SetHandlers(func(frame []byte, key bool) {
		p.mu.Lock()
		pic, err := p.dec.Decode(frame)
		if err == nil && pic != nil {
			p.pic = pic
		}
		p.mu.Unlock()
		if err != nil {
			v.RequestKeyframe()
		}
	}, func() { p.key.Store(true) })
	v.RequestKeyframe()
	m.mu.Lock()
	m.parts = append(m.parts, p)
	m.mu.Unlock()
	return nil
}

// Remove takes a party's video out.
func (m *VideoMixer) Remove(v *VideoSide) {
	m.mu.Lock()
	var gone *vpart
	for i, p := range m.parts {
		if p.side == v {
			gone = p
			m.parts = append(m.parts[:i], m.parts[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
	if gone != nil {
		v.SetHandlers(nil, nil)
		gone.mu.Lock()
		gone.dec.Close()
		if gone.enc != nil {
			gone.enc.Close()
		}
		gone.mu.Unlock()
	}
}

// Count is the number of parties with video.
func (m *VideoMixer) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.parts)
}

// Close stops the mixer.
func (m *VideoMixer) Close() {
	m.once.Do(func() { close(m.stop) })
	m.mu.Lock()
	parts := m.parts
	m.parts = nil
	m.mu.Unlock()
	for _, p := range parts {
		p.side.SetHandlers(nil, nil)
		p.mu.Lock()
		p.dec.Close()
		if p.enc != nil {
			p.enc.Close()
		}
		p.mu.Unlock()
	}
}

func (m *VideoMixer) run() {
	t := time.NewTicker(time.Second / time.Duration(m.FPS))
	defer t.Stop()
	step := uint32(90000 / m.FPS)
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
		}
		m.mu.Lock()
		parts := append([]*vpart(nil), m.parts...)
		m.mu.Unlock()
		pics := make([]*video.Picture, len(parts))
		for i, p := range parts {
			p.mu.Lock()
			pics[i] = p.pic
			p.mu.Unlock()
		}
		for i, p := range parts {
			var others []*video.Picture
			for j, pic := range pics {
				if j != i && pic != nil {
					others = append(others, pic)
				}
			}
			p.ts += step
			if len(others) == 0 {
				continue // nobody else to show yet
			}
			canvas := Compose(m.W, m.H, others)
			p.mu.Lock()
			if p.enc == nil {
				enc, err := video.NewEncoder(p.codec, m.W, m.H, p.side.Kbps())
				if err != nil {
					p.mu.Unlock()
					continue
				}
				p.enc = enc
				p.key.Store(true)
			}
			frame, _, err := p.enc.Encode(canvas, p.ts, p.key.Swap(false))
			p.mu.Unlock()
			if err == nil && len(frame) > 0 {
				p.side.SendFrame(frame, p.ts)
			}
		}
	}
}

// Compose lays pictures out in a grid on a black w x h picture (1, 2x2,
// 3x3, 4x4 tiles), each scaled to fit its tile with its shape kept.
func Compose(w, h int, srcs []*video.Picture) *video.Picture {
	dst := &video.Picture{W: w, H: h, Y: make([]byte, w*h), U: make([]byte, (w/2)*(h/2)), V: make([]byte, (w/2)*(h/2))}
	for i := range dst.Y {
		dst.Y[i] = 16
	}
	for i := range dst.U {
		dst.U[i], dst.V[i] = 128, 128
	}
	n := len(srcs)
	if n > 16 {
		n = 16
	}
	cols := 1
	for cols*cols < n {
		cols++
	}
	rows := (n + cols - 1) / cols
	tw, th := (w/cols)&^1, (h/rows)&^1
	for i := 0; i < n; i++ {
		s := srcs[i]
		if s == nil || s.W < 2 || s.H < 2 {
			continue
		}
		fw, fh := tw, tw*s.H/s.W
		if fh > th {
			fh, fw = th, th*s.W/s.H
		}
		fw, fh = fw&^1, fh&^1
		if fw < 2 || fh < 2 {
			continue
		}
		x0 := (i%cols)*tw + ((tw-fw)/2)&^1
		y0 := (i/cols)*th + ((th-fh)/2)&^1
		scale(dst.Y, w, x0, y0, fw, fh, s.Y, s.W, s.W, s.H)
		cw, ch := (s.W+1)/2, (s.H+1)/2
		scale(dst.U, w/2, x0/2, y0/2, fw/2, fh/2, s.U, cw, cw, ch)
		scale(dst.V, w/2, x0/2, y0/2, fw/2, fh/2, s.V, cw, cw, ch)
	}
	return dst
}

// scale draws src (sw x sh, stride ss) into dst (stride ds) at x0, y0 as
// fw x fh, by bilinear interpolation in 16.16 fixed point.
func scale(dst []byte, ds, x0, y0, fw, fh int, src []byte, ss, sw, sh int) {
	if fw <= 0 || fh <= 0 {
		return
	}
	xstep := ((sw - 1) << 16) / max(fw-1, 1)
	ystep := ((sh - 1) << 16) / max(fh-1, 1)
	for dy := 0; dy < fh; dy++ {
		sy := dy * ystep
		y := sy >> 16
		fy := sy & 0xFFFF
		y1 := min(y+1, sh-1)
		row0, row1 := src[y*ss:], src[y1*ss:]
		out := dst[(y0+dy)*ds+x0:]
		for dx := 0; dx < fw; dx++ {
			sx := dx * xstep
			x := sx >> 16
			fx := sx & 0xFFFF
			x1 := min(x+1, sw-1)
			top := int(row0[x])*(0x10000-fx) + int(row0[x1])*fx
			bot := int(row1[x])*(0x10000-fx) + int(row1[x1])*fx
			out[dx] = byte(((top>>16)*(0x10000-fy) + (bot>>16)*fy + 0x8000) >> 16)
		}
	}
}
