package video

import "bytes"

// MTU is the largest RTP payload the packetizers make.
const MTU = 1200

// ---------------------------------------------------------------- H.264 (RFC 6184)

var startCode = []byte{0, 0, 0, 1}

// maxFrame is the most a frame being assembled may hold, the NAL unit
// being reassembled from fragments included: far more than a frame at the
// bit rates video calls use, while a party that never ends a frame (no
// marker bit, one timestamp) could otherwise grow it until the process
// runs out of memory. A frame that grows past it is dropped, as one with
// a packet lost.
const maxFrame = 2 << 20

// nals splits an Annex B byte stream into NAL units (without start codes).
// Every unit it returns has at least one byte: adjacent start codes, or
// ones separated only by zero bytes, delimit nothing.
func nals(b []byte) [][]byte {
	var out [][]byte
	i := 0
	start := -1
	for i+2 < len(b) {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			if start >= 0 {
				end := i
				for end > start && b[end-1] == 0 {
					end--
				}
				if end > start {
					out = append(out, b[start:end])
				}
			}
			i += 3
			start = i
			continue
		}
		i++
	}
	if start >= 0 && start < len(b) {
		out = append(out, b[start:])
	} else if start < 0 && len(b) > 0 {
		out = append(out, b)
	}
	return out
}

// h264Depack assembles access units from RFC 6184 payloads (single NAL
// unit, STAP-A and FU-A packets).
type h264Depack struct {
	au     []byte
	ts     uint32
	have   bool
	broken bool
	fu     []byte // the NAL being reassembled from FU-A fragments
}

// push adds one packet; it returns a whole access unit when one ends.
func (d *h264Depack) push(p []byte, marker bool, ts uint32, lost bool) (frame []byte, key, ok bool) {
	if d.have && ts != d.ts {
		// A new frame began without the last one's marker.
		frame, key, ok = d.finish()
	}
	if !d.have {
		d.have, d.ts, d.broken, d.au, d.fu = true, ts, false, d.au[:0], nil
	}
	if lost {
		d.broken = true
	}
	if len(p) > 0 && !d.broken { // a broken frame is dropped whole
		switch t := p[0] & 0x1F; {
		case t >= 1 && t <= 23:
			d.add(p)
		case t == 24: // STAP-A
			for q := p[1:]; len(q) >= 2 && !d.broken; {
				n := int(q[0])<<8 | int(q[1])
				if n == 0 || 2+n > len(q) {
					d.broken = true
					break
				}
				d.add(q[2 : 2+n])
				q = q[2+n:]
			}
		case t == 28: // FU-A
			if len(p) < 2 {
				d.broken = true
				break
			}
			s, e := p[1]&0x80 != 0, p[1]&0x40 != 0
			if s {
				d.fu = append(d.fu[:0], p[0]&0xE0|p[1]&0x1F)
			} else if d.fu == nil {
				d.broken = true // the start was lost
				break
			}
			if len(d.au)+len(d.fu)+len(p) > maxFrame {
				d.drop()
				break
			}
			d.fu = append(d.fu, p[2:]...)
			if e {
				d.add(d.fu)
				d.fu = nil
			}
		default:
			d.broken = true // STAP-B, MTAP and FU-B are not used in practice
		}
	}
	if marker {
		f, k, o := d.finish()
		if o {
			return f, k, o
		}
	}
	return frame, key, ok
}

// add appends a NAL unit to the access unit, or drops the access unit
// when it would grow past maxFrame.
func (d *h264Depack) add(nal []byte) {
	if len(d.au)+len(startCode)+len(nal) > maxFrame {
		d.drop()
		return
	}
	d.au = append(append(d.au, startCode...), nal...)
}

// drop gives up the access unit being assembled.
func (d *h264Depack) drop() { d.broken, d.au, d.fu = true, nil, nil }

func (d *h264Depack) finish() ([]byte, bool, bool) {
	defer func() { d.have = false }()
	if d.broken || len(d.au) == 0 {
		return nil, false, false
	}
	key := false
	for _, n := range nals(d.au) {
		if len(n) >= 1 && (n[0]&0x1F == 5 || n[0]&0x1F == 7) {
			key = true
		}
	}
	return append([]byte(nil), d.au...), key, true
}

// h264Pack makes RFC 6184 packetization-mode 1 payloads from an access
// unit: single NAL unit packets, FU-A for larger NAL units.
func h264Pack(au []byte, mtu int) [][]byte {
	var out [][]byte
	for _, n := range nals(au) {
		if len(n) == 0 {
			continue
		}
		if len(n) <= mtu {
			out = append(out, append([]byte(nil), n...))
			continue
		}
		ind := n[0]&0xE0 | 28
		typ := n[0] & 0x1F
		body := n[1:]
		for first := true; len(body) > 0; first = false {
			k := min(len(body), mtu-2)
			h := typ
			if first {
				h |= 0x80
			}
			if k == len(body) {
				h |= 0x40
			}
			pkt := append([]byte{ind, h}, body[:k]...)
			out = append(out, pkt)
			body = body[k:]
		}
	}
	return out
}

// ---------------------------------------------------------------- H.265 (RFC 7798)

// h265Depack assembles access units from RFC 7798 payloads: single NAL
// unit packets, aggregation packets (type 48) and fragmentation units
// (type 49), without DONL fields (sprop-max-don-diff 0, the default).
type h265Depack struct {
	au     []byte
	ts     uint32
	have   bool
	broken bool
	fu     []byte
}

func (d *h265Depack) push(p []byte, marker bool, ts uint32, lost bool) (frame []byte, key, ok bool) {
	if d.have && ts != d.ts {
		frame, key, ok = d.finish()
	}
	if !d.have {
		d.have, d.ts, d.broken, d.au, d.fu = true, ts, false, d.au[:0], nil
	}
	if lost {
		d.broken = true
	}
	switch {
	case len(p) == 0 || d.broken: // a broken frame is dropped whole
	case len(p) < 2:
		d.broken = true
	default:
		switch t := p[0] >> 1 & 0x3F; {
		case t <= 47:
			d.add(p)
		case t == 48: // aggregation packet
			for q := p[2:]; len(q) >= 2 && !d.broken; {
				n := int(q[0])<<8 | int(q[1])
				if n < 2 || 2+n > len(q) {
					d.broken = true
					break
				}
				d.add(q[2 : 2+n])
				q = q[2+n:]
			}
		case t == 49: // fragmentation unit
			if len(p) < 3 {
				d.broken = true
				break
			}
			s, e, ft := p[2]&0x80 != 0, p[2]&0x40 != 0, p[2]&0x3F
			if s {
				d.fu = append(d.fu[:0], p[0]&0x81|ft<<1, p[1])
			} else if d.fu == nil {
				d.broken = true // the start was lost
				break
			}
			if len(d.au)+len(d.fu)+len(p) > maxFrame {
				d.drop()
				break
			}
			d.fu = append(d.fu, p[3:]...)
			if e {
				d.add(d.fu)
				d.fu = nil
			}
		default:
			d.broken = true // PACI and reserved types
		}
	}
	if marker {
		f, k, o := d.finish()
		if o {
			return f, k, o
		}
	}
	return frame, key, ok
}

// add appends a NAL unit to the access unit, or drops the access unit
// when it would grow past maxFrame.
func (d *h265Depack) add(nal []byte) {
	if len(d.au)+len(startCode)+len(nal) > maxFrame {
		d.drop()
		return
	}
	d.au = append(append(d.au, startCode...), nal...)
}

// drop gives up the access unit being assembled.
func (d *h265Depack) drop() { d.broken, d.au, d.fu = true, nil, nil }

func (d *h265Depack) finish() ([]byte, bool, bool) {
	defer func() { d.have = false }()
	if d.broken || len(d.au) == 0 {
		return nil, false, false
	}
	key := false
	for _, n := range nals(d.au) {
		// The NAL unit header is two bytes (RFC 7798 section 1.1.4).
		if len(n) < 2 {
			continue
		}
		if t := n[0] >> 1 & 0x3F; t >= 16 && t <= 23 { // IRAP pictures
			key = true
		}
	}
	return append([]byte(nil), d.au...), key, true
}

// h265Pack makes RFC 7798 payloads from an access unit: single NAL unit
// packets, and fragmentation units for larger NAL units.
func h265Pack(au []byte, mtu int) [][]byte {
	var out [][]byte
	for _, n := range nals(au) {
		if len(n) < 2 {
			continue
		}
		if len(n) <= mtu {
			out = append(out, append([]byte(nil), n...))
			continue
		}
		h0, h1 := n[0]&0x81|49<<1, n[1]
		typ := n[0] >> 1 & 0x3F
		body := n[2:]
		for first := true; len(body) > 0; first = false {
			k := min(len(body), mtu-3)
			fu := typ
			if first {
				fu |= 0x80
			}
			if k == len(body) {
				fu |= 0x40
			}
			out = append(out, append([]byte{h0, h1, fu}, body[:k]...))
			body = body[k:]
		}
	}
	return out
}

// ---------------------------------------------------------------- VP8 (RFC 7741)

// vp8Depack assembles VP8 frames from RFC 7741 payloads.
type vp8Depack struct {
	frame  []byte
	have   bool
	broken bool
	ts     uint32
}

func vp8Descriptor(p []byte) (start bool, pid int, off int, ok bool) {
	if len(p) < 1 {
		return false, 0, 0, false
	}
	off = 1
	x := p[0]&0x80 != 0
	start, pid = p[0]&0x10 != 0, int(p[0]&0x07)
	if x {
		if len(p) < 2 {
			return false, 0, 0, false
		}
		ext := p[1]
		off = 2
		if ext&0x80 != 0 { // I: picture ID
			if len(p) < off+1 {
				return false, 0, 0, false
			}
			if p[off]&0x80 != 0 {
				off += 2
			} else {
				off++
			}
		}
		if ext&0x40 != 0 { // L: TL0PICIDX
			off++
		}
		if ext&0x30 != 0 { // T or K: TID/KEYIDX
			off++
		}
	}
	if off > len(p) {
		return false, 0, 0, false
	}
	return start, pid, off, true
}

func (d *vp8Depack) push(p []byte, marker bool, ts uint32, lost bool) (frame []byte, key, ok bool) {
	start, pid, off, valid := vp8Descriptor(p)
	if !valid {
		d.broken = true
		return nil, false, false
	}
	switch {
	case start && pid == 0:
		d.frame, d.have, d.broken, d.ts = d.frame[:0], true, false, ts
	case d.have && ts != d.ts:
		// The next frame began without its first packet: nothing is kept
		// of either until a frame starts.
		d.frame, d.have, d.broken = d.frame[:0], false, true
	case !d.have:
		d.broken = true
	}
	if lost {
		d.broken = true
	}
	if d.have && !d.broken {
		if len(d.frame)+len(p)-off > maxFrame {
			d.frame, d.broken = nil, true
		} else {
			d.frame = append(d.frame, p[off:]...)
		}
	}
	if marker {
		// The frame ends here, whole or not.
		defer func() { d.have, d.frame = false, d.frame[:0] }()
		if d.broken || !d.have || len(d.frame) < 3 {
			return nil, false, false
		}
		return append([]byte(nil), d.frame...), d.frame[0]&0x01 == 0, true
	}
	return nil, false, false
}

// vp8Pack makes RFC 7741 payloads with a 15-bit picture ID.
func vp8Pack(frame []byte, picID uint16, mtu int) [][]byte {
	var out [][]byte
	for first := true; len(frame) > 0; first = false {
		k := min(len(frame), mtu-4)
		b0 := byte(0x80) // X
		if first {
			b0 |= 0x10 // S, partition 0
		}
		pkt := append([]byte{b0, 0x80, 0x80 | byte(picID>>8&0x7F), byte(picID)}, frame[:k]...)
		out = append(out, pkt)
		frame = frame[k:]
	}
	return out
}

// ---------------------------------------------------------------- RTCP feedback

// KeyframeRequested reports whether a compound RTCP packet asks for a
// keyframe: a picture loss indication or a full intra request (RFC 4585,
// RFC 5104).
func KeyframeRequested(p []byte) bool {
	for len(p) >= 4 && p[0]>>6 == 2 {
		n := (int(p[2])<<8 | int(p[3]) + 1) * 4
		if n > len(p) {
			return false
		}
		if p[1] == 206 && (p[0]&0x1F == 1 || p[0]&0x1F == 4) {
			return true
		}
		p = p[n:]
	}
	return false
}

// pli is a compound RTCP packet (an empty receiver report and a picture
// loss indication) asking the sender of media SSRC for a keyframe.
func pli(sender, media uint32) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x80, 201, 0, 1})
	b.Write(be32(sender))
	b.Write([]byte{0x81, 206, 0, 2})
	b.Write(be32(sender))
	b.Write(be32(media))
	return b.Bytes()
}

func be32(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

// Packetize splits a frame into RTP payloads of the codec's format
// (picID numbers VP8 frames).
func Packetize(name string, frame []byte, picID uint16) [][]byte {
	switch Name(name) {
	case H264:
		return h264Pack(frame, MTU)
	case H265:
		return h265Pack(frame, MTU)
	}
	return vp8Pack(frame, picID, MTU)
}

func newDepack(name string) depacketizer {
	switch Name(name) {
	case H264:
		return &h264Depack{}
	case H265:
		return &h265Depack{}
	}
	return &vp8Depack{}
}

// Depacketizer assembles frames from RTP payloads.
type Depacketizer struct{ d depacketizer }

// NewDepacketizer makes one for a codec.
func NewDepacketizer(name string) *Depacketizer { return &Depacketizer{newDepack(name)} }

// Push adds one payload; ok with a whole frame.
func (d *Depacketizer) Push(payload []byte, marker bool, ts uint32, lost bool) (frame []byte, key, ok bool) {
	return d.d.push(payload, marker, ts, lost)
}

// PLI builds the RTCP packet asking for a keyframe (for tests and tools).
func PLI(sender, media uint32) []byte { return pli(sender, media) }
