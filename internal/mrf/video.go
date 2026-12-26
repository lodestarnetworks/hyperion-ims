package mrf

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// VideoSide is an endpoint's video stream (a conference's video): frames
// from the party (depacketized RFC 6184, 7741 or 7798 payloads) go to
// OnFrame; SendFrame packetizes frames for it. A lost packet asks the
// party for a keyframe (RTCP PLI); the party's PLI or FIR calls OnKey.
type VideoSide struct {
	e          *Endpoint
	conn, rtcp *net.UDPConn
	port       int

	mu         sync.Mutex
	remote     netip.AddrPort // where the party's video goes
	rtcpRemote netip.AddrPort
	lat        latch  // where its video comes from
	name       string // H264, VP8, H265
	pt         uint8
	fmtp       string
	kbps       int
	ssrc       uint32
	seq        uint16
	picID      uint16
	peerSSRC   uint32
	lastSeq    int
	depack     *video.Depacketizer
	onFrame    func(frame []byte, key bool)
	onKey      func()
	lastPLI    time.Time
	needKey    bool

	rx, tx atomic.Uint64

	closing sync.Once
}

// EnableVideo makes the endpoint answer (or offer) video as well as audio,
// in a codec the video package translates.
func (e *Endpoint) EnableVideo() {
	e.mu.Lock()
	e.wantVideo = true
	e.mu.Unlock()
}

// Video is the endpoint's video stream (nil when none was negotiated).
func (e *Endpoint) Video() *VideoSide {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.video
}

func (e *Endpoint) newVideo() (*VideoSide, error) {
	rtp, rtcp, port, err := e.s.alloc()
	if err != nil {
		return nil, err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	v := &VideoSide{e: e, conn: rtp, rtcp: rtcp, port: port, ssrc: binary.BigEndian.Uint32(rnd[:4]), seq: binary.BigEndian.Uint16(rnd[4:]),
		picID: binary.BigEndian.Uint16(rnd[6:]) & 0x7FFF, lastSeq: -1, kbps: 512}
	go v.receive()
	go v.receiveRTCP()
	return v, nil
}

// close ends the stream, once: the stream's own receiver closes it after
// a panic, and the endpoint again when it ends or drops the video, by
// which time the port may be another stream's.
func (v *VideoSide) close() {
	v.closing.Do(func() {
		v.conn.Close()
		v.rtcp.Close()
		v.e.s.release(v.port)
	})
}

// Codec is the video codec in use.
func (v *VideoSide) Codec() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.name
}

// Kbps is the bandwidth to send at (the party's b=AS, else 512 kbit/s).
func (v *VideoSide) Kbps() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.kbps
}

// Port is the local RTP port of the video.
func (v *VideoSide) Port() int { return v.port }

// Packets reports video RTP packets received and sent.
func (v *VideoSide) Packets() (rx, tx uint64) { return v.rx.Load(), v.tx.Load() }

// SetHandlers installs what receives the party's frames and keyframe
// requests.
func (v *VideoSide) SetHandlers(onFrame func(frame []byte, key bool), onKey func()) {
	v.mu.Lock()
	v.onFrame, v.onKey = onFrame, onKey
	v.mu.Unlock()
}

// usable reports whether an offered video format can be taken.
func usableVideo(c sdp.Codec) bool {
	name := video.Name(c.Name)
	if ok, _ := video.Supported(name); !ok {
		return false
	}
	if name == video.H264 {
		// Only packetization mode 1 (FU-A) carries this encoder's frames.
		return strings.Contains(strings.ReplaceAll(strings.ToLower(c.Fmtp), " ", ""), "packetization-mode=1")
	}
	return true
}

// negotiate takes the party's video description (an offer or an answer).
func (v *VideoSide) negotiate(s *sdp.Session, m *sdp.Media, c sdp.Codec) {
	addr, _ := s.Addr(m)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.name != video.Name(c.Name) || int(v.pt) != atoiDef(c.PT, -1) {
		v.depack = video.NewDepacketizer(c.Name)
		v.lastSeq = -1
	}
	v.name, v.pt, v.fmtp = video.Name(c.Name), uint8(atoiDef(c.PT, 96)), c.Fmtp
	if b := s.Bandwidth(m, "AS"); b > 0 {
		v.kbps = b
	}
	if addr.IsValid() && !addr.IsUnspecified() && m.Port > 0 {
		ap := netip.AddrPortFrom(addr.Unmap(), uint16(m.Port))
		if v.lat.set(v.e.s, ap, time.Now()) {
			v.remote = v.lat.to()
			v.rtcpRemote = netip.AddrPortFrom(ap.Addr(), ap.Port()+1)
		}
	}
}

func atoiDef(s string, def int) int {
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return def
}

// section is the video media section of an SDP this endpoint sends.
func (v *VideoSide) section(dir string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "m=video %d RTP/AVP %d\r\na=rtpmap:%d %s/90000\r\n", v.port, v.pt, v.pt, v.name)
	fmtp := v.fmtp
	if fmtp == "" {
		fmtp = video.DefaultFmtp(v.name)
	}
	if fmtp != "" {
		fmt.Fprintf(&b, "a=fmtp:%d %s\r\n", v.pt, fmtp)
	}
	fmt.Fprintf(&b, "a=rtcp-fb:%d nack pli\r\na=rtcp-fb:%d ccm fir\r\na=%s\r\n", v.pt, v.pt, dir)
	return b.String()
}

// offerSection offers every video codec this host translates.
func (v *VideoSide) offerSection() string {
	var b strings.Builder
	names := video.Available()
	pts := make([]string, len(names))
	for i := range names {
		pts[i] = strconv.Itoa(96 + i)
	}
	fmt.Fprintf(&b, "m=video %d RTP/AVP %s\r\n", v.port, strings.Join(pts, " "))
	for i, n := range names {
		fmt.Fprintf(&b, "a=rtpmap:%d %s/90000\r\n", 96+i, n)
		if f := video.DefaultFmtp(n); f != "" {
			fmt.Fprintf(&b, "a=fmtp:%d %s\r\n", 96+i, f)
		}
		fmt.Fprintf(&b, "a=rtcp-fb:%d nack pli\r\na=rtcp-fb:%d ccm fir\r\n", 96+i, 96+i)
	}
	b.WriteString("a=sendrecv\r\n")
	return b.String()
}

// SendFrame packetizes a frame (90 kHz timestamp) and sends it.
func (v *VideoSide) SendFrame(frame []byte, ts uint32) {
	v.mu.Lock()
	to, name, pt := v.remote, v.name, v.pt
	payloads := video.Packetize(name, frame, v.picID)
	if name == video.VP8 {
		v.picID = (v.picID + 1) & 0x7FFF
	}
	pkts := make([][]byte, 0, len(payloads))
	for i, p := range payloads {
		b := make([]byte, 12+len(p))
		b[0], b[1] = 0x80, pt&0x7F
		if i == len(payloads)-1 {
			b[1] |= 0x80
		}
		binary.BigEndian.PutUint16(b[2:], v.seq)
		binary.BigEndian.PutUint32(b[4:], ts)
		binary.BigEndian.PutUint32(b[8:], v.ssrc)
		copy(b[12:], p)
		v.seq++
		pkts = append(pkts, b)
	}
	v.mu.Unlock()
	if !to.IsValid() || name == "" {
		return
	}
	for _, p := range pkts {
		if _, err := v.conn.WriteToUDPAddrPort(p, to); err == nil {
			v.tx.Add(1)
		}
	}
}

// receive takes the party's video. A panic while handling it (a fault in
// the depacketizer or in what the frames are given to) ends this video
// stream only: it is logged and the stream closed, the call and its audio
// go on.
func (v *VideoSide) receive() {
	defer safe.Handle(nil, "mrf video", func(any) { v.close() })
	buf := make([]byte, 2048)
	for {
		n, src, err := v.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		in, ok := v.take(buf[:n], netip.AddrPortFrom(src.Addr().Unmap(), src.Port()))
		if !ok {
			continue
		}
		v.rx.Add(1)
		if in.pli != nil {
			_, _ = v.rtcp.WriteToUDPAddrPort(in.pli, in.pliTo)
		}
		if in.frame != nil && in.onFrame != nil {
			in.onFrame(in.frame, in.key)
		}
	}
}

// videoIn is what one packet of the party's gave: a whole frame (nil while
// one is being assembled), a keyframe request to send, and where the frame
// goes.
type videoIn struct {
	frame   []byte
	key     bool
	pli     []byte
	pliTo   netip.AddrPort
	onFrame func(frame []byte, key bool)
}

// take handles one RTP packet under the lock (released however it ends);
// ok is false for a packet that is not the party's stream or comes late.
func (v *VideoSide) take(p []byte, src netip.AddrPort) (in videoIn, ok bool) {
	if len(p) < 12 || p[0]>>6 != 2 {
		return in, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if p[1]&0x7F != v.pt || v.depack == nil || !v.lat.take(v.e.s, src, time.Now()) {
		return in, false
	}
	if to := v.lat.to(); to != v.remote {
		// Symmetric RTP: answer where the party really is.
		v.remote = to
		if !v.rtcpRemote.IsValid() || v.rtcpRemote.Addr() != to.Addr() {
			v.rtcpRemote = netip.AddrPortFrom(to.Addr(), to.Port()+1)
		}
	}
	seq := binary.BigEndian.Uint16(p[2:])
	if v.lastSeq >= 0 && int16(seq-uint16(v.lastSeq)) <= 0 {
		return in, false // late or repeated
	}
	lost := v.lastSeq >= 0 && seq != uint16(v.lastSeq+1)
	v.lastSeq = int(seq)
	v.peerSSRC = binary.BigEndian.Uint32(p[8:])
	var got bool
	if off, end, ok := rtpPayloadBounds(p); ok {
		in.frame, in.key, got = v.depack.Push(append([]byte(nil), p[off:end]...), p[1]&0x80 != 0, binary.BigEndian.Uint32(p[4:]), lost)
	}
	if !got {
		in.frame, in.key = nil, false
	}
	if lost {
		v.needKey = true
	}
	if v.needKey && time.Since(v.lastPLI) > 300*time.Millisecond && v.rtcpRemote.IsValid() {
		v.lastPLI = time.Now()
		in.pli, in.pliTo = video.PLI(v.ssrc, v.peerSSRC), v.rtcpRemote
	}
	if got && in.key {
		v.needKey = false
	}
	in.onFrame = v.onFrame
	return in, true
}

// RequestKeyframe asks the party for a keyframe (its decoder lost track).
func (v *VideoSide) RequestKeyframe() {
	v.mu.Lock()
	v.needKey = true
	v.mu.Unlock()
}

func (v *VideoSide) receiveRTCP() {
	defer safe.Handle(nil, "mrf video RTCP", func(any) { v.close() })
	buf := make([]byte, 1500)
	for {
		n, src, err := v.rtcp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		src = plain(src)
		v.mu.Lock()
		party := v.lat.related(v.e.s, src.Addr())
		if party {
			v.rtcpRemote = src
		}
		onKey := v.onKey
		v.mu.Unlock()
		if party && video.KeyframeRequested(buf[:n]) && onKey != nil {
			onKey()
		}
	}
}

// rtpPayloadBounds returns where an RTP packet's payload lies.
func rtpPayloadBounds(p []byte) (int, int, bool) {
	off := 12 + 4*int(p[0]&0x0F)
	if p[0]&0x10 != 0 {
		if len(p) < off+4 {
			return 0, 0, false
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(p[off+2:]))
	}
	end := len(p)
	if p[0]&0x20 != 0 && end > 0 {
		end -= int(p[end-1])
	}
	if off > end {
		return 0, 0, false
	}
	return off, end, true
}
