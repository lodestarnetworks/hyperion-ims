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
	remote     netip.AddrPort
	rtcpRemote netip.AddrPort
	latched    bool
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

func (v *VideoSide) close() {
	v.conn.Close()
	v.rtcp.Close()
	v.e.s.release(v.port)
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
		if ap != v.remote {
			v.remote, v.latched = ap, false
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

func (v *VideoSide) receive() {
	buf := make([]byte, 2048)
	for {
		n, src, err := v.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 12 || buf[0]>>6 != 2 {
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		v.mu.Lock()
		if buf[1]&0x7F != v.pt || v.depack == nil {
			v.mu.Unlock()
			continue
		}
		if !v.latched {
			// Symmetric RTP: answer where the party really is.
			v.remote, v.latched = src, true
			if !v.rtcpRemote.IsValid() || v.rtcpRemote.Addr() != src.Addr() {
				v.rtcpRemote = netip.AddrPortFrom(src.Addr(), src.Port()+1)
			}
		}
		seq := binary.BigEndian.Uint16(buf[2:])
		if v.lastSeq >= 0 && int16(seq-uint16(v.lastSeq)) <= 0 {
			v.mu.Unlock()
			continue // late or repeated
		}
		lost := v.lastSeq >= 0 && seq != uint16(v.lastSeq+1)
		v.lastSeq = int(seq)
		v.peerSSRC = binary.BigEndian.Uint32(buf[8:])
		off, end, ok := rtpPayloadBounds(buf[:n])
		var frame []byte
		var key, got bool
		if ok {
			frame, key, got = v.depack.Push(append([]byte(nil), buf[off:end]...), buf[1]&0x80 != 0, binary.BigEndian.Uint32(buf[4:]), lost)
		}
		if lost {
			v.needKey = true
		}
		var pli []byte
		var to netip.AddrPort
		if v.needKey && time.Since(v.lastPLI) > 300*time.Millisecond && v.rtcpRemote.IsValid() {
			v.lastPLI = time.Now()
			pli, to = video.PLI(v.ssrc, v.peerSSRC), v.rtcpRemote
		}
		if got && key {
			v.needKey = false
		}
		onFrame := v.onFrame
		v.mu.Unlock()
		v.rx.Add(1)
		if pli != nil {
			_, _ = v.rtcp.WriteToUDPAddrPort(pli, to)
		}
		if got && onFrame != nil {
			onFrame(frame, key)
		}
	}
}

// RequestKeyframe asks the party for a keyframe (its decoder lost track).
func (v *VideoSide) RequestKeyframe() {
	v.mu.Lock()
	v.needKey = true
	v.mu.Unlock()
}

func (v *VideoSide) receiveRTCP() {
	buf := make([]byte, 1500)
	for {
		n, src, err := v.rtcp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		v.mu.Lock()
		v.rtcpRemote = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		onKey := v.onKey
		v.mu.Unlock()
		if video.KeyframeRequested(buf[:n]) && onKey != nil {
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
