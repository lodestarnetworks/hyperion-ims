// Package mrf is Hyperion's media resource function (the MRFP of TS 23.218
// in-process): RTP endpoints that answer or make SDP offers in any codec
// the codec package can transcode (AMR-WB, AMR, G.722, G.711, Opus,
// G.729), play prompts, tones and synthesised speech, collect RFC 4733
// digits, record, echo, and bridge two calls. The application server uses
// it for voicemail, announcements, IVRs and calls it connects itself.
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

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// ErrNoCodec is returned when an offer has no codec this server can use.
var ErrNoCodec = errors.New("mrf: no codec in common")

// DefaultCodecs is the preference order when none is configured: wideband
// first, then what every network has.
var DefaultCodecs = []string{"AMR-WB", "G722", "OPUS", "AMR", "PCMA", "PCMU", "G729", "EVS"}

// Server hands out endpoints on one address and port range.
type Server struct {
	bind, adv netip.Addr
	mu        sync.Mutex
	free      []int
	used      map[int]bool
	prefs     atomic.Pointer[[]string]
	active    atomic.Int64
}

// NewServer prepares endpoints bound to bind (advertised in SDP as
// advertise when set) on even ports in [portMin, portMax].
func NewServer(bind, advertise string, portMin, portMax int) (*Server, error) {
	b, err := netip.ParseAddr(bind)
	if err != nil {
		return nil, fmt.Errorf("mrf: media address %q: %w", bind, err)
	}
	adv := b
	if advertise != "" {
		if adv, err = netip.ParseAddr(advertise); err != nil {
			return nil, fmt.Errorf("mrf: advertised address %q: %w", advertise, err)
		}
	}
	if portMin < 1024 || portMax <= portMin {
		return nil, fmt.Errorf("mrf: bad port range %d-%d", portMin, portMax)
	}
	s := &Server{bind: b, adv: adv, used: map[int]bool{}}
	if portMin%2 == 1 {
		portMin++
	}
	for p := portMin; p+1 <= portMax; p += 2 {
		s.free = append(s.free, p)
	}
	s.SetCodecs(nil)
	return s, nil
}

// SetCodecs sets the codec preference (names from the codec package).
func (s *Server) SetCodecs(names []string) {
	if len(names) == 0 {
		names = DefaultCodecs
	}
	cp := make([]string, len(names))
	for i, n := range names {
		cp[i] = strings.ToUpper(n)
	}
	s.prefs.Store(&cp)
}

// Codecs returns the usable codecs in preference order.
func (s *Server) Codecs() []codec.Info {
	var out []codec.Info
	for _, n := range *s.prefs.Load() {
		if c, ok := codec.Lookup(n); ok {
			out = append(out, c)
		}
	}
	return out
}

// Active is the number of open endpoints.
func (s *Server) Active() int { return int(s.active.Load()) }

// Address is the advertised media address.
func (s *Server) Address() netip.Addr { return s.adv }

// FreePorts is the number of endpoints that can still be opened.
func (s *Server) FreePorts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.free)
}

func (s *Server) alloc() (*net.UDPConn, *net.UDPConn, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tries := len(s.free); tries > 0; tries-- {
		p := s.free[0]
		s.free = s.free[1:]
		rtp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.bind, uint16(p))))
		if err != nil {
			s.free = append(s.free, p) // busy for now: try it again later
			continue
		}
		rtcp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.bind, uint16(p+1))))
		if err != nil {
			rtp.Close()
			s.free = append(s.free, p)
			continue
		}
		s.used[p] = true
		return rtp, rtcp, p, nil
	}
	return nil, nil, 0, errors.New("mrf: no free media ports")
}

func (s *Server) release(p int) {
	s.mu.Lock()
	if s.used[p] {
		delete(s.used, p)
		s.free = append(s.free, p)
	}
	s.mu.Unlock()
}

// ---------------------------------------------------------------- endpoint

// Endpoint is one RTP stream between this server and a party.
type Endpoint struct {
	s         *Server
	conn      *net.UDPConn
	rtcp      *net.UDPConn
	port      int
	sessionID uint64
	version   uint64

	mu        sync.Mutex
	remote    netip.AddrPort
	sdpRemote netip.AddrPort // the address the party's SDP gave
	latched   bool
	format    codec.Format
	info      codec.Info
	pt        uint8
	tePT      int // telephone-event payload type, -1 when none
	fmtpLine  string
	proto     string
	dir       string // our direction: sendrecv, sendonly, recvonly, inactive
	enc, dec  codec.Codec
	rate      int // PCM rate of the codec
	clock     int // RTP clock rate
	src       Source
	srcDone   chan struct{}
	sink      func(pcm []int16)
	tap       func(pcm []int16) // also sees the decoded audio (fax detection)
	ssrc      uint32
	seq       uint16
	ts        uint32
	marker    bool
	lastTE    uint32
	haveTE    bool
	prefer    []string       // codec preference for this endpoint (fax: G.711)
	wantVideo bool           // answer and offer video too (conferences)
	video     *VideoSide     // the video stream, when negotiated
	layout    []mline        // the media sections of the last offer, in order
	raw       func(p []byte) // T.38: every packet goes here and no RTP is sent
	rawRemote netip.AddrPort // where raw packets go (latched to the sender)
	rawLatch  bool

	digits  chan rune
	closed  chan struct{}
	once    sync.Once
	rx, tx  atomic.Uint64
	lastRx  atomic.Int64
	started atomic.Bool
}

// NewEndpoint opens an endpoint. Nothing is sent until it has a remote
// address and a codec (Answer or Accept).
func (s *Server) NewEndpoint() (*Endpoint, error) {
	rtp, rtcp, port, err := s.alloc()
	if err != nil {
		return nil, err
	}
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	e := &Endpoint{s: s, conn: rtp, rtcp: rtcp, port: port, sessionID: binary.BigEndian.Uint64(rnd[:8]) >> 2, version: 1,
		tePT: -1, dir: "sendrecv", digits: make(chan rune, 64), closed: make(chan struct{}),
		ssrc: binary.BigEndian.Uint32(rnd[8:]), seq: binary.BigEndian.Uint16(rnd[12:]), ts: binary.BigEndian.Uint32(rnd[12:]) >> 1, marker: true}
	s.active.Add(1)
	go e.receive()
	go e.drainRTCP()
	return e, nil
}

// Port is the local RTP port.
func (e *Endpoint) Port() int { return e.port }

// Codec names the codec in use ("" before negotiation).
func (e *Endpoint) Codec() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.format.Name
}

// Rate is the PCM rate of the codec in use (8000 or 16000).
func (e *Endpoint) Rate() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rate == 0 {
		return 8000
	}
	return e.rate
}

// Remote is where RTP is sent.
func (e *Endpoint) Remote() netip.AddrPort {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.remote
}

// Packets reports RTP packets received and sent.
func (e *Endpoint) Packets() (rx, tx uint64) { return e.rx.Load(), e.tx.Load() }

// LastReceived is when RTP last arrived (zero when never).
func (e *Endpoint) LastReceived() time.Time {
	v := e.lastRx.Load()
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(0, v)
}

// Closed is closed when the endpoint is.
func (e *Endpoint) Closed() <-chan struct{} { return e.closed }

// Close releases the endpoint.
func (e *Endpoint) Close() {
	e.once.Do(func() {
		close(e.closed)
		e.conn.Close()
		e.rtcp.Close()
		e.mu.Lock()
		if e.srcDone != nil {
			close(e.srcDone)
			e.srcDone = nil
		}
		enc, dec := e.enc, e.dec
		e.enc, e.dec = nil, nil
		v := e.video
		e.video = nil
		e.mu.Unlock()
		if v != nil {
			v.close()
		}
		if enc != nil {
			enc.Close()
		}
		if dec != nil {
			dec.Close()
		}
		e.s.release(e.port)
		e.s.active.Add(-1)
	})
}

// ---------------------------------------------------------------- SDP

// offerPT is the payload type each codec gets in our own offers.
var offerPT = map[string]int{"AMR-WB": 104, "AMR": 102, "OPUS": 111, "G722": 9, "PCMA": 8, "PCMU": 0, "G729": 18, "EVS": 106}

// teOfferPT is the telephone-event payload type for each clock rate.
var teOfferPT = map[int]int{8000: 101, 16000: 100, 48000: 110}

func flip(dir string) string {
	switch dir {
	case "sendonly":
		return "recvonly"
	case "recvonly":
		return "sendonly"
	case "inactive":
		return "inactive"
	}
	return "sendrecv"
}

func audioOf(s *sdp.Session) *sdp.Media {
	for _, m := range s.Media {
		if m.Type == "audio" && m.Port != 0 {
			return m
		}
	}
	return nil
}

// Answer takes an SDP offer (initial or a re-offer, e.g. hold) and returns
// the answer. The codec is the first of the preference list the offer
// has; a re-offer keeps the codec in use when it is still offered.
func (e *Endpoint) Answer(offer []byte) ([]byte, error) {
	s, err := sdp.Parse(offer)
	if err != nil {
		return nil, err
	}
	m := audioOf(s)
	if m == nil {
		return nil, fmt.Errorf("%w: no audio stream", ErrNoCodec)
	}
	if strings.Contains(m.Proto, "SAVP") {
		return nil, fmt.Errorf("%w: SRTP is not supported", ErrNoCodec)
	}
	offered := m.Codecs()
	e.mu.Lock()
	current := e.format.Name
	e.mu.Unlock()
	var pick *sdp.Codec
	var pickInfo codec.Info
	choose := func(name string) bool {
		info, ok := codec.Lookup(name)
		if !ok {
			return false
		}
		for i := range offered {
			c := &offered[i]
			if c.Name == info.Name && (c.Rate == info.ClockRate || c.Rate == 0) && amrUsable(c) {
				pick, pickInfo = c, info
				return true
			}
		}
		return false
	}
	if current == "" || !choose(current) {
		prefs := *e.s.prefs.Load()
		e.mu.Lock()
		if len(e.prefer) > 0 {
			prefs = e.prefer
		}
		e.mu.Unlock()
		for _, name := range prefs {
			if choose(name) {
				break
			}
		}
	}
	if pick == nil {
		return nil, ErrNoCodec
	}
	te := -1
	for _, c := range offered {
		if c.Name == "TELEPHONE-EVENT" && c.Rate == pickInfo.ClockRate {
			te, _ = strconv.Atoi(c.PT)
		}
	}
	pt, _ := strconv.Atoi(pick.PT)
	addr, _ := s.Addr(m)
	dir := flip(s.Direction(m))
	fmtp, session := pick.Fmtp, pick.Fmtp
	if pickInfo.Name == "EVS" {
		fmtp = codec.EVSAnswerFmtp(pick.Fmtp)
		session = codec.EVSSessionFmtp(pick.Fmtp, fmtp)
	}
	if err := e.configure(codec.Format{Name: pickInfo.Name, ClockRate: pickInfo.ClockRate, Fmtp: session, MaxKbps: pick.AS}, pickInfo, uint8(pt), te, fmtp, m.Proto, dir); err != nil {
		return nil, err
	}
	e.setRemote(addr, m.Port)
	if err := e.answerOthers(s, m); err != nil {
		return nil, err
	}
	return e.sdp(), nil
}

// mline is a media section of an answer: the audio, the video, or a
// section refused (port 0), in the order of the offer (RFC 3264 §6).
type mline struct {
	kind   string // audio, video, refused
	dir    string
	refuse string
}

// answerOthers answers the offer's sections other than the audio: the
// first video stream when the endpoint wants video and a codec fits,
// every other one refused.
func (e *Endpoint) answerOthers(s *sdp.Session, audio *sdp.Media) error {
	e.mu.Lock()
	want, v := e.wantVideo, e.video
	e.mu.Unlock()
	var layout []mline
	gotVideo := false
	for _, m := range s.Media {
		if m == audio {
			layout = append(layout, mline{kind: "audio"})
			continue
		}
		if m.Type == "video" && m.Port != 0 && want && !gotVideo && !strings.Contains(m.Proto, "SAVP") {
			var pick *sdp.Codec
			for _, c := range m.Codecs() {
				if usableVideo(c) {
					c := c
					pick = &c
					break
				}
			}
			if pick != nil {
				if v == nil {
					var err error
					if v, err = e.newVideo(); err != nil {
						return err
					}
				}
				v.negotiate(s, m, *pick)
				layout = append(layout, mline{kind: "video", dir: flip(s.Direction(m))})
				gotVideo = true
				continue
			}
		}
		f := "0"
		if len(m.Formats) > 0 {
			f = m.Formats[0]
		}
		layout = append(layout, mline{kind: "refused", refuse: fmt.Sprintf("m=%s 0 %s %s\r\n", m.Type, m.Proto, f)})
	}
	e.mu.Lock()
	old := e.video
	if gotVideo {
		e.video = v
	} else {
		e.video = nil
	}
	e.layout = layout
	e.mu.Unlock()
	if old != nil && !gotVideo {
		old.close()
	}
	return nil
}

// amrUsable rejects AMR options the codec package does not implement.
func amrUsable(c *sdp.Codec) bool {
	if c.Name != "AMR" && c.Name != "AMR-WB" {
		return true
	}
	f := strings.ToLower(c.Fmtp)
	return !strings.Contains(f, "crc=1") && !strings.Contains(f, "robust-sorting=1") && !strings.Contains(f, "interleaving")
}

// Offer returns an SDP offer with every usable codec, for a call this
// server makes.
func (e *Endpoint) Offer() []byte {
	var b strings.Builder
	e.header(&b)
	var fmts []string
	var attrs []string
	clocks := map[int]bool{}
	e.mu.Lock()
	prefer := e.prefer
	e.mu.Unlock()
	codecs := e.s.Codecs()
	if len(prefer) > 0 {
		var only []codec.Info
		for _, name := range prefer {
			for _, c := range codecs {
				if strings.EqualFold(c.Name, name) {
					only = append(only, c)
				}
			}
		}
		codecs = only
	}
	for _, c := range codecs {
		pt, ok := offerPT[c.Name]
		if !ok {
			continue
		}
		fmts = append(fmts, strconv.Itoa(pt))
		rtpmap := fmt.Sprintf("a=rtpmap:%d %s/%d", pt, c.Name, c.ClockRate)
		if c.Channels > 1 {
			rtpmap += "/" + strconv.Itoa(c.Channels)
		}
		attrs = append(attrs, rtpmap)
		if c.Fmtp != "" {
			attrs = append(attrs, fmt.Sprintf("a=fmtp:%d %s", pt, c.Fmtp))
		}
		clocks[c.ClockRate] = true
	}
	for _, rate := range []int{16000, 8000, 48000} {
		if clocks[rate] {
			fmts = append(fmts, strconv.Itoa(teOfferPT[rate]))
			attrs = append(attrs, fmt.Sprintf("a=rtpmap:%d telephone-event/%d", teOfferPT[rate], rate), fmt.Sprintf("a=fmtp:%d 0-15", teOfferPT[rate]))
		}
	}
	fmt.Fprintf(&b, "m=audio %d RTP/AVP %s\r\n", e.port, strings.Join(fmts, " "))
	for _, a := range attrs {
		b.WriteString(a + "\r\n")
	}
	b.WriteString("a=ptime:20\r\na=maxptime:40\r\na=sendrecv\r\n")
	e.mu.Lock()
	want, v := e.wantVideo, e.video
	e.layout = nil
	e.mu.Unlock()
	if want && len(video.Available()) > 0 {
		if v == nil {
			if nv, err := e.newVideo(); err == nil {
				e.mu.Lock()
				e.video, v = nv, nv
				e.mu.Unlock()
			}
		}
		if v != nil {
			b.WriteString(v.offerSection())
		}
	}
	return []byte(b.String())
}

// Accept takes the answer to our Offer.
func (e *Endpoint) Accept(answer []byte) error {
	s, err := sdp.Parse(answer)
	if err != nil {
		return err
	}
	m := audioOf(s)
	if m == nil {
		return fmt.Errorf("%w: no audio stream in the answer", ErrNoCodec)
	}
	cs := m.Codecs()
	for _, c := range cs {
		info, ok := codec.Lookup(c.Name)
		if !ok || (c.Rate != info.ClockRate && c.Rate != 0) {
			continue
		}
		pt, _ := strconv.Atoi(c.PT)
		te := -1
		for _, t := range cs {
			if t.Name == "TELEPHONE-EVENT" && t.Rate == info.ClockRate {
				te, _ = strconv.Atoi(t.PT)
			}
		}
		fmtp := c.Fmtp
		if fmtp == "" {
			fmtp = info.Fmtp
		}
		if err := e.configure(codec.Format{Name: info.Name, ClockRate: info.ClockRate, Fmtp: fmtp, MaxKbps: c.AS}, info, uint8(pt), te, fmtp, m.Proto, flip(s.Direction(m))); err != nil {
			return err
		}
		addr, _ := s.Addr(m)
		e.setRemote(addr, m.Port)
		e.acceptVideo(s)
		return nil
	}
	return ErrNoCodec
}

// acceptVideo takes the video of the answer to our offer (none: the video
// stream is dropped).
func (e *Endpoint) acceptVideo(s *sdp.Session) {
	e.mu.Lock()
	v := e.video
	e.mu.Unlock()
	if v == nil {
		return
	}
	for _, m := range s.Media {
		if m.Type != "video" || m.Port == 0 {
			continue
		}
		for _, c := range m.Codecs() {
			if usableVideo(c) {
				v.negotiate(s, m, c)
				return
			}
		}
	}
	e.mu.Lock()
	e.video = nil
	e.mu.Unlock()
	v.close()
}

func (e *Endpoint) configure(f codec.Format, info codec.Info, pt uint8, te int, fmtp, proto, dir string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.enc != nil && e.format == f && e.pt == pt {
		e.tePT, e.dir, e.proto = te, dir, proto
		return nil
	}
	enc, err := codec.New(f)
	if err != nil {
		return err
	}
	dec, err := codec.New(f)
	if err != nil {
		enc.Close()
		return err
	}
	if e.enc != nil {
		e.enc.Close()
		e.dec.Close()
	}
	e.enc, e.dec, e.format, e.info, e.pt, e.tePT, e.fmtpLine, e.proto, e.dir = enc, dec, f, info, pt, te, fmtp, proto, dir
	e.rate, e.clock = enc.SampleRate(), f.ClockRate
	e.marker = true
	if e.started.CompareAndSwap(false, true) {
		go e.send()
	}
	return nil
}

func (e *Endpoint) setRemote(a netip.Addr, port int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !a.IsValid() || port == 0 {
		return
	}
	ap := netip.AddrPortFrom(a, uint16(port))
	if a.IsUnspecified() { // RFC 3264 hold with c=0.0.0.0
		e.dir = "inactive"
		return
	}
	if ap != e.sdpRemote {
		// A new address (first SDP, or the party moved): send there and
		// let symmetric RTP latch again.
		e.sdpRemote, e.remote, e.latched = ap, ap, false
	}
}

func (e *Endpoint) header(b *strings.Builder) {
	ipv := "IP4"
	if e.s.adv.Is6() && !e.s.adv.Is4In6() {
		ipv = "IP6"
	}
	e.version++
	fmt.Fprintf(b, "v=0\r\no=hyperion %d %d IN %s %s\r\ns=Hyperion\r\nc=IN %s %s\r\nt=0 0\r\n", e.sessionID, e.version, ipv, e.s.adv, ipv, e.s.adv)
}

func (e *Endpoint) sdp() []byte {
	var b strings.Builder
	e.mu.Lock()
	defer e.mu.Unlock()
	e.header(&b)
	proto := e.proto
	if proto == "" {
		proto = "RTP/AVP"
	}
	fmts := strconv.Itoa(int(e.pt))
	if e.tePT >= 0 {
		fmts += " " + strconv.Itoa(e.tePT)
	}
	fmt.Fprintf(&b, "m=audio %d %s %s\r\n", e.port, proto, fmts)
	rtpmap := fmt.Sprintf("a=rtpmap:%d %s/%d", e.pt, e.info.Name, e.info.ClockRate)
	if e.info.Channels > 1 {
		rtpmap += "/" + strconv.Itoa(e.info.Channels)
	}
	b.WriteString(rtpmap + "\r\n")
	if e.fmtpLine != "" {
		fmt.Fprintf(&b, "a=fmtp:%d %s\r\n", e.pt, e.fmtpLine)
	}
	if e.tePT >= 0 {
		fmt.Fprintf(&b, "a=rtpmap:%d telephone-event/%d\r\na=fmtp:%d 0-15\r\n", e.tePT, e.info.ClockRate, e.tePT)
	}
	b.WriteString("a=ptime:20\r\na=" + e.dir + "\r\n")
	audio := b.String()
	if len(e.layout) == 0 {
		if e.video != nil {
			audio += e.video.section("sendrecv")
		}
		return []byte(audio)
	}
	// The sections in the offer's order: the header goes first.
	head, sec, _ := strings.Cut(audio, "m=audio")
	var out strings.Builder
	out.WriteString(head)
	for _, l := range e.layout {
		switch l.kind {
		case "audio":
			out.WriteString("m=audio" + sec)
		case "video":
			if e.video != nil {
				out.WriteString(e.video.section(l.dir))
			}
		default:
			out.WriteString(l.refuse)
		}
	}
	return []byte(out.String())
}

// ---------------------------------------------------------------- playing

// Play starts a source, replacing whatever was playing, and returns a
// channel closed when it ends (or is replaced, stopped or the endpoint
// closes).
func (e *Endpoint) Play(src Source) <-chan struct{} {
	done := make(chan struct{})
	e.mu.Lock()
	if e.srcDone != nil {
		close(e.srcDone)
	}
	select {
	case <-e.closed:
		e.mu.Unlock()
		close(done)
		return done
	default:
	}
	e.src, e.srcDone = src, done
	e.mu.Unlock()
	return done
}

// Stop ends what is playing.
func (e *Endpoint) Stop() {
	e.mu.Lock()
	if e.srcDone != nil {
		close(e.srcDone)
	}
	e.src, e.srcDone = nil, nil
	e.mu.Unlock()
}

// send paces 20 ms packets: the source's audio, or silence (so relays and
// NAT bindings see a live stream).
func (e *Endpoint) send() {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	var pcm []int16
	pkt := make([]byte, 0, 1500)
	for {
		select {
		case <-e.closed:
			return
		case <-t.C:
		}
		e.mu.Lock()
		if e.enc == nil || !e.remote.IsValid() || e.raw != nil {
			e.mu.Unlock()
			continue
		}
		n := e.rate / 50
		if cap(pcm) < n {
			pcm = make([]int16, n)
		}
		pcm = pcm[:n]
		if e.src != nil {
			got := e.src.Read(pcm, e.rate)
			for i := got; i < n; i++ {
				pcm[i] = 0
			}
			if got < n {
				close(e.srcDone)
				e.src, e.srcDone = nil, nil
			}
		} else {
			clear(pcm)
		}
		if e.dir == "recvonly" || e.dir == "inactive" {
			e.ts += uint32(e.clock / 50)
			e.marker = true
			e.mu.Unlock()
			continue
		}
		payload, err := e.enc.Encode(pcm)
		if err != nil || len(payload) == 0 {
			e.ts += uint32(e.clock / 50)
			e.mu.Unlock()
			continue
		}
		pkt = pkt[:12]
		pkt[0] = 0x80
		pkt[1] = e.pt
		if e.marker {
			pkt[1] |= 0x80
			e.marker = false
		}
		binary.BigEndian.PutUint16(pkt[2:], e.seq)
		binary.BigEndian.PutUint32(pkt[4:], e.ts)
		binary.BigEndian.PutUint32(pkt[8:], e.ssrc)
		pkt = append(pkt, payload...)
		e.seq++
		e.ts += uint32(e.clock / 50)
		to := e.remote
		e.mu.Unlock()
		if _, err := e.conn.WriteToUDPAddrPort(pkt, to); err == nil {
			e.tx.Add(1)
		}
	}
}

// ---------------------------------------------------------------- receiving

// Digits delivers DTMF digits (RFC 4733 events and SIP INFO).
func (e *Endpoint) Digits() <-chan rune { return e.digits }

// FlushDigits discards digits not read yet.
func (e *Endpoint) FlushDigits() {
	for {
		select {
		case <-e.digits:
		default:
			return
		}
	}
}

// InjectDigit adds a digit received by other means (SIP INFO).
func (e *Endpoint) InjectDigit(d rune) {
	select {
	case e.digits <- d:
	default:
	}
}

// Prefer sets this endpoint's codec preference (for its next Answer or
// Offer); fax uses G.711 only.
func (e *Endpoint) Prefer(names ...string) {
	e.mu.Lock()
	e.prefer = append([]string(nil), names...)
	e.mu.Unlock()
}

// SetRaw switches the endpoint to another protocol on the same port
// (T.38's UDPTL): every packet received goes to f and no RTP is sent.
// remote is where SendRaw sends until the party's packets arrive. A nil f
// returns to RTP.
func (e *Endpoint) SetRaw(remote netip.AddrPort, f func(p []byte)) {
	e.mu.Lock()
	e.raw, e.rawRemote, e.rawLatch = f, remote, false
	e.mu.Unlock()
}

// SetRawRemote changes where raw packets go (a new offer).
func (e *Endpoint) SetRawRemote(remote netip.AddrPort) {
	e.mu.Lock()
	e.rawRemote, e.rawLatch = remote, false
	e.mu.Unlock()
}

// SendRaw sends one packet of the raw protocol.
func (e *Endpoint) SendRaw(p []byte) {
	e.mu.Lock()
	to := e.rawRemote
	e.mu.Unlock()
	if !to.IsValid() {
		return
	}
	if _, err := e.conn.WriteToUDPAddrPort(p, to); err == nil {
		e.tx.Add(1)
	}
}

// SessionSDP writes a description with this endpoint's origin and the
// given media sections (T.38).
func (e *Endpoint) SessionSDP(media string) []byte {
	var b strings.Builder
	e.mu.Lock()
	e.header(&b)
	e.mu.Unlock()
	b.WriteString(media)
	return []byte(b.String())
}

// SetTap shows the decoded audio to f as well as the sink (nil stops it).
func (e *Endpoint) SetTap(f func(pcm []int16)) {
	e.mu.Lock()
	e.tap = f
	e.mu.Unlock()
}

// SetSink receives the decoded audio (at Rate) from now on; nil stops it.
func (e *Endpoint) SetSink(f func(pcm []int16)) {
	e.mu.Lock()
	e.sink = f
	e.mu.Unlock()
}

const dtmfChars = "0123456789*#ABCD"

func (e *Endpoint) receive() {
	buf := make([]byte, 2048)
	var pcm []int16
	for {
		n, src, err := e.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-e.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p := buf[:n]
		e.mu.Lock()
		raw := e.raw
		if raw != nil && !e.rawLatch && src.IsValid() {
			e.rawRemote, e.rawLatch = src, true
		}
		e.mu.Unlock()
		if raw != nil {
			e.rx.Add(1)
			e.lastRx.Store(time.Now().UnixNano())
			raw(append([]byte(nil), p...))
			continue
		}
		if n < 12 || p[0]>>6 != 2 {
			continue
		}
		pt := p[1] & 0x7F
		if pt >= 72 && pt <= 76 { // RTCP on the RTP port (rtcp-mux)
			continue
		}
		ts := binary.BigEndian.Uint32(p[4:])
		payload := rtpPayload(p)
		e.rx.Add(1)
		e.lastRx.Store(time.Now().UnixNano())
		e.mu.Lock()
		if !e.latched && src.IsValid() {
			// Symmetric RTP: answer where the party actually sends from.
			e.remote, e.latched = src, true
		}
		switch {
		case e.tePT >= 0 && int(pt) == e.tePT:
			if len(payload) >= 4 && (!e.haveTE || ts != e.lastTE) {
				e.lastTE, e.haveTE = ts, true
				if ev := int(payload[0]); ev < len(dtmfChars) {
					select {
					case e.digits <- rune(dtmfChars[ev]):
					default:
					}
				}
			}
			e.mu.Unlock()
		case pt == e.pt && e.dec != nil && (e.sink != nil || e.tap != nil) && payload != nil:
			var err error
			pcm, err = e.dec.Decode(payload, pcm[:0])
			sink, tap := e.sink, e.tap
			e.mu.Unlock()
			if err == nil && len(pcm) > 0 {
				if tap != nil {
					tap(pcm)
				}
				if sink != nil {
					sink(pcm)
				}
			}
		default:
			e.mu.Unlock()
		}
	}
}

// rtpPayload skips CSRCs, the extension and padding.
func rtpPayload(p []byte) []byte {
	off := 12 + 4*int(p[0]&0x0F)
	if p[0]&0x10 != 0 {
		if len(p) < off+4 {
			return nil
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(p[off+2:]))
	}
	end := len(p)
	if p[0]&0x20 != 0 && end > 0 {
		end -= int(p[end-1])
	}
	if off > end {
		return nil
	}
	return p[off:end]
}

func (e *Endpoint) drainRTCP() {
	buf := make([]byte, 1500)
	for {
		if _, _, err := e.rtcp.ReadFromUDPAddrPort(buf); err != nil {
			select {
			case <-e.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
		}
	}
}

// ---------------------------------------------------------------- bridging

// Bridge connects two endpoints: what each party says is played to the
// other (decoded, resampled when their codecs differ, re-encoded). It
// returns a function that undoes it.
func Bridge(a, b *Endpoint) func() {
	qa, qb := NewQueue(a.Rate(), 200*time.Millisecond), NewQueue(b.Rate(), 200*time.Millisecond)
	feed := func(to *Queue, from, toRate int) func([]int16) {
		rs, _ := codec.NewResampler(from, toRate)
		var out []int16
		return func(pcm []int16) {
			if rs == nil {
				to.Push(pcm)
				return
			}
			out = rs.Process(pcm, out[:0])
			to.Push(out)
		}
	}
	a.SetSink(feed(qb, a.Rate(), b.Rate()))
	b.SetSink(feed(qa, b.Rate(), a.Rate()))
	a.Play(qa)
	b.Play(qb)
	return func() {
		a.SetSink(nil)
		b.SetSink(nil)
		a.Stop()
		b.Stop()
	}
}

// Echo plays back what the party says, for line tests.
func Echo(e *Endpoint) func() {
	q := NewQueue(e.Rate(), 300*time.Millisecond)
	e.SetSink(q.Push)
	e.Play(q)
	return func() { e.SetSink(nil); e.Stop() }
}

// Recorder collects what a party says, up to a maximum length.
type Recorder struct {
	mu   sync.Mutex
	rate int
	pcm  []int16
	max  int
	full chan struct{}
	once sync.Once
}

// Record starts recording the party; Stop the returned recorder to end it.
func Record(e *Endpoint, max time.Duration) *Recorder {
	r := &Recorder{rate: e.Rate(), max: int(max * time.Duration(e.Rate()) / time.Second), full: make(chan struct{})}
	e.SetSink(func(pcm []int16) {
		r.mu.Lock()
		room := r.max - len(r.pcm)
		if room <= 0 {
			r.mu.Unlock()
			r.once.Do(func() { close(r.full) })
			return
		}
		if len(pcm) > room {
			pcm = pcm[:room]
		}
		r.pcm = append(r.pcm, pcm...)
		r.mu.Unlock()
	})
	return r
}

// Full is closed when the maximum length is reached.
func (r *Recorder) Full() <-chan struct{} { return r.full }

// Audio returns what was recorded so far.
func (r *Recorder) Audio() Audio {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Audio{Rate: r.rate, PCM: append([]int16(nil), r.pcm...)}
}
