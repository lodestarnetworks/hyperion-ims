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
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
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
	if host.set.Load() == nil {
		host.read() // known before the first packet
	}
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

// alloc opens an endpoint's ports: a pair from the free ones chosen at
// random, so that which ports a call gets cannot be told from the ports
// calls before it got.
func (s *Server) alloc() (*net.UDPConn, *net.UDPConn, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var busy []int // in use by something else for now: free again later
	defer func() { s.free = append(s.free, busy...) }()
	for len(s.free) > 0 {
		i := randIndex(len(s.free))
		p := s.free[i]
		s.free[i] = s.free[len(s.free)-1]
		s.free = s.free[:len(s.free)-1]
		rtp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.bind, uint16(p))))
		if err != nil {
			busy = append(busy, p)
			continue
		}
		rtcp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.bind, uint16(p+1))))
		if err != nil {
			rtp.Close()
			busy = append(busy, p)
			continue
		}
		s.used[p] = true
		return rtp, rtcp, p, nil
	}
	return nil, nil, 0, errors.New("mrf: no free media ports")
}

// randIndex is a random number in [0, n) for n > 0.
func randIndex(n int) int {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint64(b[:]) % uint64(n))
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
	remote    netip.AddrPort // where the party's media goes
	lat       latch          // where its media comes from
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
	rawLat    latch
	pace      codec.Pace // how much audio the party may have decoded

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
			if c.Name == info.Name && (c.Rate == info.ClockRate || c.Rate == 0) && usable(c.Fmtp, info) {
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

// usable reports whether the codec package can honour a format's
// parameters: AMR options it does not implement leave the format out of
// the answer.
func usable(fmtp string, info codec.Info) bool {
	return codec.Check(codec.Format{Name: info.Name, ClockRate: info.ClockRate, Fmtp: fmtp}) == nil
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
		fmtp := c.Fmtp
		if fmtp == "" {
			fmtp = info.Fmtp
		}
		if !usable(fmtp, info) {
			continue
		}
		pt, _ := strconv.Atoi(c.PT)
		te := -1
		for _, t := range cs {
			if t.Name == "TELEPHONE-EVENT" && t.Rate == info.ClockRate {
				te, _ = strconv.Atoi(t.PT)
			}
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
	if a.IsUnspecified() { // RFC 3264 hold with c=0.0.0.0
		e.dir = "inactive"
		return
	}
	if e.lat.set(e.s, netip.AddrPortFrom(a, uint16(port)), time.Now()) {
		// A new address (first SDP, or the party moved): send there and
		// let symmetric RTP latch again.
		e.remote = e.lat.to()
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
// remote is where SendRaw sends until the party's packets arrive. An SDP
// that gives no address to send to (none, 0.0.0.0, port 0) leaves the
// party where its audio is: its packets are taken from there, as the
// audio's are, and sent there. A nil f returns to RTP.
func (e *Endpoint) SetRaw(remote netip.AddrPort, f func(p []byte)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.raw, e.rawLat = f, latch{}
	switch {
	case f == nil:
	case sendable(remote):
		e.rawLat.set(e.s, remote, time.Now())
	default:
		e.rawLat = e.lat
		if !e.lat.sdp.IsValid() {
			slog.Warn("mrf: a raw stream (T.38) with no address for the party: nothing is taken until its SDP gives one", "remote", remote)
		}
	}
	e.rawRemote = e.rawLat.to()
}

// SetRawRemote changes where raw packets go (a new offer); one that gives
// no address to send to keeps the party where it is.
func (e *Endpoint) SetRawRemote(remote netip.AddrPort) {
	if !sendable(remote) {
		return
	}
	e.mu.Lock()
	e.rawLat.set(e.s, remote, time.Now())
	e.rawRemote = e.rawLat.to()
	e.mu.Unlock()
}

// sendable reports whether an SDP's address is one to send to.
func sendable(ap netip.AddrPort) bool {
	return ap.IsValid() && !ap.Addr().IsUnspecified() && ap.Port() != 0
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

// receive takes the party's packets. A panic while handling them (a fault
// in a codec, or in what the audio or digits are given to) ends this
// endpoint only: it is logged and the endpoint closed, as when the call
// ends, instead of the panic ending the process and every call with it.
func (e *Endpoint) receive() {
	defer safe.Handle(nil, "mrf endpoint", func(any) { e.Close() })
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
		var in heard
		in, pcm = e.take(buf[:n], src, pcm)
		switch {
		case in.raw != nil:
			in.raw(append([]byte(nil), buf[:n]...))
		case in.audio:
			if in.tap != nil {
				in.tap(pcm)
			}
			if in.sink != nil {
				in.sink(pcm)
			}
		}
	}
}

// heard is what one of the party's packets gave: a packet of the raw
// protocol and where it goes, or audio (decoded into the buffer take
// returns) and who hears it.
type heard struct {
	raw       func(p []byte)
	audio     bool
	tap, sink func(pcm []int16)
}

// take handles one packet under the lock (released however it ends),
// decoding audio into pcm's space. Only packets from where the party is
// count (latch); digits go to Digits.
func (e *Endpoint) take(p []byte, src netip.AddrPort, pcm []int16) (in heard, out []int16) {
	out = pcm
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.raw != nil {
		if e.rawLat.take(e.s, src, now) {
			e.rawRemote = e.rawLat.to()
			e.rx.Add(1)
			e.lastRx.Store(now.UnixNano())
			in.raw = e.raw
		}
		return in, out
	}
	if len(p) < 12 || p[0]>>6 != 2 {
		return in, out
	}
	pt := p[1] & 0x7F
	if pt >= 72 && pt <= 76 { // RTCP on the RTP port (rtcp-mux)
		return in, out
	}
	if !e.lat.take(e.s, src, now) {
		return in, out
	}
	// Symmetric RTP: answer where the party actually sends from.
	e.remote = e.lat.to()
	e.rx.Add(1)
	e.lastRx.Store(now.UnixNano())
	ts := binary.BigEndian.Uint32(p[4:])
	payload := rtpPayload(p)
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
	case pt == e.pt && e.dec != nil && (e.sink != nil || e.tap != nil) && payload != nil && e.pace.Allow(now):
		var err error
		out, err = e.dec.Decode(payload, pcm[:0])
		e.pace.Spend(len(out), e.dec.SampleRate())
		if err == nil && len(out) > 0 {
			in.audio, in.tap, in.sink = true, e.tap, e.sink
		}
	}
	return in, out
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
