package media

// WebRTC parties (browsers, WebRTC softphones over SIP on WebSocket): the
// relay terminates what WebRTC requires on their side, ICE (as an ICE-lite
// agent, RFC 8445 §2.5) and DTLS-SRTP (RFC 5764) with rtcp-mux, and gives
// the other party plain RTP (or SDES-SRTP), transcoding Opus when needed,
// as rtpengine does with ICE=force and DTLS=passive.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/dtls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// webDescription contains the SDP state that can change in a re-offer.
type webDescription struct {
	peerUfrag, peerPwd string
	fingerprint        string // the party's certificate
	server             bool   // our DTLS role
	roleKnown          bool
	mux                bool
	mid                string
	bundle             bool
}

type webrtcSide struct {
	mu         sync.Mutex
	ufrag, pwd string // ours
	webDescription
	conn      *dtls.Conn
	connected atomic.Bool // an ICE check succeeded
	secure    atomic.Bool // DTLS done, SRTP keyed
}

var (
	certOnce  sync.Once
	relayCert *dtls.Certificate
	certErr   error
)

// dtlsCert is the relay's certificate (one per process; WebRTC peers
// check its fingerprint in SDP).
func dtlsCert() (*dtls.Certificate, error) {
	certOnce.Do(func() { relayCert, certErr = dtls.NewCertificate() })
	return relayCert, certErr
}

const iceChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func iceString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = iceChars[int(b[i])%len(iceChars)]
	}
	return string(b)
}

func newWebRTCSide() *webrtcSide { return &webrtcSide{ufrag: iceString(8), pwd: iceString(24)} }

// isWebRTC reports whether a party's media section is WebRTC's (DTLS-SRTP).
func isWebRTC(s *sdp.Session, m *sdp.Media) bool {
	p := strings.ToUpper(m.Proto)
	_, fp := s.Attr(m, "fingerprint")
	return strings.HasPrefix(p, "UDP/TLS/RTP/") || fp && strings.HasPrefix(p, "RTP/SAVP")
}

// webrtcMediaAttrs are what WebRTC puts in a media section and plain RTP
// parties do without.
var webrtcMediaAttrs = []string{"fingerprint", "setup", "rtcp-mux", "rtcp-rsize", "rtcp-fb", "ssrc", "ssrc-group", "msid", "extmap",
	"extmap-allow-mixed", "mid", "candidate", "end-of-candidates", "ice-ufrag", "ice-pwd", "ice-options", "ice-lite", "crypto", "sctp-port",
	"max-message-size", "connection"}

var webrtcSessionAttrs = map[string]bool{"fingerprint": true, "setup": true, "group": true, "msid-semantic": true, "ice-lite": true,
	"ice-ufrag": true, "ice-pwd": true, "ice-options": true, "extmap-allow-mixed": true, "identity": true}

func stripSessionAttrs(s *sdp.Session) {
	out := s.Lines[:0]
	for _, l := range s.Lines {
		if l.Type == 'a' {
			k, _, _ := strings.Cut(l.Value, ":")
			if webrtcSessionAttrs[k] {
				continue
			}
		}
		out = append(out, l)
	}
	s.Lines = out
}

// webrtcIn takes a WebRTC party's media section: its ICE credentials,
// certificate fingerprint and DTLS role. The section becomes plain RTP for
// the other party.
func (st *stream) webrtcIn(s *sdp.Session, m *sdp.Media, side int, offer bool) error {
	w := st.web[side]
	if w == nil {
		w = newWebRTCSide()
		st.web[side] = w
	}
	fp, _ := s.Attr(m, "fingerprint")
	if fp == "" {
		return fmt.Errorf("media: a WebRTC party sent no certificate fingerprint")
	}
	ufrag, _ := s.Attr(m, "ice-ufrag")
	pwd, _ := s.Attr(m, "ice-pwd")
	setup, _ := s.Attr(m, "setup")
	_, mux := s.Attr(m, "rtcp-mux")
	mid, _ := s.Attr(m, "mid")
	bundle := false
	for _, l := range s.Lines {
		if l.Type == 'a' && strings.HasPrefix(l.Value, "group:BUNDLE") {
			bundle = true
		}
	}
	st.applyWebDescription(side, w, webDescription{
		peerUfrag: ufrag, peerPwd: pwd, fingerprint: fp, mux: mux, mid: mid, bundle: bundle,
		server: !strings.EqualFold(setup, "passive"), roleKnown: true,
	})
	m.Proto = "RTP/AVP"
	for _, a := range webrtcMediaAttrs {
		m.DelAttr(a)
	}
	stripSessionAttrs(s)
	return nil
}

// Only apply a negotiated change of remote identity to the live
// transport once accepted. The draft never owns a live connection.
func (st *stream) applyWebDescription(side int, w *webrtcSide, desc webDescription) {
	w.mu.Lock()
	changed := w.fingerprint != "" && !strings.EqualFold(w.fingerprint, desc.fingerprint)
	w.webDescription = desc
	if changed && w.conn != nil {
		w.conn.Close()
		w.conn = nil
		w.secure.Store(false)
		st.sec[side].Store(nil)
	}
	w.mu.Unlock()
	st.webLive[side].Store(w)
}

// webrtcOut makes a media section WebRTC's for a WebRTC party: the relay
// as its ICE-lite candidate, the relay's certificate, its DTLS role, and
// RTP and RTCP on one port.
func (st *stream) webrtcOut(s *sdp.Session, m *sdp.Media, side int, offer bool, addr netip.Addr, port, index int) error {
	cert, err := dtlsCert()
	if err != nil {
		return err
	}
	w := st.web[side]
	if w == nil {
		w = newWebRTCSide()
		st.web[side] = w
		st.webLive[side].Store(w)
	}
	w.mu.Lock()
	if offer && w.mid == "" {
		w.mid, w.bundle, w.mux = fmt.Sprint(index), true, true
	}
	setup := "actpass"
	if !offer {
		setup = "active"
		if w.server {
			setup = "passive"
		}
	}
	mid, bundle := w.mid, w.bundle
	ufrag, pwd := w.ufrag, w.pwd
	w.mu.Unlock()
	m.Proto = "UDP/TLS/RTP/SAVPF"
	for _, a := range []string{"crypto", "rtcp", "candidate", "end-of-candidates", "ice-ufrag", "ice-pwd", "fingerprint", "setup", "mid"} {
		m.DelAttr(a)
	}
	if mid != "" {
		m.SetAttr("mid", mid)
	}
	m.SetAttr("ice-ufrag", ufrag)
	m.SetAttr("ice-pwd", pwd)
	m.SetAttr("fingerprint", cert.Fingerprint)
	m.SetAttr("setup", setup)
	m.SetAttr("rtcp-mux", "")
	m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: fmt.Sprintf("candidate:1 1 UDP 2130706431 %s %d typ host", addr, port)},
		sdp.Line{Type: 'a', Value: "end-of-candidates"})
	stripSessionAttrs(s)
	s.Lines = append(s.Lines, sdp.Line{Type: 'a', Value: "ice-lite"})
	if bundle && mid != "" {
		s.Lines = append(s.Lines, sdp.Line{Type: 'a', Value: "group:BUNDLE " + mid})
	}
	return nil
}

// ---------------------------------------------------------------- ICE-lite

const stunCookie = 0x2112A442

func isSTUN(p []byte) bool {
	return len(p) >= 20 && p[0] < 2 && binary.BigEndian.Uint32(p[4:8]) == stunCookie
}

// iceLite answers a connectivity check from the party: a Binding request
// naming the relay's credentials, protected with its password. The
// address of a check that nominates the pair (USE-CANDIDATE) becomes where
// media goes.
func (st *stream) iceLite(w *webrtcSide, side int, in *leg, p []byte, src netip.AddrPort) {
	if binary.BigEndian.Uint16(p[0:2]) != 0x0001 { // Binding request
		return
	}
	n := int(binary.BigEndian.Uint16(p[2:4]))
	if len(p) < 20+n {
		return
	}
	p = p[:20+n]
	var user string
	miAt := -1
	useCandidate := false
	for off := 20; off+4 <= len(p); {
		t := binary.BigEndian.Uint16(p[off:])
		l := int(binary.BigEndian.Uint16(p[off+2:]))
		if off+4+l > len(p) {
			return
		}
		v := p[off+4 : off+4+l]
		switch t {
		case 0x0006: // USERNAME
			user = string(v)
		case 0x0008: // MESSAGE-INTEGRITY
			if miAt < 0 {
				miAt = off
			}
		case 0x0025: // USE-CANDIDATE
			useCandidate = true
		}
		off += 4 + (l+3)&^3
	}
	w.mu.Lock()
	ufrag, pwd := w.ufrag, w.pwd
	w.mu.Unlock()
	local, _, _ := strings.Cut(user, ":")
	if local != ufrag || miAt < 0 || miAt+24 > len(p) {
		return
	}
	// MESSAGE-INTEGRITY covers the message up to itself, with the length
	// field counting up to its end.
	chk := append([]byte(nil), p[:miAt]...)
	binary.BigEndian.PutUint16(chk[2:], uint16(miAt-20+24))
	mac := hmac.New(sha1.New, []byte(pwd))
	mac.Write(chk)
	if !hmac.Equal(mac.Sum(nil), p[miAt+4:miAt+24]) {
		return
	}
	resp := stunSuccess(p[8:20], src, pwd)
	_, _ = in.conn.WriteToUDPAddrPort(resp, src)
	if useCandidate || !in.latch.Load() {
		in.peer.Store(&src)
		in.latch.Store(true)
	}
	if !w.connected.Swap(true) {
		w.mu.Lock()
		client := w.roleKnown && !w.server && w.conn == nil
		w.mu.Unlock()
		if client {
			st.startDTLS(w, side, in, true)
		}
	}
}

// stunSuccess builds a Binding success response.
func stunSuccess(txid []byte, src netip.AddrPort, pwd string) []byte {
	b := make([]byte, 20, 96)
	binary.BigEndian.PutUint16(b[0:], 0x0101)
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:20], txid)
	attr := func(t uint16, v []byte) {
		h := make([]byte, 4)
		binary.BigEndian.PutUint16(h, t)
		binary.BigEndian.PutUint16(h[2:], uint16(len(v)))
		b = append(append(b, h...), v...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	// XOR-MAPPED-ADDRESS
	port := src.Port() ^ uint16(stunCookie>>16)
	var xa []byte
	if a := src.Addr().Unmap(); a.Is4() {
		ip := a.As4()
		xa = []byte{0, 1, byte(port >> 8), byte(port)}
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], stunCookie)
		for i := 0; i < 4; i++ {
			xa = append(xa, ip[i]^c[i])
		}
	} else {
		ip := a.As16()
		xa = []byte{0, 2, byte(port >> 8), byte(port)}
		key := make([]byte, 16)
		binary.BigEndian.PutUint32(key, stunCookie)
		copy(key[4:], txid)
		for i := 0; i < 16; i++ {
			xa = append(xa, ip[i]^key[i])
		}
	}
	attr(0x0020, xa)
	// MESSAGE-INTEGRITY over everything so far, length counting itself.
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+24))
	mac := hmac.New(sha1.New, []byte(pwd))
	mac.Write(b)
	attr(0x0008, mac.Sum(nil))
	// FINGERPRINT
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+8))
	crc := crc32.ChecksumIEEE(b) ^ 0x5354554e
	attr(0x8028, binary.BigEndian.AppendUint32(nil, crc))
	return b
}

// ---------------------------------------------------------------- DTLS

func (st *stream) startDTLS(w *webrtcSide, side int, in *leg, client bool) {
	cert, err := dtlsCert()
	if err != nil {
		return
	}
	w.mu.Lock()
	if w.conn != nil {
		w.mu.Unlock()
		return
	}
	send := func(p []byte) error {
		dst := in.peer.Load()
		if dst == nil {
			return nil
		}
		_, err := in.conn.WriteToUDPAddrPort(p, *dst)
		return err
	}
	c := dtls.New(dtls.Config{Cert: cert, Client: client, PeerFingerprint: w.fingerprint}, send)
	w.conn = c
	w.mu.Unlock()
	go func() {
		<-c.Done()
		keys, ok := c.Keys()
		if !ok {
			slog.Default().Info("WebRTC DTLS handshake failed", "err", c.Err())
			return
		}
		name, _, _ := dtls.ProfileSuite(keys.Profile)
		suite, ok := suiteByName(name)
		if !ok {
			return
		}
		send, err1 := newSRTPContext(srtpKey{Suite: suite, Master: append(append([]byte(nil), keys.LocalKey...), keys.LocalSalt...)})
		recv, err2 := newSRTPContext(srtpKey{Suite: suite, Master: append(append([]byte(nil), keys.RemoteKey...), keys.RemoteSalt...)})
		if err1 != nil || err2 != nil {
			return
		}
		st.sec[side].Store(&srtpPair{recv: recv, send: send, name: name + " (DTLS-SRTP)"})
		w.secure.Store(true)
	}()
	if client {
		c.Start()
	}
}

// dtlsIn passes a DTLS record from the party to its handshake (started on
// the party's first one when the relay is the server).
func (st *stream) dtlsIn(w *webrtcSide, side int, in *leg, p []byte, src netip.AddrPort) {
	if p := in.peer.Load(); p == nil || !in.latch.Load() {
		in.peer.Store(&src)
		in.latch.Store(true)
	}
	w.mu.Lock()
	c := w.conn
	server := !w.roleKnown || w.server
	w.mu.Unlock()
	if c == nil {
		if !server {
			return
		}
		st.startDTLS(w, side, in, false)
		w.mu.Lock()
		c = w.conn
		w.mu.Unlock()
	}
	if c != nil {
		c.Feed(append([]byte(nil), p...))
	}
}

func (st *stream) closeWebRTC() {
	for side := range st.web {
		if w := st.web[side]; w != nil {
			w.mu.Lock()
			if w.conn != nil {
				w.conn.Close()
			}
			w.mu.Unlock()
		}
	}
}

// WebRTCFingerprint is the relay's DTLS certificate fingerprint.
func WebRTCFingerprint() string {
	c, err := dtlsCert()
	if err != nil {
		return ""
	}
	return c.Fingerprint
}
