package media

// SRTP and SRTCP (RFC 3711) for the crypto suites SDES negotiates: AES
// counter mode with HMAC-SHA1 (RFC 4568, RFC 6188) and AES-GCM (RFC 7714).
// A context protects or unprotects one direction of one party's media; the
// relay keeps one per party it speaks SRTP with, each way.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"strings"
	"sync"
	"sync/atomic"
)

// srtpSuite is an SRTP crypto suite as SDES names it.
type srtpSuite struct {
	Name    string
	KeyLen  int // master key, bytes
	SaltLen int // master salt, bytes
	TagLen  int // SRTP authentication tag, bytes
	RTCPTag int // SRTCP authentication tag, bytes
	AEAD    bool
}

// srtpSuites are the suites this relay speaks, strongest first.
var srtpSuites = []srtpSuite{
	{Name: "AEAD_AES_256_GCM", KeyLen: 32, SaltLen: 12, TagLen: 16, RTCPTag: 16, AEAD: true},
	{Name: "AEAD_AES_128_GCM", KeyLen: 16, SaltLen: 12, TagLen: 16, RTCPTag: 16, AEAD: true},
	{Name: "AES_256_CM_HMAC_SHA1_80", KeyLen: 32, SaltLen: 14, TagLen: 10, RTCPTag: 10},
	{Name: "AES_256_CM_HMAC_SHA1_32", KeyLen: 32, SaltLen: 14, TagLen: 4, RTCPTag: 10},
	{Name: "AES_192_CM_HMAC_SHA1_80", KeyLen: 24, SaltLen: 14, TagLen: 10, RTCPTag: 10},
	{Name: "AES_192_CM_HMAC_SHA1_32", KeyLen: 24, SaltLen: 14, TagLen: 4, RTCPTag: 10},
	{Name: "AES_CM_128_HMAC_SHA1_80", KeyLen: 16, SaltLen: 14, TagLen: 10, RTCPTag: 10},
	{Name: "AES_CM_128_HMAC_SHA1_32", KeyLen: 16, SaltLen: 14, TagLen: 4, RTCPTag: 10},
}

// SRTPSuites lists the names of the supported suites, strongest first.
func SRTPSuites() []string {
	out := make([]string, len(srtpSuites))
	for i, s := range srtpSuites {
		out[i] = s.Name
	}
	return out
}

func suiteByName(name string) (*srtpSuite, bool) {
	for i := range srtpSuites {
		if strings.EqualFold(srtpSuites[i].Name, name) {
			return &srtpSuites[i], true
		}
	}
	return nil, false
}

// SRTP errors. A packet failing them is dropped.
var (
	errSRTPShort  = errors.New("srtp: packet too short")
	errSRTPAuth   = errors.New("srtp: authentication failed")
	errSRTPReplay = errors.New("srtp: replayed packet")
	errSRTPMKI    = errors.New("srtp: unknown master key")
)

// srtpKey is a master key as SDES carries it, with the session
// parameters that change how packets are protected.
type srtpKey struct {
	Suite  *srtpSuite
	Master []byte // key || salt
	MKI    []byte // master key identifier carried in each packet (none when empty)
	// Session parameters (RFC 4568 §6.3).
	UnencryptedSRTP, UnencryptedSRTCP, UnauthenticatedSRTP bool
}

// srtpContext protects or unprotects the packets of one direction.
type srtpContext struct {
	mu   sync.Mutex
	key  srtpKey
	rtp  sessionKeys
	rtcp sessionKeys
	// Per SSRC: the rollover counter and highest sequence number (sending
	// and receiving), the replay window (receiving), the SRTCP index.
	ssrcs map[uint32]*ssrcState
	buf   []byte
	// begun is set when an SSRC's first RTP packet passes, until the relay
	// has copied its position to the standby nodes (pumper.began).
	begun atomic.Bool
	// rtcpFloor is the SRTCP number an SSRC new to the context goes on from
	// (resume).
	rtcpFloor uint32
}

type sessionKeys struct {
	block cipher.Block
	gcm   cipher.AEAD
	salt  []byte
	auth  hash.Hash
}

type ssrcState struct {
	started bool
	roc     uint32
	high    uint16 // highest sequence number authenticated
	window  uint64 // replay window: bit i set = index (highest - i) seen
	rtcpIdx uint32 // last SRTCP index sent, or highest received
	rtcpWin uint64
	rtcpSet bool
}

// newSRTPContext derives the session keys of a master key (RFC 3711 §4.3,
// key derivation rate 0).
func newSRTPContext(k srtpKey) (*srtpContext, error) {
	s := k.Suite
	if len(k.Master) != s.KeyLen+s.SaltLen {
		return nil, errors.New("srtp: wrong master key length for " + s.Name)
	}
	master, salt := k.Master[:s.KeyLen], k.Master[s.KeyLen:]
	prf, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	c := &srtpContext{key: k, ssrcs: map[uint32]*ssrcState{}}
	for i, ks := range []*sessionKeys{&c.rtp, &c.rtcp} {
		base := byte(3 * i) // labels 0-2 for SRTP, 3-5 for SRTCP
		enc := srtpKDF(prf, salt, base, s.KeyLen)
		if ks.block, err = aes.NewCipher(enc); err != nil {
			return nil, err
		}
		ks.salt = srtpKDF(prf, salt, base+2, s.SaltLen)
		if s.AEAD {
			if ks.gcm, err = cipher.NewGCM(ks.block); err != nil {
				return nil, err
			}
			continue
		}
		ks.auth = hmac.New(sha1.New, srtpKDF(prf, salt, base+1, 20))
	}
	return c, nil
}

// srtpKDF is the AES-CM pseudo-random function keyed by the master key:
// the keystream for IV = (master salt XOR label at octet 7) || 0x0000. A
// 96-bit GCM salt is zero-padded to 112 bits first (as libsrtp does).
func srtpKDF(prf cipher.Block, salt []byte, label byte, n int) []byte {
	var iv [16]byte
	copy(iv[:14], salt)
	iv[7] ^= label
	out := make([]byte, n)
	cipher.NewCTR(prf, iv[:]).XORKeyStream(out, out)
	return out
}

// ctrIV is the AES-CM IV: (salt * 2^16) XOR (SSRC * 2^64) XOR (index * 2^16).
func ctrIV(salt []byte, ssrc uint32, index uint64) [16]byte {
	var iv [16]byte
	copy(iv[:14], salt)
	iv[4] ^= byte(ssrc >> 24)
	iv[5] ^= byte(ssrc >> 16)
	iv[6] ^= byte(ssrc >> 8)
	iv[7] ^= byte(ssrc)
	for i := 0; i < 6; i++ {
		iv[8+i] ^= byte(index >> (40 - 8*i))
	}
	return iv
}

// rtpHeaderLen is the length of an RTP header with its CSRCs and
// extension.
func rtpHeaderLen(p []byte) (int, bool) {
	if len(p) < 12 {
		return 0, false
	}
	n := 12 + 4*int(p[0]&0x0F)
	if p[0]&0x10 != 0 {
		if len(p) < n+4 {
			return 0, false
		}
		n += 4 + 4*int(binary.BigEndian.Uint16(p[n+2:]))
	}
	if n > len(p) {
		return 0, false
	}
	return n, true
}

func (c *srtpContext) state(ssrc uint32) *ssrcState {
	st := c.ssrcs[ssrc]
	if st == nil {
		if len(c.ssrcs) > 64 { // senders that change SSRC all the time
			clear(c.ssrcs)
		}
		st = &ssrcState{rtcpIdx: c.rtcpFloor}
		c.ssrcs[ssrc] = st
	}
	return st
}

// guessIndex estimates a packet's rollover counter (RFC 3711 Appendix A).
func (st *ssrcState) guessIndex(seq uint16) (roc uint32, index uint64) {
	if !st.started {
		return 0, uint64(seq)
	}
	roc = st.roc
	if st.high < 32768 {
		if int(seq)-int(st.high) > 32768 && roc > 0 {
			roc--
		}
	} else if int(st.high)-32768 > int(seq) {
		roc++
	}
	return roc, uint64(roc)<<16 | uint64(seq)
}

// passed records the index of a packet sent, or authenticated.
func (c *srtpContext) passed(st *ssrcState, roc uint32, seq uint16) {
	if !st.started {
		c.begun.Store(true)
	}
	st.update(roc, seq)
}

// update records an authenticated packet's index.
func (st *ssrcState) update(roc uint32, seq uint16) {
	index := uint64(roc)<<16 | uint64(seq)
	if !st.started {
		st.started, st.roc, st.high, st.window = true, roc, seq, 1
		return
	}
	high := uint64(st.roc)<<16 | uint64(st.high)
	switch {
	case index > high:
		shift := index - high
		if shift >= 64 {
			st.window = 1
		} else {
			st.window = st.window<<shift | 1
		}
		st.roc, st.high = roc, seq
	default:
		if d := high - index; d < 64 {
			st.window |= 1 << d
		}
	}
}

// replayed reports a packet index already seen or too old.
func (st *ssrcState) replayed(index uint64) bool {
	if !st.started {
		return false
	}
	high := uint64(st.roc)<<16 | uint64(st.high)
	if index > high {
		return false
	}
	d := high - index
	return d >= 64 || st.window&(1<<d) != 0
}

func (c *srtpContext) tag(ks *sessionKeys, n int, parts ...[]byte) []byte {
	ks.auth.Reset()
	for _, p := range parts {
		ks.auth.Write(p)
	}
	c.buf = ks.auth.Sum(c.buf[:0])
	return c.buf[:n]
}

// protectRTP encrypts and authenticates an RTP packet, appending the
// result to dst.
func (c *srtpContext) protectRTP(dst, p []byte) ([]byte, error) {
	hl, ok := rtpHeaderLen(p)
	if !ok {
		return dst, errSRTPShort
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	seq := binary.BigEndian.Uint16(p[2:4])
	ssrc := binary.BigEndian.Uint32(p[8:12])
	st := c.state(ssrc)
	roc, index := st.guessIndex(seq)
	c.passed(st, roc, seq)
	s := c.key.Suite
	out := append(dst, p...)
	pkt := out[len(dst):]
	if s.AEAD {
		iv := gcmIV(c.rtp.salt, ssrc, uint32(index>>16), uint16(index), false)
		sealed := c.rtp.gcm.Seal(pkt[hl:hl], iv[:], pkt[hl:], pkt[:hl])
		out = append(out[:len(dst)+hl], sealed...)
		return append(out, c.key.MKI...), nil
	}
	if !c.key.UnencryptedSRTP {
		iv := ctrIV(c.rtp.salt, ssrc, index)
		cipher.NewCTR(c.rtp.block, iv[:]).XORKeyStream(pkt[hl:], pkt[hl:])
	}
	var rocb [4]byte
	binary.BigEndian.PutUint32(rocb[:], roc)
	out = append(out, c.key.MKI...)
	if !c.key.UnauthenticatedSRTP {
		out = append(out, c.tag(&c.rtp, s.TagLen, pkt, rocb[:])...)
	}
	return out, nil
}

// unprotectRTP checks and decrypts an SRTP packet in place and returns the
// RTP packet.
func (c *srtpContext) unprotectRTP(p []byte) ([]byte, error) {
	hl, ok := rtpHeaderLen(p)
	if !ok {
		return nil, errSRTPShort
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.key.Suite
	trailer := len(c.key.MKI)
	if !s.AEAD && !c.key.UnauthenticatedSRTP {
		trailer += s.TagLen
	}
	if s.AEAD {
		if len(p) < hl+s.TagLen+trailer {
			return nil, errSRTPShort
		}
	} else if len(p) < hl+trailer {
		return nil, errSRTPShort
	}
	seq := binary.BigEndian.Uint16(p[2:4])
	ssrc := binary.BigEndian.Uint32(p[8:12])
	st := c.state(ssrc)
	roc, index := st.guessIndex(seq)
	if st.replayed(index) {
		return nil, errSRTPReplay
	}
	if s.AEAD {
		end := len(p) - len(c.key.MKI)
		if len(c.key.MKI) > 0 && subtle.ConstantTimeCompare(p[end:], c.key.MKI) != 1 {
			return nil, errSRTPMKI
		}
		iv := gcmIV(c.rtp.salt, ssrc, roc, seq, false)
		plain, err := c.rtp.gcm.Open(p[hl:hl], iv[:], p[hl:end], p[:hl])
		if err != nil {
			return nil, errSRTPAuth
		}
		c.passed(st, roc, seq)
		return p[:hl+len(plain)], nil
	}
	end := len(p) - trailer
	if mki := c.key.MKI; len(mki) > 0 && subtle.ConstantTimeCompare(p[end:end+len(mki)], mki) != 1 {
		return nil, errSRTPMKI
	}
	if !c.key.UnauthenticatedSRTP {
		var rocb [4]byte
		binary.BigEndian.PutUint32(rocb[:], roc)
		want := c.tag(&c.rtp, s.TagLen, p[:end], rocb[:])
		if subtle.ConstantTimeCompare(want, p[len(p)-s.TagLen:]) != 1 {
			return nil, errSRTPAuth
		}
	}
	if !c.key.UnencryptedSRTP {
		iv := ctrIV(c.rtp.salt, ssrc, index)
		cipher.NewCTR(c.rtp.block, iv[:]).XORKeyStream(p[hl:end], p[hl:end])
	}
	c.passed(st, roc, seq)
	return p[:end], nil
}

// gcmIV is the AEAD IV (RFC 7714 §8.1, §9.1): for SRTP
// 00 00 || SSRC || ROC || SEQ, for SRTCP 00 00 || SSRC || 00 00 || index,
// XOR the session salt.
func gcmIV(salt []byte, ssrc, roc uint32, seq uint16, rtcp bool) [12]byte {
	var iv [12]byte
	binary.BigEndian.PutUint32(iv[2:6], ssrc)
	if rtcp {
		binary.BigEndian.PutUint32(iv[8:12], roc) // roc carries the SRTCP index
	} else {
		binary.BigEndian.PutUint32(iv[6:10], roc)
		binary.BigEndian.PutUint16(iv[10:12], seq)
	}
	for i := range iv {
		iv[i] ^= salt[i]
	}
	return iv
}

// protectRTCP encrypts and authenticates an RTCP compound packet.
func (c *srtpContext) protectRTCP(dst, p []byte) ([]byte, error) {
	if len(p) < 8 {
		return dst, errSRTPShort
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.key.Suite
	ssrc := binary.BigEndian.Uint32(p[4:8])
	st := c.state(ssrc)
	// The index counts from 1 for the first packet, as libsrtp sends.
	st.rtcpIdx = (st.rtcpIdx + 1) & 0x7FFFFFFF
	idx := st.rtcpIdx
	encrypt := !c.key.UnencryptedSRTCP
	var eidx [4]byte
	binary.BigEndian.PutUint32(eidx[:], idx)
	if encrypt {
		eidx[0] |= 0x80
	}
	out := append(dst, p...)
	pkt := out[len(dst):]
	if s.AEAD {
		iv := gcmIV(c.rtcp.salt, ssrc, idx, 0, true)
		if encrypt {
			aad := append(append(make([]byte, 0, 12), pkt[:8]...), eidx[:]...)
			sealed := c.rtcp.gcm.Seal(pkt[8:8], iv[:], pkt[8:], aad)
			out = append(out[:len(dst)+8], sealed...)
		} else {
			aad := append(append(make([]byte, 0, len(pkt)+4), pkt...), eidx[:]...)
			out = append(out, c.rtcp.gcm.Seal(nil, iv[:], nil, aad)...)
		}
		out = append(out, eidx[:]...)
		return append(out, c.key.MKI...), nil
	}
	if encrypt {
		iv := ctrIV(c.rtcp.salt, ssrc, uint64(idx))
		cipher.NewCTR(c.rtcp.block, iv[:]).XORKeyStream(pkt[8:], pkt[8:])
	}
	out = append(out, eidx[:]...)
	authed := out[len(dst):]
	t := c.tag(&c.rtcp, s.RTCPTag, authed)
	out = append(out, c.key.MKI...)
	return append(out, t...), nil
}

// unprotectRTCP checks and decrypts an SRTCP packet in place.
func (c *srtpContext) unprotectRTCP(p []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.key.Suite
	mki := len(c.key.MKI)
	tagLen, gcmTag := s.RTCPTag, 0
	if s.AEAD {
		tagLen, gcmTag = 0, 16
	}
	if len(p) < 8+gcmTag+4+mki+tagLen {
		return nil, errSRTPShort
	}
	end := len(p) - mki - tagLen // after E || index
	if mki > 0 && subtle.ConstantTimeCompare(p[end:end+mki], c.key.MKI) != 1 {
		return nil, errSRTPMKI
	}
	eidx := p[end-4 : end]
	encrypted := eidx[0]&0x80 != 0
	idx := binary.BigEndian.Uint32(eidx) & 0x7FFFFFFF
	ssrc := binary.BigEndian.Uint32(p[4:8])
	st := c.state(ssrc)
	if st.rtcpSet {
		if idx <= st.rtcpIdx {
			d := st.rtcpIdx - idx
			if d >= 64 || st.rtcpWin&(1<<d) != 0 {
				return nil, errSRTPReplay
			}
		}
	}
	if s.AEAD {
		iv := gcmIV(c.rtcp.salt, ssrc, idx, 0, true)
		body := p[8 : end-4]
		if encrypted {
			aad := append(append(make([]byte, 0, 12), p[:8]...), eidx...)
			plain, err := c.rtcp.gcm.Open(body[:0], iv[:], body, aad)
			if err != nil {
				return nil, errSRTPAuth
			}
			c.markRTCP(st, idx)
			return p[:8+len(plain)], nil
		}
		if len(body) < 16 {
			return nil, errSRTPShort
		}
		msg := body[:len(body)-16]
		aad := append(append(append(make([]byte, 0, len(msg)+12), p[:8]...), msg...), eidx...)
		if _, err := c.rtcp.gcm.Open(nil, iv[:], body[len(msg):], aad); err != nil {
			return nil, errSRTPAuth
		}
		c.markRTCP(st, idx)
		return p[:8+len(msg)], nil
	}
	want := c.tag(&c.rtcp, s.RTCPTag, p[:end])
	if subtle.ConstantTimeCompare(want, p[len(p)-tagLen:]) != 1 {
		return nil, errSRTPAuth
	}
	if encrypted {
		iv := ctrIV(c.rtcp.salt, ssrc, uint64(idx))
		cipher.NewCTR(c.rtcp.block, iv[:]).XORKeyStream(p[8:end-4], p[8:end-4])
	}
	c.markRTCP(st, idx)
	return p[:end-4], nil
}

func (c *srtpContext) markRTCP(st *ssrcState, idx uint32) {
	switch {
	case !st.rtcpSet:
		st.rtcpIdx, st.rtcpWin, st.rtcpSet = idx, 1, true
	case idx > st.rtcpIdx:
		shift := idx - st.rtcpIdx
		if shift >= 64 {
			st.rtcpWin = 1
		} else {
			st.rtcpWin = st.rtcpWin<<shift | 1
		}
		st.rtcpIdx = idx
	default:
		st.rtcpWin |= 1 << (st.rtcpIdx - idx)
	}
}
