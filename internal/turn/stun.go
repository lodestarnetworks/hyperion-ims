// Package turn is Hyperion's TURN server (RFC 8656, with STUN of RFC
// 8489): it relays media for WebRTC clients that cannot reach the media
// relay directly (UDP blocked, strict firewalls), over UDP, TCP or TLS
// (port 443 gets through almost anything). Clients authenticate with
// long-term credentials: fixed users, or time-limited ones derived from a
// shared secret (the "TURN REST API" scheme browsers' apps use).
package turn

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
)

const magic = 0x2112A442

// Methods and classes.
const (
	mBinding          = 0x001
	mAllocate         = 0x003
	mRefresh          = 0x004
	mSend             = 0x006
	mData             = 0x007
	mCreatePermission = 0x008
	mChannelBind      = 0x009

	cRequest    = 0
	cIndication = 1
	cSuccess    = 2
	cError      = 3
)

// Attributes.
const (
	aMappedAddress      = 0x0001
	aUsername           = 0x0006
	aMessageIntegrity   = 0x0008
	aErrorCode          = 0x0009
	aUnknownAttributes  = 0x000A
	aChannelNumber      = 0x000C
	aLifetime           = 0x000D
	aXorPeerAddress     = 0x0012
	aData               = 0x0013
	aRealm              = 0x0014
	aNonce              = 0x0015
	aXorRelayedAddress  = 0x0016
	aRequestedFamily    = 0x0017
	aEvenPort           = 0x0018
	aRequestedTransport = 0x0019
	aDontFragment       = 0x001A
	aXorMappedAddress   = 0x0020
	aReservationToken   = 0x0022
	aSoftware           = 0x8022
	aFingerprint        = 0x8028
)

func msgType(method, class int) uint16 {
	return uint16(method&0x000F | (method&0x0070)<<1 | (method&0x0F80)<<2 | (class&1)<<4 | (class&2)<<7)
}

func splitType(t uint16) (method, class int) {
	m := int(t)
	method = m&0x000F | (m&0x00E0)>>1 | (m&0x3E00)>>2
	class = (m>>4)&1 | (m>>7)&2
	return
}

type attr struct {
	typ uint16
	val []byte
}

// message is a STUN message.
type message struct {
	method, class int
	txid          [12]byte
	attrs         []attr
	raw           []byte // as received
	miAt          int    // offset of MESSAGE-INTEGRITY in raw (-1 none)
}

var errSTUN = errors.New("turn: not a STUN message")

// isSTUN recognises a STUN message by its first bits and magic cookie.
func isSTUN(b []byte) bool {
	return len(b) >= 20 && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:]) == magic
}

func parse(b []byte) (*message, error) {
	if !isSTUN(b) {
		return nil, errSTUN
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n%4 != 0 || 20+n > len(b) {
		return nil, errSTUN
	}
	m := &message{raw: b[:20+n], miAt: -1}
	m.method, m.class = splitType(binary.BigEndian.Uint16(b))
	copy(m.txid[:], b[8:20])
	for off := 20; off+4 <= 20+n; {
		t := binary.BigEndian.Uint16(b[off:])
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		if off+4+l > 20+n {
			return nil, errSTUN
		}
		if t == aMessageIntegrity {
			m.miAt = off
		}
		if m.miAt < 0 || t == aMessageIntegrity || t == aFingerprint {
			// Attributes after MESSAGE-INTEGRITY other than FINGERPRINT are
			// ignored (RFC 8489 §14.5).
			m.attrs = append(m.attrs, attr{t, b[off+4 : off+4+l]})
		}
		off += 4 + (l+3)&^3
	}
	return m, nil
}

func (m *message) get(t uint16) ([]byte, bool) {
	for _, a := range m.attrs {
		if a.typ == t {
			return a.val, true
		}
	}
	return nil, false
}

func (m *message) all(t uint16) [][]byte {
	var out [][]byte
	for _, a := range m.attrs {
		if a.typ == t {
			out = append(out, a.val)
		}
	}
	return out
}

// check verifies MESSAGE-INTEGRITY with key.
func (m *message) check(key []byte) bool {
	if m.miAt < 0 || len(m.raw) < m.miAt+24 {
		return false
	}
	b := append([]byte(nil), m.raw[:m.miAt]...)
	binary.BigEndian.PutUint16(b[2:], uint16(m.miAt+24-20))
	h := hmac.New(sha1.New, key)
	h.Write(b)
	return hmac.Equal(h.Sum(nil), m.raw[m.miAt+4:m.miAt+24])
}

// builder makes a message.
type builder struct{ b []byte }

func newMessage(method, class int, txid [12]byte) *builder {
	b := make([]byte, 20, 256)
	binary.BigEndian.PutUint16(b, msgType(method, class))
	binary.BigEndian.PutUint32(b[4:], magic)
	copy(b[8:], txid[:])
	return &builder{b}
}

func (w *builder) add(t uint16, v []byte) *builder {
	var h [4]byte
	binary.BigEndian.PutUint16(h[:], t)
	binary.BigEndian.PutUint16(h[2:], uint16(len(v)))
	w.b = append(w.b, h[:]...)
	w.b = append(w.b, v...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
	binary.BigEndian.PutUint16(w.b[2:], uint16(len(w.b)-20))
	return w
}

func (w *builder) u32(t uint16, v uint32) *builder {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return w.add(t, b[:])
}

func (w *builder) xorAddr(t uint16, ap netip.AddrPort) *builder {
	return w.add(t, xorAddress(ap, w.b[8:20]))
}

func (w *builder) errorCode(code int, reason string) *builder {
	v := []byte{0, 0, byte(code / 100), byte(code % 100)}
	return w.add(aErrorCode, append(v, reason...))
}

// integrity adds MESSAGE-INTEGRITY (key nil: none) and FINGERPRINT.
func (w *builder) finish(key []byte) []byte {
	if key != nil {
		binary.BigEndian.PutUint16(w.b[2:], uint16(len(w.b)-20+24))
		h := hmac.New(sha1.New, key)
		h.Write(w.b)
		w.add(aMessageIntegrity, h.Sum(nil))
	}
	binary.BigEndian.PutUint16(w.b[2:], uint16(len(w.b)-20+8))
	crc := crc32.ChecksumIEEE(w.b) ^ 0x5354554e
	return w.u32(aFingerprint, crc).b
}

func xorAddress(ap netip.AddrPort, txid []byte) []byte {
	a := ap.Addr().Unmap()
	port := ap.Port() ^ uint16(magic>>16)
	if a.Is4() {
		v := []byte{0, 1, byte(port >> 8), byte(port)}
		ip := a.As4()
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], magic)
		for i := range ip {
			ip[i] ^= c[i]
		}
		return append(v, ip[:]...)
	}
	v := []byte{0, 2, byte(port >> 8), byte(port)}
	ip := a.As16()
	var c [16]byte
	binary.BigEndian.PutUint32(c[:], magic)
	copy(c[4:], txid)
	for i := range ip {
		ip[i] ^= c[i]
	}
	return append(v, ip[:]...)
}

func parseXorAddress(v, txid []byte) (netip.AddrPort, bool) {
	if len(v) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:]) ^ uint16(magic>>16)
	switch v[1] {
	case 1:
		var ip [4]byte
		copy(ip[:], v[4:8])
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], magic)
		for i := range ip {
			ip[i] ^= c[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom4(ip), port), true
	case 2:
		if len(v) < 20 {
			return netip.AddrPort{}, false
		}
		var ip [16]byte
		copy(ip[:], v[4:20])
		var c [16]byte
		binary.BigEndian.PutUint32(c[:], magic)
		copy(c[4:], txid)
		for i := range ip {
			ip[i] ^= c[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(ip), port), true
	}
	return netip.AddrPort{}, false
}

// longTermKey is MD5(username:realm:password) (RFC 8489 §9.2.2).
func longTermKey(user, realm, pass string) []byte {
	h := md5.Sum([]byte(user + ":" + realm + ":" + pass))
	return h[:]
}
