// Package dtls is the DTLS 1.2 handshake WebRTC media needs (RFC 6347,
// RFC 5764 DTLS-SRTP, RFC 5763 for SDP): it authenticates the peer by the
// certificate fingerprint its SDP gave and derives the SRTP keys. Only
// what browsers use is implemented: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
// with P-256 and ecdsa_secp256r1_sha256, the extended master secret, and
// the use_srtp extension; application data is not carried.
package dtls

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Content types, handshake types and the values used.
const (
	ctChangeCipherSpec = 20
	ctAlert            = 21
	ctHandshake        = 22

	hsClientHello        = 1
	hsServerHello        = 2
	hsHelloVerifyRequest = 3
	hsCertificate        = 11
	hsServerKeyExchange  = 12
	hsCertificateRequest = 13
	hsServerHelloDone    = 14
	hsCertificateVerify  = 15
	hsClientKeyExchange  = 16
	hsFinished           = 20

	version12 = 0xfefd
	version10 = 0xfeff

	suiteECDHEECDSAAES128GCM = 0xc02b

	extSupportedGroups = 10
	extECPointFormats  = 11
	extSignatureAlgs   = 13
	extUseSRTP         = 14
	extEMS             = 23
	extRenegotiation   = 0xff01

	sigECDSASHA256 = 0x0403
	curveP256      = 23
)

// SRTP protection profiles (RFC 5764, RFC 7714).
const (
	SRTPAES128CMSHA180 uint16 = 0x0001
	SRTPAES128CMSHA132 uint16 = 0x0002
	SRTPAEADAES128GCM  uint16 = 0x0007
	SRTPAEADAES256GCM  uint16 = 0x0008
)

// ProfileSuite names an SRTP profile as SDES does, with its key and salt
// lengths.
func ProfileSuite(p uint16) (name string, keyLen, saltLen int) {
	switch p {
	case SRTPAES128CMSHA180:
		return "AES_CM_128_HMAC_SHA1_80", 16, 14
	case SRTPAES128CMSHA132:
		return "AES_CM_128_HMAC_SHA1_32", 16, 14
	case SRTPAEADAES128GCM:
		return "AEAD_AES_128_GCM", 16, 12
	case SRTPAEADAES256GCM:
		return "AEAD_AES_256_GCM", 32, 12
	}
	return "", 0, 0
}

// DefaultProfiles are offered and accepted, preferred first.
var DefaultProfiles = []uint16{SRTPAEADAES128GCM, SRTPAES128CMSHA180, SRTPAES128CMSHA132}

// Certificate is an identity for DTLS: a self-signed ECDSA P-256
// certificate and its SDP fingerprint.
type Certificate struct {
	TLS         tls.Certificate
	key         *ecdsa.PrivateKey
	Fingerprint string // "sha-256 AB:CD:..."
}

// NewCertificate makes a self-signed certificate (WebRTC peers trust the
// fingerprint in SDP, not a chain).
func NewCertificate() (*Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "hyperion-ims"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &Certificate{TLS: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, key: key, Fingerprint: "sha-256 " + Fingerprint(der)}, nil
}

// Fingerprint is a certificate's SHA-256 as SDP writes it.
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	s := strings.ToUpper(hex.EncodeToString(h[:]))
	var b strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}

// Config is one handshake's settings.
type Config struct {
	Cert *Certificate
	// Client: this side starts the handshake (SDP setup:active).
	Client bool
	// PeerFingerprint is the peer's "sha-256 XX:..." from its SDP; the
	// handshake fails on any other certificate (empty skips the check,
	// for tests only).
	PeerFingerprint string
	Profiles        []uint16
	MTU             int
}

// Keys are the SRTP master keys the handshake produced.
type Keys struct {
	Profile               uint16
	LocalKey, LocalSalt   []byte // what this side sends with
	RemoteKey, RemoteSalt []byte // what the peer sends with
}

// Errors.
var (
	ErrHandshake = errors.New("dtls: handshake failed")
	ErrPeerCert  = errors.New("dtls: the peer's certificate does not match its fingerprint")
)

type cipherState struct {
	aead cipher.AEAD
	iv   []byte // 4-byte implicit nonce
}

// Conn is one DTLS association's handshake over datagrams the caller
// carries: Feed gives it what arrived, send is how it transmits.
type Conn struct {
	cfg  Config
	send func([]byte) error

	mu          sync.Mutex
	done        chan struct{}
	err         error
	keys        Keys
	finished    bool
	clientRand  []byte
	serverRand  []byte
	cookie      []byte
	transcript  []byte
	ems         bool
	profile     uint16
	ecdhKey     *ecdh.PrivateKey
	peerPub     []byte // peer's ECDHE point
	peerCert    *x509.Certificate
	master      []byte
	writeEpoch  uint16
	writeSeq    [2]uint64
	readEpoch   uint16
	write, read *cipherState
	pendWrite   *cipherState
	pendRead    *cipherState
	sendSeq     uint16 // next handshake message_seq to send
	recvSeq     uint16 // next handshake message_seq expected
	frags       map[uint16]*reassembly
	buffered    int       // bytes of the messages in frags
	flight      [][]byte  // last flight sent, for retransmission
	resend      bool      // the peer showed it missed the last flight (Feed)
	lastResend  time.Time // when the last flight last went out
	cookieKey   []byte    // server: makes and checks HelloVerifyRequest cookies
	inSeq       uint64    // the record sequence number of the epoch-0 record being read
	rtx         *time.Timer
	rtxWait     time.Duration
	gotCertReq  bool
	certVerify  bool // client: certificate_verify seen (server)
	closed      bool
}

type reassembly struct {
	typ  uint8
	body []byte
	have []bool
	got  int // bytes of body received
}

// What a peer can make a handshake hold before it is authenticated. RFC
// 6347 §4.2.3 lets a receiver keep messages that arrive ahead of the one
// it expects; nothing obliges it to keep many, or large ones.
const (
	// maxMessage is the largest handshake message taken. A browser's
	// certificate is a few hundred bytes; a chain of several still fits.
	maxMessage = 16 << 10
	// maxAhead is how far past the next expected message_seq a message is
	// kept: a whole flight arriving in reverse order.
	maxAhead = 4
	// maxBuffered caps the bytes of all messages being put together.
	maxBuffered = 32 << 10
	// resendGap is the least time between two sendings of a flight the
	// peer's stale messages ask for: records cost nothing to forge, and
	// a flight is several times larger than what asks for it.
	resendGap = 500 * time.Millisecond
)

// New prepares a handshake; Start begins it.
func New(cfg Config, send func([]byte) error) *Conn {
	if cfg.MTU <= 0 {
		cfg.MTU = 1200
	}
	if len(cfg.Profiles) == 0 {
		cfg.Profiles = DefaultProfiles
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &Conn{cfg: cfg, send: send, done: make(chan struct{}), frags: map[uint16]*reassembly{}, rtxWait: time.Second, cookieKey: key}
}

// Start sends the first flight as client; a server waits for the peer.
func (c *Conn) Start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Client && c.clientRand == nil {
		c.clientRand = random32()
		c.sendClientHello()
	}
}

// Done is closed when the handshake ends (Err tells how).
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err is the handshake's outcome once Done is closed.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Keys returns the SRTP keys after a successful handshake.
func (c *Conn) Keys() (Keys, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys, c.finished && c.err == nil
}

// PeerCertificate is the peer's certificate (after the handshake).
func (c *Conn) PeerCertificate() *x509.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peerCert
}

// Close stops retransmissions.
func (c *Conn) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.rtx != nil {
		c.rtx.Stop()
	}
	c.failLocked(errors.New("dtls: closed"))
}

func random32() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	binary.BigEndian.PutUint32(b, uint32(time.Now().Unix()))
	return b
}

func (c *Conn) failLocked(err error) {
	if c.err != nil || c.finished {
		return
	}
	c.err = err
	if c.rtx != nil {
		c.rtx.Stop()
	}
	close(c.done)
}

func (c *Conn) succeedLocked() {
	if c.err != nil || c.finished {
		return
	}
	c.finished = true
	if c.rtx != nil {
		c.rtx.Stop()
	}
	close(c.done)
}

// ---------------------------------------------------------------- PRF and keys

func prf(secret []byte, label string, seed []byte, n int) []byte {
	ls := append([]byte(label), seed...)
	out := make([]byte, 0, n+32)
	a := ls
	for len(out) < n {
		m := hmac.New(sha256.New, secret)
		m.Write(a)
		a = m.Sum(nil)
		m = hmac.New(sha256.New, secret)
		m.Write(a)
		m.Write(ls)
		out = m.Sum(out)
	}
	return out[:n]
}

func newCipher(key, iv []byte) *cipherState {
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	return &cipherState{aead: aead, iv: iv}
}

func (c *Conn) deriveKeys() {
	kb := prf(c.master, "key expansion", append(append([]byte(nil), c.serverRand...), c.clientRand...), 2*16+2*4)
	ck, sk, civ, siv := kb[0:16], kb[16:32], kb[32:36], kb[36:40]
	client, server := newCipher(ck, civ), newCipher(sk, siv)
	if c.cfg.Client {
		c.pendWrite, c.pendRead = client, server
	} else {
		c.pendWrite, c.pendRead = server, client
	}
	// SRTP keys (RFC 5764 §4.2).
	_, kl, sl := ProfileSuite(c.profile)
	em := prf(c.master, "EXTRACTOR-dtls_srtp", append(append([]byte(nil), c.clientRand...), c.serverRand...), 2*(kl+sl))
	cKey, sKey, cSalt, sSalt := em[0:kl], em[kl:2*kl], em[2*kl:2*kl+sl], em[2*kl+sl:]
	if c.cfg.Client {
		c.keys = Keys{Profile: c.profile, LocalKey: cKey, LocalSalt: cSalt, RemoteKey: sKey, RemoteSalt: sSalt}
	} else {
		c.keys = Keys{Profile: c.profile, LocalKey: sKey, LocalSalt: sSalt, RemoteKey: cKey, RemoteSalt: cSalt}
	}
}

func (c *Conn) computeMaster(pms []byte) {
	if c.ems {
		h := sha256.Sum256(c.transcript)
		c.master = prf(pms, "extended master secret", h[:], 48)
	} else {
		c.master = prf(pms, "master secret", append(append([]byte(nil), c.clientRand...), c.serverRand...), 48)
	}
}

func (c *Conn) verifyData(label string) []byte {
	h := sha256.Sum256(c.transcript)
	return prf(c.master, label, h[:], 12)
}

// ---------------------------------------------------------------- records

func (c *Conn) record(typ uint8, data []byte) []byte {
	epoch := c.writeEpoch
	seq := c.writeSeq[epoch&1]
	c.writeSeq[epoch&1]++
	ver := uint16(version12)
	hdr := make([]byte, 13, 13+len(data)+24)
	hdr[0] = typ
	binary.BigEndian.PutUint16(hdr[1:], ver)
	binary.BigEndian.PutUint16(hdr[3:], epoch)
	putUint48(hdr[5:], seq)
	if epoch == 0 {
		binary.BigEndian.PutUint16(hdr[11:], uint16(len(data)))
		return append(hdr, data...)
	}
	explicit := make([]byte, 8)
	binary.BigEndian.PutUint16(explicit, epoch)
	putUint48(explicit[2:], seq)
	nonce := append(append([]byte(nil), c.write.iv...), explicit...)
	aad := make([]byte, 13)
	copy(aad, hdr[3:11])
	aad[8] = typ
	binary.BigEndian.PutUint16(aad[9:], ver)
	binary.BigEndian.PutUint16(aad[11:], uint16(len(data)))
	ct := c.write.aead.Seal(nil, nonce, data, aad)
	binary.BigEndian.PutUint16(hdr[11:], uint16(8+len(ct)))
	return append(append(hdr, explicit...), ct...)
}

func putUint48(b []byte, v uint64) {
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
}

func uint24(b []byte) int { return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }

func putUint24(b []byte, v int) { b[0], b[1], b[2] = byte(v>>16), byte(v>>8), byte(v) }

// handshake encodes a message and adds it to the transcript; it returns
// the records carrying it (fragmented to fit the MTU).
func (c *Conn) handshake(typ uint8, body []byte) [][]byte {
	seq := c.sendSeq
	c.sendSeq++
	full := make([]byte, 12+len(body))
	full[0] = typ
	putUint24(full[1:], len(body))
	binary.BigEndian.PutUint16(full[4:], seq)
	putUint24(full[9:], len(body))
	copy(full[12:], body)
	c.transcript = append(c.transcript, full...)
	max := c.cfg.MTU - 13 - 12 - 24
	var out [][]byte
	for off := 0; off == 0 || off < len(body); off += max {
		n := min(max, len(body)-off)
		frag := make([]byte, 12+n)
		frag[0] = typ
		putUint24(frag[1:], len(body))
		binary.BigEndian.PutUint16(frag[4:], seq)
		putUint24(frag[6:], off)
		putUint24(frag[9:], n)
		copy(frag[12:], body[off:off+n])
		out = append(out, c.record(ctHandshake, frag))
		if len(body) == 0 {
			break
		}
	}
	return out
}

// sendFlight transmits records packed into datagrams and keeps them for
// retransmission.
func (c *Conn) sendFlight(recs [][]byte) {
	var dgrams [][]byte
	var cur []byte
	for _, r := range recs {
		if len(cur) > 0 && len(cur)+len(r) > c.cfg.MTU {
			dgrams = append(dgrams, cur)
			cur = nil
		}
		cur = append(cur, r...)
	}
	if len(cur) > 0 {
		dgrams = append(dgrams, cur)
	}
	c.flight = dgrams
	for _, d := range dgrams {
		_ = c.send(d)
	}
	c.lastResend = time.Now()
	c.rtxWait = time.Second
	c.armRetransmit()
}

// resendFlight sends the last flight again when the peer's stale records
// showed it missed it (RFC 6347 §4.2.4): once per datagram and at most
// every resendGap, however many such records the datagram carries.
func (c *Conn) resendFlight() {
	if !c.resend {
		return
	}
	c.resend = false
	if c.err != nil || c.closed || time.Since(c.lastResend) < resendGap {
		return
	}
	c.lastResend = time.Now()
	for _, d := range c.flight {
		_ = c.send(d)
	}
}

func (c *Conn) armRetransmit() {
	if c.rtx != nil {
		c.rtx.Stop()
	}
	if c.finished || c.err != nil || c.closed {
		return
	}
	wait := c.rtxWait
	c.rtx = time.AfterFunc(wait, func() {
		defer safe.Recover(nil, "dtls retransmission")
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.finished || c.err != nil || c.closed {
			return
		}
		if c.rtxWait >= 32*time.Second {
			c.failLocked(fmt.Errorf("%w: no answer from the peer", ErrHandshake))
			return
		}
		for _, d := range c.flight {
			_ = c.send(d)
		}
		c.rtxWait *= 2
		c.armRetransmit()
	})
}

// ---------------------------------------------------------------- receiving

// IsDTLS reports whether a datagram is DTLS (RFC 7983: first byte 20-63).
func IsDTLS(p []byte) bool { return len(p) >= 13 && p[0] >= 20 && p[0] <= 63 }

// IsClientHello reports whether a datagram starts a handshake: its first
// record carries the start of a client's first hello (message_seq 0).
func IsClientHello(p []byte) bool {
	return len(p) >= 13+12 && p[0] == ctHandshake && binary.BigEndian.Uint16(p[3:]) == 0 && p[13] == hsClientHello &&
		binary.BigEndian.Uint16(p[17:]) == 0 && uint24(p[19:]) == 0
}

// Feed processes a received datagram.
func (c *Conn) Feed(pkt []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil || c.closed {
		return
	}
	defer c.resendFlight()
	for len(pkt) >= 13 {
		typ := pkt[0]
		epoch := binary.BigEndian.Uint16(pkt[3:])
		n := int(binary.BigEndian.Uint16(pkt[11:]))
		if len(pkt) < 13+n {
			return
		}
		hdr, data := pkt[:13], pkt[13:13+n]
		pkt = pkt[13+n:]
		if epoch != c.readEpoch {
			if c.finished && epoch == 0 && typ == ctHandshake && !c.cfg.Client {
				// The client did not get our last flight: send it again.
				c.resend = true
			}
			continue
		}
		if epoch == 0 {
			c.inSeq = uint64(hdr[5])<<40 | uint64(hdr[6])<<32 | uint64(binary.BigEndian.Uint32(hdr[7:]))
		}
		if epoch > 0 {
			if len(data) < 8+16 {
				continue
			}
			nonce := append(append([]byte(nil), c.read.iv...), data[:8]...)
			aad := make([]byte, 13)
			copy(aad, hdr[3:11])
			aad[8] = typ
			copy(aad[9:11], hdr[1:3])
			binary.BigEndian.PutUint16(aad[11:], uint16(len(data)-8-16))
			pt, err := c.read.aead.Open(nil, nonce, data[8:], aad)
			if err != nil {
				continue // forged or damaged
			}
			data = pt
		}
		switch typ {
		case ctAlert:
			// An alert before the keys proves nothing: anyone who can
			// send from the peer's address could end the handshake with
			// one. A peer that really gives up stops answering, and the
			// handshake times out.
			if epoch > 0 && len(data) >= 2 && data[0] == 2 {
				c.failLocked(fmt.Errorf("%w: the peer sent alert %d", ErrHandshake, data[1]))
				return
			}
		case ctChangeCipherSpec:
			if c.pendRead == nil {
				continue
			}
			c.read, c.pendRead = c.pendRead, nil
			c.readEpoch = 1
		case ctHandshake:
			c.handshakeData(data)
			if c.err != nil {
				return
			}
		}
	}
}

// handshakeData reassembles fragments and processes messages in order.
func (c *Conn) handshakeData(data []byte) {
	for len(data) >= 12 {
		typ := data[0]
		length := uint24(data[1:])
		seq := binary.BigEndian.Uint16(data[4:])
		off, n := uint24(data[6:]), uint24(data[9:])
		if len(data) < 12+n || off+n > length || length > maxMessage {
			return
		}
		frag := data[12 : 12+n]
		data = data[12+n:]
		if seq < c.recvSeq {
			// A retransmission: the peer missed our last flight.
			if !c.finished || !c.cfg.Client {
				c.resend = true
			}
			continue
		}
		if seq-c.recvSeq > maxAhead {
			continue // too far ahead: the peer sends it again
		}
		r := c.frags[seq]
		switch {
		case r == nil:
			if c.buffered+length > maxBuffered {
				continue
			}
			r = &reassembly{typ: typ, body: make([]byte, length), have: make([]bool, length)}
			c.frags[seq] = r
			c.buffered += length
		case r.typ != typ || len(r.body) != length:
			// Every fragment of a message gives its type and whole
			// length (RFC 6347 §4.2.3): one that disagrees with the
			// first is not part of it.
			continue
		}
		copy(r.body[off:], frag)
		for i := off; i < off+n; i++ {
			if !r.have[i] {
				r.have[i] = true
				r.got++
			}
		}
		for {
			next := c.frags[c.recvSeq]
			if next == nil || next.got < len(next.body) {
				break
			}
			delete(c.frags, c.recvSeq)
			c.buffered -= len(next.body)
			c.recvSeq++
			c.message(next.typ, c.recvSeq-1, next.body)
			if c.err != nil {
				return
			}
		}
	}
}

func (c *Conn) addTranscript(typ uint8, seq uint16, body []byte) {
	h := make([]byte, 12)
	h[0] = typ
	putUint24(h[1:], len(body))
	binary.BigEndian.PutUint16(h[4:], seq)
	putUint24(h[9:], len(body))
	c.transcript = append(append(c.transcript, h...), body...)
}

func (c *Conn) fail(format string, a ...any) {
	// A fatal handshake_failure alert, then give up.
	_ = c.send(c.record(ctAlert, []byte{2, 40}))
	c.failLocked(fmt.Errorf("%w: "+format, append([]any{ErrHandshake}, a...)...))
}

// ---------------------------------------------------------------- messages

func (c *Conn) message(typ uint8, seq uint16, body []byte) {
	if c.cfg.Client {
		c.clientMessage(typ, seq, body)
	} else {
		c.serverMessage(typ, seq, body)
	}
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) n(k int) []byte {
	if r.bad || len(r.b) < k {
		r.bad = true
		return nil
	}
	v := r.b[:k]
	r.b = r.b[k:]
	return v
}
func (r *reader) u8() int {
	v := r.n(1)
	if v == nil {
		return 0
	}
	return int(v[0])
}
func (r *reader) u16() int {
	v := r.n(2)
	if v == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(v))
}
func (r *reader) u24() int {
	v := r.n(3)
	if v == nil {
		return 0
	}
	return uint24(v)
}

type hello struct {
	random     []byte
	cookie     []byte
	suites     []uint16
	ext        map[uint16][]byte
	srtp       []uint16
	sigAlgs    []uint16
	groups     []uint16
	suite      uint16
	srtpChosen uint16
}

func parseExtensions(r *reader) map[uint16][]byte {
	ext := map[uint16][]byte{}
	if len(r.b) == 0 {
		return ext
	}
	total := r.u16()
	er := &reader{b: r.n(total)}
	for len(er.b) >= 4 && !er.bad {
		t := uint16(er.u16())
		ext[t] = er.n(er.u16())
	}
	return ext
}

func u16list(b []byte, lenBytes int) []uint16 {
	r := &reader{b: b}
	var n int
	if lenBytes == 2 {
		n = r.u16()
	} else {
		n = r.u8()
	}
	l := r.n(n)
	var out []uint16
	for i := 0; i+1 < len(l); i += 2 {
		out = append(out, binary.BigEndian.Uint16(l[i:]))
	}
	return out
}

func (c *Conn) pickProfile(offered []uint16) uint16 {
	for _, p := range c.cfg.Profiles {
		for _, o := range offered {
			if p == o {
				return p
			}
		}
	}
	return 0
}

func ext(typ uint16, data []byte) []byte {
	b := make([]byte, 4, 4+len(data))
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint16(b[2:], uint16(len(data)))
	return append(b, data...)
}

func withLen16(parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	b := make([]byte, 2, 2+len(body))
	binary.BigEndian.PutUint16(b, uint16(len(body)))
	return append(b, body...)
}

func (c *Conn) certificateBody() []byte {
	der := c.cfg.Cert.TLS.Certificate[0]
	b := make([]byte, 6+len(der))
	putUint24(b, 3+len(der))
	putUint24(b[3:], len(der))
	copy(b[6:], der)
	return b
}

func (c *Conn) parseCertificate(body []byte) error {
	r := &reader{b: body}
	r.n(3)
	n := r.u24()
	der := r.n(n)
	if r.bad || len(der) == 0 {
		return errors.New("no certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if want := c.cfg.PeerFingerprint; want != "" {
		alg, fp, _ := strings.Cut(strings.TrimSpace(want), " ")
		if !strings.EqualFold(alg, "sha-256") || !strings.EqualFold(strings.TrimSpace(fp), Fingerprint(der)) {
			return ErrPeerCert
		}
	}
	if _, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
		return errors.New("the peer's certificate is not ECDSA")
	}
	c.peerCert = cert
	return nil
}

func (c *Conn) sign(data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return ecdsa.SignASN1(rand.Reader, c.cfg.Cert.key, h[:])
}

func (c *Conn) verifyPeer(data, sig []byte) bool {
	pub, _ := c.peerCert.PublicKey.(*ecdsa.PublicKey)
	h := sha256.Sum256(data)
	return pub != nil && ecdsa.VerifyASN1(pub, h[:], sig)
}

// ---------------------------------------------------------------- server

func (c *Conn) serverMessage(typ uint8, seq uint16, body []byte) {
	switch typ {
	case hsClientHello:
		if c.serverRand != nil {
			return // a retransmitted hello: the flight is resent above
		}
		r := &reader{b: body}
		r.n(2) // client_version
		h := hello{random: r.n(32)}
		r.n(r.u8()) // session id
		h.cookie = r.n(r.u8())
		suites := r.n(r.u16())
		r.n(r.u8()) // compression methods
		h.ext = parseExtensions(r)
		if r.bad {
			c.fail("bad ClientHello")
			return
		}
		if want := c.helloCookie(h.random); !hmac.Equal(h.cookie, want) {
			c.verifyHello(want)
			return
		}
		has := false
		for i := 0; i+1 < len(suites); i += 2 {
			if binary.BigEndian.Uint16(suites[i:]) == suiteECDHEECDSAAES128GCM {
				has = true
			}
		}
		if !has || r.bad {
			c.fail("the peer offers no cipher suite this node supports")
			return
		}
		if b, ok := h.ext[extUseSRTP]; ok {
			c.profile = c.pickProfile(u16list(b, 2))
		}
		if c.profile == 0 {
			c.fail("no common SRTP profile")
			return
		}
		_, c.ems = h.ext[extEMS]
		c.addTranscript(typ, seq, body)
		c.clientRand = h.random
		c.serverRand = random32()
		key, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			c.fail("%v", err)
			return
		}
		c.ecdhKey = key
		// ServerHello
		exts := ext(extRenegotiation, []byte{0})
		if c.ems {
			exts = append(exts, ext(extEMS, nil)...)
		}
		exts = append(exts, ext(extUseSRTP, []byte{0, 2, byte(c.profile >> 8), byte(c.profile), 0})...)
		if _, ok := h.ext[extECPointFormats]; ok {
			exts = append(exts, ext(extECPointFormats, []byte{1, 0})...)
		}
		sh := []byte{byte(version12 >> 8), byte(version12 & 0xff)}
		sh = append(sh, c.serverRand...)
		sh = append(sh, 0) // no session id
		sh = append(sh, byte(suiteECDHEECDSAAES128GCM>>8), byte(suiteECDHEECDSAAES128GCM&0xff), 0)
		sh = append(sh, withLen16(exts)...)
		var recs [][]byte
		recs = append(recs, c.handshake(hsServerHello, sh)...)
		recs = append(recs, c.handshake(hsCertificate, c.certificateBody())...)
		params := append([]byte{3, 0, curveP256, 65}, key.PublicKey().Bytes()...)
		signed := append(append(append([]byte(nil), c.clientRand...), c.serverRand...), params...)
		sig, err := c.sign(signed)
		if err != nil {
			c.fail("%v", err)
			return
		}
		ske := append(append(params, byte(sigECDSASHA256>>8), byte(sigECDSASHA256&0xff)), withLen16(sig)...)
		recs = append(recs, c.handshake(hsServerKeyExchange, ske)...)
		// Ask for the client's certificate: it is what its fingerprint names.
		cr := []byte{1, 64, 0, 2, byte(sigECDSASHA256 >> 8), byte(sigECDSASHA256 & 0xff), 0, 0}
		recs = append(recs, c.handshake(hsCertificateRequest, cr)...)
		recs = append(recs, c.handshake(hsServerHelloDone, nil)...)
		c.sendFlight(recs)
	case hsCertificate:
		if err := c.parseCertificate(body); err != nil {
			c.fail("client certificate: %v", err)
			return
		}
		c.addTranscript(typ, seq, body)
	case hsClientKeyExchange:
		r := &reader{b: body}
		pt := r.n(r.u8())
		if r.bad || c.ecdhKey == nil {
			c.fail("bad ClientKeyExchange")
			return
		}
		peer, err := ecdh.P256().NewPublicKey(pt)
		if err != nil {
			c.fail("bad ECDHE point")
			return
		}
		pms, err := c.ecdhKey.ECDH(peer)
		if err != nil {
			c.fail("%v", err)
			return
		}
		c.addTranscript(typ, seq, body)
		c.computeMaster(pms)
		c.deriveKeys()
	case hsCertificateVerify:
		if c.peerCert == nil {
			c.fail("CertificateVerify without a certificate")
			return
		}
		r := &reader{b: body}
		r.n(2)
		sig := r.n(r.u16())
		if r.bad || !c.verifyPeer(c.transcript, sig) {
			c.fail("the client's CertificateVerify does not verify")
			return
		}
		c.certVerify = true
		c.addTranscript(typ, seq, body)
	case hsFinished:
		if c.master == nil || !c.certVerify || c.readEpoch != 1 {
			c.fail("Finished out of order")
			return
		}
		if !hmac.Equal(body, c.verifyData("client finished")) {
			c.fail("the client's Finished does not verify")
			return
		}
		c.addTranscript(typ, seq, body)
		fin := c.verifyData("server finished")
		recs := [][]byte{c.record(ctChangeCipherSpec, []byte{1})}
		c.writeEpoch, c.write, c.pendWrite = 1, c.pendWrite, nil
		recs = append(recs, c.handshake(hsFinished, fin)...)
		c.flight = nil
		var dg []byte
		for _, r := range recs {
			dg = append(dg, r...)
		}
		c.flight = [][]byte{dg}
		_ = c.send(dg)
		c.succeedLocked()
	default:
		c.fail("unexpected handshake message %d", typ)
	}
}

// helloCookie is the cookie a client hello with this random must carry.
func (c *Conn) helloCookie(random []byte) []byte {
	m := hmac.New(sha256.New, c.cookieKey)
	m.Write(random)
	return m.Sum(nil)[:20]
}

// verifyHello answers a ClientHello without the cookie with a
// HelloVerifyRequest (RFC 6347 §4.2.1): the client proves it receives at
// its address before the server's flight, many times larger than the
// hello, goes there. The first hello and the request stay out of the
// transcript; the request takes the hello's record sequence number.
func (c *Conn) verifyHello(cookie []byte) {
	body := append([]byte{byte(version10 >> 8), byte(version10 & 0xff), byte(len(cookie))}, cookie...)
	if c.writeEpoch == 0 && c.inSeq < 1<<48-1 {
		c.writeSeq[0] = c.inSeq
	}
	recs := c.handshake(hsHelloVerifyRequest, body)
	c.writeSeq[0] = max(c.writeSeq[0], c.inSeq+1)
	c.transcript = nil
	// No retransmission: the client sends its hello again.
	c.flight = recs
	c.lastResend = time.Now()
	for _, d := range recs {
		_ = c.send(d)
	}
}

// ---------------------------------------------------------------- client

func (c *Conn) sendClientHello() {
	exts := ext(extRenegotiation, []byte{0})
	exts = append(exts, ext(extEMS, nil)...)
	exts = append(exts, ext(extSupportedGroups, []byte{0, 2, 0, curveP256})...)
	exts = append(exts, ext(extECPointFormats, []byte{1, 0})...)
	exts = append(exts, ext(extSignatureAlgs, []byte{0, 2, byte(sigECDSASHA256 >> 8), byte(sigECDSASHA256 & 0xff)})...)
	prof := []byte{0, byte(2 * len(c.cfg.Profiles))}
	for _, p := range c.cfg.Profiles {
		prof = append(prof, byte(p>>8), byte(p))
	}
	exts = append(exts, ext(extUseSRTP, append(prof, 0))...)
	ch := []byte{byte(version12 >> 8), byte(version12 & 0xff)}
	ch = append(ch, c.clientRand...)
	ch = append(ch, 0) // session id
	ch = append(ch, byte(len(c.cookie)))
	ch = append(ch, c.cookie...)
	ch = append(ch, 0, 2, byte(suiteECDHEECDSAAES128GCM>>8), byte(suiteECDHEECDSAAES128GCM&0xff), 1, 0)
	ch = append(ch, withLen16(exts)...)
	c.sendFlight(c.handshake(hsClientHello, ch))
}

func (c *Conn) clientMessage(typ uint8, seq uint16, body []byte) {
	switch typ {
	case hsHelloVerifyRequest:
		r := &reader{b: body}
		r.n(2)
		c.cookie = append([]byte(nil), r.n(r.u8())...)
		if r.bad {
			c.fail("bad HelloVerifyRequest")
			return
		}
		// The first hello and the request stay out of the transcript.
		c.transcript = nil
		c.sendClientHello()
	case hsServerHello:
		r := &reader{b: body}
		r.n(2)
		c.serverRand = append([]byte(nil), r.n(32)...)
		r.n(r.u8())
		suite := r.u16()
		r.n(1)
		exts := parseExtensions(r)
		if r.bad || suite != suiteECDHEECDSAAES128GCM {
			c.fail("the server chose a cipher suite this node does not offer")
			return
		}
		if b, ok := exts[extUseSRTP]; ok {
			if l := u16list(b, 2); len(l) == 1 {
				c.profile = c.pickProfile(l)
			}
		}
		if c.profile == 0 {
			c.fail("the server chose no SRTP profile")
			return
		}
		_, c.ems = exts[extEMS]
		c.addTranscript(typ, seq, body)
	case hsCertificate:
		if err := c.parseCertificate(body); err != nil {
			c.fail("server certificate: %v", err)
			return
		}
		c.addTranscript(typ, seq, body)
	case hsServerKeyExchange:
		r := &reader{b: body}
		if len(body) < 4 {
			c.fail("bad ServerKeyExchange")
			return
		}
		r.n(1)
		if r.u16() != curveP256 {
			c.fail("the server chose another curve")
			return
		}
		pt := r.n(r.u8())
		params := body[:4+len(pt)]
		alg := r.u16()
		sig := r.n(r.u16())
		if r.bad || alg != sigECDSASHA256 || c.peerCert == nil {
			c.fail("bad ServerKeyExchange")
			return
		}
		signed := append(append(append([]byte(nil), c.clientRand...), c.serverRand...), params...)
		if !c.verifyPeer(signed, sig) {
			c.fail("the ServerKeyExchange signature does not verify")
			return
		}
		c.peerPub = append([]byte(nil), pt...)
		c.addTranscript(typ, seq, body)
	case hsCertificateRequest:
		c.gotCertReq = true
		c.addTranscript(typ, seq, body)
	case hsServerHelloDone:
		c.addTranscript(typ, seq, body)
		key, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			c.fail("%v", err)
			return
		}
		peer, err := ecdh.P256().NewPublicKey(c.peerPub)
		if err != nil {
			c.fail("bad ECDHE point")
			return
		}
		pms, err := key.ECDH(peer)
		if err != nil {
			c.fail("%v", err)
			return
		}
		var recs [][]byte
		if c.gotCertReq {
			recs = append(recs, c.handshake(hsCertificate, c.certificateBody())...)
		}
		pub := key.PublicKey().Bytes()
		recs = append(recs, c.handshake(hsClientKeyExchange, append([]byte{byte(len(pub))}, pub...))...)
		c.computeMaster(pms)
		c.deriveKeys()
		if c.gotCertReq {
			sig, err := c.sign(c.transcript)
			if err != nil {
				c.fail("%v", err)
				return
			}
			recs = append(recs, c.handshake(hsCertificateVerify, append([]byte{byte(sigECDSASHA256 >> 8), byte(sigECDSASHA256 & 0xff)}, withLen16(sig)...))...)
		}
		recs = append(recs, c.record(ctChangeCipherSpec, []byte{1}))
		c.writeEpoch, c.write, c.pendWrite = 1, c.pendWrite, nil
		recs = append(recs, c.handshake(hsFinished, c.verifyData("client finished"))...)
		c.sendFlight(recs)
	case hsFinished:
		if c.readEpoch != 1 || !hmac.Equal(body, c.verifyData("server finished")) {
			c.fail("the server's Finished does not verify")
			return
		}
		c.addTranscript(typ, seq, body)
		c.succeedLocked()
	default:
		c.fail("unexpected handshake message %d", typ)
	}
}
