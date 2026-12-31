package media

// SDES (RFC 4568): SRTP keys exchanged in a=crypto attributes. The relay
// terminates SRTP with the parties it is told to (phones on SIP accounts):
// it decrypts what they send with the key they announce, encrypts what it
// sends them with a key of its own, and the other party sees plain RTP.

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// ErrNoCrypto is returned when a party offers SRTP with no crypto suite
// the relay supports (a SIP 488).
var ErrNoCrypto = errors.New("media: no SRTP crypto suite in common")

// DefaultSRTPOffer is the suites offered to parties that use SRTP, in order
// of preference: the RFC 4568 suites every SDES client has first.
var DefaultSRTPOffer = []string{"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32", "AEAD_AES_256_GCM", "AEAD_AES_128_GCM",
	"AES_256_CM_HMAC_SHA1_80", "AES_256_CM_HMAC_SHA1_32"}

// cryptoLine is one a=crypto attribute.
type cryptoLine struct {
	Tag    string
	Key    srtpKey
	Inline string // key-params as written, to notice a new key
}

func isSAVP(proto string) bool {
	p := strings.ToUpper(proto)
	return p == "RTP/SAVP" || p == "RTP/SAVPF"
}

// parseCrypto reads "1 AES_CM_128_HMAC_SHA1_80 inline:KEY|2^20|1:4 KDR=0".
// ok is false for suites, key parameters or session parameters the relay
// does not support.
func parseCrypto(v string) (cryptoLine, bool) {
	f := strings.Fields(v)
	if len(f) < 3 {
		return cryptoLine{}, false
	}
	s, ok := suiteByName(f[1])
	if !ok {
		return cryptoLine{}, false
	}
	c := cryptoLine{Tag: f[0], Key: srtpKey{Suite: s}}
	if _, err := strconv.ParseUint(c.Tag, 10, 32); err != nil {
		return cryptoLine{}, false
	}
	// Several keys (;-separated) are for rekeying with MKIs: use the first.
	keyParams, _, _ := strings.Cut(f[2], ";")
	if !strings.HasPrefix(strings.ToLower(keyParams), "inline:") {
		return cryptoLine{}, false
	}
	c.Inline = keyParams[len("inline:"):]
	parts := strings.Split(c.Inline, "|")
	key, err := decodeKey(parts[0])
	if err != nil || len(key) != s.KeyLen+s.SaltLen {
		return cryptoLine{}, false
	}
	c.Key.Master = key
	for _, p := range parts[1:] {
		if val, size, ok := strings.Cut(p, ":"); ok { // MKI value:length
			n, err1 := strconv.ParseUint(val, 10, 64)
			l, err2 := strconv.Atoi(size)
			if err1 != nil || err2 != nil || l < 1 || l > 8 {
				return cryptoLine{}, false
			}
			mki := make([]byte, l)
			for i := l - 1; i >= 0; i-- {
				mki[i] = byte(n)
				n >>= 8
			}
			c.Key.MKI = mki
		}
		// A lifetime (2^31, 1048576) needs no action: the relay never
		// rekeys and calls end long before.
	}
	for _, p := range f[3:] {
		name, val, _ := strings.Cut(p, "=")
		switch strings.ToUpper(name) {
		case "UNENCRYPTED_SRTP":
			c.Key.UnencryptedSRTP = true
		case "UNENCRYPTED_SRTCP":
			c.Key.UnencryptedSRTCP = true
		case "UNAUTHENTICATED_SRTP":
			c.Key.UnauthenticatedSRTP = true
		case "KDR":
			if val != "0" {
				return cryptoLine{}, false // key derivation rates other than 0
			}
		case "FEC_ORDER", "FEC_KEY":
			return cryptoLine{}, false
		}
	}
	if s.AEAD && (c.Key.UnencryptedSRTP || c.Key.UnauthenticatedSRTP) {
		return cryptoLine{}, false
	}
	return c, true
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	return base64.RawStdEncoding.DecodeString(s)
}

// newCrypto makes a line with a fresh random key.
func newCrypto(tag string, s *srtpSuite) (cryptoLine, error) {
	key := make([]byte, s.KeyLen+s.SaltLen)
	if _, err := rand.Read(key); err != nil {
		return cryptoLine{}, err
	}
	enc := base64.StdEncoding.EncodeToString(key)
	return cryptoLine{Tag: tag, Key: srtpKey{Suite: s, Master: key}, Inline: enc}, nil
}

// answerTo makes the relay's line answering a party's line: same tag and
// suite, the relay's own key, and the session parameters echoed.
func answerTo(peer cryptoLine, reuse *cryptoLine) (cryptoLine, error) {
	var c cryptoLine
	if reuse != nil && reuse.Key.Suite == peer.Key.Suite {
		c = *reuse
	} else {
		var err error
		if c, err = newCrypto(peer.Tag, peer.Key.Suite); err != nil {
			return cryptoLine{}, err
		}
	}
	c.Tag = peer.Tag
	c.Key.UnencryptedSRTP, c.Key.UnencryptedSRTCP, c.Key.UnauthenticatedSRTP =
		peer.Key.UnencryptedSRTP, peer.Key.UnencryptedSRTCP, peer.Key.UnauthenticatedSRTP
	return c, nil
}

// String is the attribute value.
func (c cryptoLine) String() string {
	v := c.Tag + " " + c.Key.Suite.Name + " inline:" + c.Inline
	if c.Key.UnencryptedSRTP {
		v += " UNENCRYPTED_SRTP"
	}
	if c.Key.UnencryptedSRTCP {
		v += " UNENCRYPTED_SRTCP"
	}
	if c.Key.UnauthenticatedSRTP {
		v += " UNAUTHENTICATED_SRTP"
	}
	return v
}

// srtpPair is what the relay decrypts from a party and encrypts to it.
type srtpPair struct {
	recv, send   *srtpContext
	ours, theirs cryptoLine // SDES only
	name         string     // the suite, for the console
}

// sdesSide is a stream's SDES state with one party (session lock).
type sdesSide struct {
	offered []cryptoLine // lines of an offer the relay sent the party
	// forked says that the lines on offer went to every device that rings
	// (secureOffer). Each of them counts for itself, and former holds the
	// contexts of those that answered before the present one.
	forked    bool
	former    []*srtpPair
	peerOffer *cryptoLine // the line the relay accepts from the party's offer
	profile   string      // RTP/SAVP or RTP/SAVPF while the party uses SRTP
}

// sdesIn handles an SDP from a party the relay speaks SRTP with: it keeps
// the party's key and leaves plain RTP for the other party.
func (st *stream) sdesIn(m *sdp.Media, side int, offer bool) error {
	sd := &st.sdes[side]
	savp := isSAVP(m.Proto)
	if offer {
		sd.offered = nil
		sd.peerOffer = nil
		if savp {
			for _, v := range m.Attrs("crypto") {
				if c, ok := parseCrypto(v); ok {
					sd.peerOffer = &c
					break
				}
			}
			if sd.peerOffer == nil {
				return ErrNoCrypto
			}
			sd.profile = m.Proto
		}
	} else if savp && len(sd.offered) > 0 {
		// The party took one of the relay's lines (same tag).
		var ours, theirs *cryptoLine
		for _, v := range m.Attrs("crypto") {
			c, ok := parseCrypto(v)
			if !ok {
				continue
			}
			for i := range sd.offered {
				if sd.offered[i].Tag == c.Tag && sd.offered[i].Key.Suite == c.Key.Suite {
					ours, theirs = &sd.offered[i], &c
				}
			}
			if ours != nil {
				break
			}
		}
		if ours == nil {
			return ErrNoCrypto
		}
		o := *ours
		o.Key.UnencryptedSRTP, o.Key.UnencryptedSRTCP, o.Key.UnauthenticatedSRTP =
			theirs.Key.UnencryptedSRTP, theirs.Key.UnencryptedSRTCP, theirs.Key.UnauthenticatedSRTP
		if sd.forked {
			err := st.useFork(side, o, *theirs)
			if err != nil {
				return err
			}
		} else if err := st.useSRTP(side, o, *theirs, true); err != nil {
			return err
		}
		sd.profile = m.Proto
	} else if !savp && len(sd.offered) > 0 {
		st.sec[side].Store(nil) // the party answered the relay's SRTP offer with plain RTP
		sd.profile = ""
	}
	if savp {
		m.DelAttr("crypto")
		m.DelAttr("rtcp-fb")
		m.Proto = "RTP/AVP"
	}
	return nil
}

// sdesOut handles an SDP the relay sends a party it speaks SRTP with: an
// offer keeps SRTP the party already uses; an answer accepts the party's
// SRTP offer with the relay's key.
func (st *stream) sdesOut(m *sdp.Media, side int, offer bool) error {
	sd := &st.sdes[side]
	if offer {
		sd.offered, sd.forked, sd.former = nil, false, nil
		if cur := st.sec[side].Load(); cur != nil {
			// RFC 4568 §7.1.4: a new offer may keep the keys in use.
			sd.offered = []cryptoLine{cur.ours}
			m.Proto = sd.profile
			m.DelAttr("crypto")
			m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: "crypto:" + cur.ours.String()})
		}
		return nil
	}
	if sd.peerOffer == nil {
		st.sec[side].Store(nil)
		sd.profile = ""
		return nil
	}
	// The relay's key stays while the party's does. A party that brings a new
	// key may begin afresh in both directions: it gets a new one too, so that
	// both ends count from the start.
	var reuse *cryptoLine
	if cur := st.sec[side].Load(); cur != nil && cur.theirs.Inline == sd.peerOffer.Inline {
		reuse = &cur.ours
	}
	ours, err := answerTo(*sd.peerOffer, reuse)
	if err != nil {
		return err
	}
	// peerOffer stays until the party's next offer: the same answer may
	// go out again (in a 183 and then the 200 OK).
	if err := st.useSRTP(side, ours, *sd.peerOffer, true); err != nil {
		return err
	}
	m.Proto = sd.profile
	m.DelAttr("crypto")
	m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: "crypto:" + ours.String()})
	return nil
}

// secureOffer turns a plain offer to a party into an SDES offer, keeping
// the keys of an earlier call for the same offer (forks share them).
func (st *stream) secureOffer(m *sdp.Media, side int, suites []string) error {
	sd := &st.sdes[side]
	if len(sd.offered) == 0 {
		tag := 1
		for _, name := range suites {
			s, ok := suiteByName(name)
			if !ok {
				continue
			}
			c, err := newCrypto(strconv.Itoa(tag), s)
			if err != nil {
				return err
			}
			sd.offered = append(sd.offered, c)
			tag++
		}
		sd.forked = true
		if len(sd.offered) == 0 {
			return ErrNoCrypto
		}
	}
	if m.Proto == "RTP/AVPF" {
		m.Proto = "RTP/SAVPF"
	} else {
		m.Proto = "RTP/SAVP"
	}
	m.DelAttr("crypto")
	for _, c := range sd.offered {
		m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: "crypto:" + c.String()})
	}
	return nil
}

func sameKey(a, b cryptoLine) bool { return a.Inline == b.Inline && a.Key.Suite == b.Key.Suite }

// maxFormer bounds how many devices that have answered are remembered.
const maxFormer = 16

// useFork installs the keys of a device that answers an offer several devices
// got. They share the relay's key, and each has seen only the packets sent to
// itself: one that answers after another had early media begins at the start,
// and one that comes back goes on where it was.
func (st *stream) useFork(side int, ours, theirs cryptoLine) error {
	sd, cur := &st.sdes[side], st.sec[side].Load()
	if cur == nil || sameKey(cur.theirs, theirs) {
		return st.useSRTP(side, ours, theirs, true)
	}
	if len(sd.former) == maxFormer {
		sd.former = sd.former[1:]
	}
	sd.former = append(sd.former, cur)
	for i, p := range sd.former {
		if sameKey(p.ours, ours) && sameKey(p.theirs, theirs) {
			sd.former = slices.Delete(sd.former, i, i+1)
			st.sec[side].Store(p)
			return nil
		}
	}
	return st.useSRTP(side, ours, theirs, false)
}

// useSRTP installs the keys of one party. Each direction has its own key, and
// with keep, an unchanged one keeps its context (rollover counter, replay
// window, SRTCP numbers): the same device goes on counting under it, and no
// number may be used twice.
func (st *stream) useSRTP(side int, ours, theirs cryptoLine, keep bool) error {
	var send, recv *srtpContext
	if cur := st.sec[side].Load(); cur != nil {
		if sameKey(cur.ours, ours) && sameKey(cur.theirs, theirs) {
			return nil
		}
		if keep && sameKey(cur.ours, ours) {
			send = cur.send
		}
		if keep && sameKey(cur.theirs, theirs) {
			recv = cur.recv
		}
	}
	var err error
	if send == nil {
		if send, err = newSRTPContext(ours.Key); err != nil {
			return err
		}
	}
	if recv == nil {
		if recv, err = newSRTPContext(theirs.Key); err != nil {
			return err
		}
	}
	st.sec[side].Store(&srtpPair{recv: recv, send: send, ours: ours, theirs: theirs, name: ours.Key.Suite.Name})
	return nil
}

// SRTPSession protects or unprotects one direction of SRTP keyed by an
// SDES crypto attribute (for clients of the relay and tests).
type SRTPSession struct{ c *srtpContext }

// NewSRTPSession reads an a=crypto value ("1 AES_CM_128_HMAC_SHA1_80
// inline:...").
func NewSRTPSession(crypto string) (*SRTPSession, error) {
	l, ok := parseCrypto(crypto)
	if !ok {
		return nil, ErrNoCrypto
	}
	c, err := newSRTPContext(l.Key)
	if err != nil {
		return nil, err
	}
	return &SRTPSession{c: c}, nil
}

// NewSDESKey makes an a=crypto value with a fresh key.
func NewSDESKey(tag int, suiteName string) (string, error) {
	s, ok := suiteByName(suiteName)
	if !ok {
		return "", ErrNoCrypto
	}
	l, err := newCrypto(strconv.Itoa(tag), s)
	if err != nil {
		return "", err
	}
	return l.String(), nil
}

// ProtectRTP appends the SRTP form of an RTP packet to dst.
func (s *SRTPSession) ProtectRTP(dst, p []byte) ([]byte, error) { return s.c.protectRTP(dst, p) }

// UnprotectRTP checks and decrypts an SRTP packet in place.
func (s *SRTPSession) UnprotectRTP(p []byte) ([]byte, error) { return s.c.unprotectRTP(p) }

// ProtectRTCP appends the SRTCP form of an RTCP packet to dst.
func (s *SRTPSession) ProtectRTCP(dst, p []byte) ([]byte, error) { return s.c.protectRTCP(dst, p) }

// UnprotectRTCP checks and decrypts an SRTCP packet in place.
func (s *SRTPSession) UnprotectRTCP(p []byte) ([]byte, error) { return s.c.unprotectRTCP(p) }
