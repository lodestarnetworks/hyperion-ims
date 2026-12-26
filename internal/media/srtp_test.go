package media

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func suite(t *testing.T, name string) *srtpSuite {
	t.Helper()
	s, ok := suiteByName(name)
	if !ok {
		t.Fatalf("no suite %s", name)
	}
	return s
}

// RFC 3711 Appendix B.2: the AES-CM keystream.
func TestSRTPKeystreamRFC3711(t *testing.T) {
	block, _ := aes.NewCipher(unhex(t, "2B7E151628AED2A6ABF7158809CF4F3C"))
	iv := ctrIV(unhex(t, "F0F1F2F3F4F5F6F7F8F9FAFBFCFD"), 0, 0)
	ks := make([]byte, 48)
	cipher.NewCTR(block, iv[:]).XORKeyStream(ks, ks)
	want := unhex(t, "E03EAD0935C95E80E166B16DD92B4EB4 D23513162B02D0F72A43A2FE4A5F97AB 41E95B3BB0A2E8DD477901E4FCA894C0")
	if !bytes.Equal(ks, want) {
		t.Fatalf("keystream %X", ks)
	}
}

// RFC 3711 Appendix B.3: session key derivation.
func TestSRTPKeyDerivationRFC3711(t *testing.T) {
	prf, _ := aes.NewCipher(unhex(t, "E1F97A0D3E018BE0D64FA32C06DE4139"))
	salt := unhex(t, "0EC675AD498AFEEBB6960B3AABE6")
	for _, c := range []struct {
		label byte
		n     int
		want  string
	}{{0, 16, "C61E7A93744F39EE10734AFE3FF7A087"}, {2, 14, "30CBBC08863D8C85D49DB34A9AE1"},
		{1, 20, "CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"}} {
		if got := srtpKDF(prf, salt, c.label, c.n); !bytes.Equal(got, unhex(t, c.want)) {
			t.Errorf("label %d: %X, want %s", c.label, got, c.want)
		}
	}
}

// libsrtp's known answers for AES_CM_128_HMAC_SHA1_80 (srtp_driver), the
// SRTCP one computed independently from RFC 3711 with Python's
// cryptography package.
func TestSRTPKnownAnswers(t *testing.T) {
	key := srtpKey{Suite: suite(t, "AES_CM_128_HMAC_SHA1_80"), Master: unhex(t, "e1f97a0d3e018be0d64fa32c06de4139 0ec675ad498afeebb6960b3aabe6")}
	tx, _ := newSRTPContext(key)
	rx, _ := newSRTPContext(key)
	plain := append(unhex(t, "800f1234decafbadcafebabe"), bytes.Repeat([]byte{0xab}, 16)...)
	got, err := tx.protectRTP(nil, plain)
	want := unhex(t, "800f1234decafbadcafebabe 4e55dc4ce79978d88ca4d215949d2402 b78d6acc99ea179b8dbb")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("SRTP %x (%v)", got, err)
	}
	back, err := rx.unprotectRTP(append([]byte(nil), got...))
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatalf("unprotect %x (%v)", back, err)
	}
	if _, err := rx.unprotectRTP(append([]byte(nil), got...)); err != errSRTPReplay {
		t.Fatalf("a replay was accepted: %v", err)
	}
	rtcp := append(unhex(t, "81c8000bcafebabe"), bytes.Repeat([]byte{0xab}, 16)...)
	got, err = tx.protectRTCP(nil, rtcp)
	want = unhex(t, "81c8000bcafebabe 7128035be487b9bdbef89041f977a5a8 80000001 993e08cd54d6c1230798")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("SRTCP %x (%v)", got, err)
	}
	back, err = rx.unprotectRTCP(append([]byte(nil), got...))
	if err != nil || !bytes.Equal(back, rtcp) {
		t.Fatalf("unprotect SRTCP %x (%v)", back, err)
	}
}

// RFC 7714 §16.1.1: AEAD_AES_128_GCM with the given session key and salt.
func TestSRTPGCMRFC7714(t *testing.T) {
	block, _ := aes.NewCipher(unhex(t, "000102030405060708090a0b0c0d0e0f"))
	gcm, _ := cipher.NewGCM(block)
	c := &srtpContext{key: srtpKey{Suite: suite(t, "AEAD_AES_128_GCM")}, ssrcs: map[uint32]*ssrcState{}}
	c.rtp = sessionKeys{block: block, gcm: gcm, salt: unhex(t, "517569642070726f2071756f")}
	plain := append(unhex(t, "8040f17b8041f8d35501a0b2"), []byte("Gallia est omnis divisa in partes tres")...)
	got, err := c.protectRTP(nil, plain)
	want := unhex(t, "8040f17b8041f8d35501a0b2 f24de3a3fb34de6cacba861c9d7e4bcabe633bd50d294e6f42a5f47a51c7d19b36de3adf8833899d7f27beb16a9152cf765ee4390cce")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("GCM %x (%v)", got, err)
	}
	c.ssrcs = map[uint32]*ssrcState{}
	back, err := c.unprotectRTP(got)
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatalf("GCM unprotect %x (%v)", back, err)
	}
}

// Every suite: round trips with MKIs and session parameters, tampering,
// replays, and the rollover counter across a sequence number wrap.
func TestSRTPSuitesRoundTrip(t *testing.T) {
	for _, s := range srtpSuites {
		for _, mki := range [][]byte{nil, {0, 0, 0, 7}} {
			t.Run(fmt.Sprintf("%s/mki%d", s.Name, len(mki)), func(t *testing.T) {
				line, err := newCrypto("1", &s)
				if err != nil {
					t.Fatal(err)
				}
				line.Key.MKI = mki
				tx, err := newSRTPContext(line.Key)
				if err != nil {
					t.Fatal(err)
				}
				rx, _ := newSRTPContext(line.Key)
				seq := uint16(65530)
				for i := 0; i < 12; i++ { // crosses 65535 -> 0
					p := make([]byte, 12+40)
					p[0], p[1] = 0x80, 8
					binary.BigEndian.PutUint16(p[2:], seq)
					binary.BigEndian.PutUint32(p[4:], uint32(i*160))
					binary.BigEndian.PutUint32(p[8:], 0xdecafbad)
					for j := 12; j < len(p); j++ {
						p[j] = byte(i + j)
					}
					enc, err := tx.protectRTP(nil, p)
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Equal(enc[12:len(p)], p[12:]) {
						t.Fatal("payload not encrypted")
					}
					bad := append([]byte(nil), enc...)
					bad[20] ^= 1
					if _, err := rx.unprotectRTP(bad); err == nil {
						t.Fatal("a tampered packet passed")
					}
					dec, err := rx.unprotectRTP(append([]byte(nil), enc...))
					if err != nil || !bytes.Equal(dec, p) {
						t.Fatalf("packet %d (seq %d): %v", i, seq, err)
					}
					seq++
				}
				if st := rx.ssrcs[0xdecafbad]; st.roc != 1 {
					t.Fatalf("rollover counter %d after the wrap", st.roc)
				}
				r := []byte{0x80, 201, 0, 1, 0xca, 0xfe, 0xba, 0xbe, 1, 2, 3, 4}
				for i := 0; i < 3; i++ {
					enc, err := tx.protectRTCP(nil, r)
					if err != nil {
						t.Fatal(err)
					}
					dec, err := rx.unprotectRTCP(append([]byte(nil), enc...))
					if err != nil || !bytes.Equal(dec, r) {
						t.Fatalf("SRTCP %d: %x %v", i, dec, err)
					}
					if _, err := rx.unprotectRTCP(enc); err != errSRTPReplay {
						t.Fatalf("SRTCP replay: %v", err)
					}
				}
			})
		}
	}
}

func TestSuiteNamesMatchConfig(t *testing.T) {
	if !slices.Equal(SRTPSuites(), config.SRTPSuiteNames) {
		t.Fatalf("config lists %v, the relay speaks %v", config.SRTPSuiteNames, SRTPSuites())
	}
}

func TestSDESParse(t *testing.T) {
	c, ok := parseCrypto("1 AES_CM_128_HMAC_SHA1_80 inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj|2^20|1:4 UNENCRYPTED_SRTCP")
	if !ok || c.Tag != "1" || len(c.Key.Master) != 30 || !bytes.Equal(c.Key.MKI, []byte{0, 0, 0, 1}) || !c.Key.UnencryptedSRTCP {
		t.Fatalf("%+v %v", c, ok)
	}
	for _, bad := range []string{
		"1 F8_128_HMAC_SHA1_80 inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj",
		"1 AES_CM_128_HMAC_SHA1_80 inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj KDR=20",
		"1 AES_CM_128_HMAC_SHA1_80 inline:dG9vc2hvcnQ=",
		"x AES_CM_128_HMAC_SHA1_80 inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj",
	} {
		if _, ok := parseCrypto(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	// Keys written with and without base64 padding.
	k, _ := newCrypto("2", suite(t, "AEAD_AES_256_GCM"))
	for _, inline := range []string{k.Inline, strings.TrimRight(k.Inline, "=")} {
		if c, ok := parseCrypto("2 AEAD_AES_256_GCM inline:" + inline); !ok || !bytes.Equal(c.Key.Master, k.Key.Master) {
			t.Fatalf("padding: %q", inline)
		}
	}
}

// ---------------------------------------------------------------- through the relay

// srtpSDP is a phone's SDP: PCMA with SRTP keys.
func srtpSDP(p *party, proto string, lines ...cryptoLine) []byte {
	host := netip.MustParseAddrPort(p.conn.LocalAddr().String()).Addr().String()
	b := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d %s 8 101\r\n"+
		"a=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n", host, host, p.port(), proto)
	for _, l := range lines {
		b += "a=crypto:" + l.String() + "\r\n"
	}
	return []byte(b + "a=sendrecv\r\n")
}

func plainSDP(p *party, dir string) []byte {
	return []byte(strings.Replace(string(srtpSDP(p, "RTP/AVP")), "a=sendrecv", "a="+dir, 1))
}

// cryptoOf returns the crypto lines of an SDP's first stream.
func cryptoOf(t *testing.T, body []byte) (string, []cryptoLine) {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		t.Fatalf("bad SDP %s", body)
	}
	var out []cryptoLine
	for _, v := range s.Media[0].Attrs("crypto") {
		c, ok := parseCrypto(v)
		if !ok {
			t.Fatalf("relay wrote a bad crypto line %q", v)
		}
		out = append(out, c)
	}
	return s.Media[0].Proto, out
}

func rtpPacket(ssrc uint32, seq uint16, payload []byte) []byte {
	p := make([]byte, 12, 12+len(payload))
	p[0], p[1] = 0x80, 8
	binary.BigEndian.PutUint16(p[2:], seq)
	binary.BigEndian.PutUint32(p[4:], uint32(seq)*160)
	binary.BigEndian.PutUint32(p[8:], ssrc)
	return append(p, payload...)
}

// recvRaw reads one datagram (nil after the timeout).
func (p *party) recvRaw(wait time.Duration) []byte {
	buf := make([]byte, 2048)
	_ = p.conn.SetReadDeadline(time.Now().Add(wait))
	n, _, err := p.conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func (p *party) write(t *testing.T, to netip.AddrPort, b []byte) {
	t.Helper()
	if _, err := p.conn.WriteToUDPAddrPort(b, to); err != nil {
		t.Fatal(err)
	}
}

// checkSRTPMedia sends media both ways: the phone's SRTP arrives plain at
// the core, the core's plain RTP arrives at the phone in SRTP.
func checkSRTPMedia(t *testing.T, phone, core *party, toPhoneSide, toCoreSide netip.AddrPort, phoneKey, relayKey srtpKey) {
	t.Helper()
	ptx, _ := newSRTPContext(phoneKey)
	prx, _ := newSRTPContext(relayKey)
	for i := 0; i < 5; i++ {
		payload := bytes.Repeat([]byte{byte(0x10 + i)}, 160)
		plain := rtpPacket(phone.ssrc, uint16(100+i), payload)
		enc, _ := ptx.protectRTP(nil, plain)
		phone.write(t, toPhoneSide, enc)
		if got := core.recvRaw(time.Second); !bytes.Equal(got, plain) {
			t.Fatalf("packet %d from the phone reached the core as %x", i, got)
		}
		back := rtpPacket(core.ssrc, uint16(200+i), payload)
		core.write(t, toCoreSide, back)
		got := phone.recvRaw(time.Second)
		if got == nil {
			t.Fatalf("packet %d from the core did not reach the phone", i)
		}
		dec, err := prx.unprotectRTP(got)
		if err != nil || !bytes.Equal(dec, back) {
			t.Fatalf("packet %d to the phone: %v", i, err)
		}
	}
	// SRTCP from the phone arrives as RTCP.
	rr := []byte{0x81, 201, 0, 7, 0, 0, 0x11, 0x11, 0, 0, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	coreRTCP := core.rtcp(t)
	enc, _ := ptx.protectRTCP(nil, rr)
	phone.write(t, netip.AddrPortFrom(toPhoneSide.Addr(), toPhoneSide.Port()+1), enc)
	if got := coreRTCP.recvRaw(time.Second); !bytes.Equal(got, rr) {
		t.Fatalf("RTCP from the phone reached the core as %x", got)
	}
}

func listenUDP(ap netip.AddrPort) (*net.UDPConn, error) {
	return net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
}

// rtcp opens the party's RTCP socket (port + 1) on demand.
func (p *party) rtcp(t *testing.T) *party {
	t.Helper()
	if p.rtcpParty == nil {
		ap := netip.MustParseAddrPort(p.conn.LocalAddr().String())
		c, err := listenUDP(netip.AddrPortFrom(ap.Addr(), ap.Port()+1))
		if err != nil {
			t.Skipf("RTCP port taken: %v", err)
		}
		t.Cleanup(func() { c.Close() })
		p.rtcpParty = &party{t: t, conn: c}
	}
	return p.rtcpParty
}

func TestSRTPPhoneOffers(t *testing.T) {
	r := relay(t)
	phone, core := newSRTPParty(t, 0x1111), newSRTPParty(t, 0x2222)
	key, _ := newCrypto("2", suite(t, "AES_CM_128_HMAC_SHA1_80"))
	unknown := "a=crypto:1 F8_128_HMAC_SHA1_80 inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj\r\n"
	offer := strings.Replace(string(srtpSDP(phone, "RTP/SAVP", key)), "a=crypto:", unknown+"a=crypto:", 1)
	ctx := context.Background()
	out, err := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CallerSRTP: true, Body: []byte(offer)})
	if err != nil {
		t.Fatal(err)
	}
	if proto, lines := cryptoOf(t, out); proto != "RTP/AVP" || len(lines) != 0 {
		t.Fatalf("the core got %s with %d keys:\n%s", proto, len(lines), out)
	}
	ans, err := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(core, "sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	proto, lines := cryptoOf(t, ans)
	if proto != "RTP/SAVP" || len(lines) != 1 || lines[0].Tag != "2" || lines[0].Key.Suite.Name != "AES_CM_128_HMAC_SHA1_80" {
		t.Fatalf("the phone got %s %+v:\n%s", proto, lines, ans)
	}
	checkSRTPMedia(t, phone, core, target(t, ans), target(t, out), key.Key, lines[0].Key)
	if si := r.Sessions(); len(si) != 1 || !strings.Contains(si[0].SRTP, "AES_CM_128_HMAC_SHA1_80 with the caller") {
		t.Fatalf("sessions: %+v", si)
	}
	// A forged packet is dropped.
	phone.write(t, target(t, ans), rtpPacket(phone.ssrc, 999, make([]byte, 170)))
	if got := core.recvRaw(300 * time.Millisecond); got != nil {
		t.Fatal("unauthenticated media reached the core")
	}
	if got := r.Traffic()[0].SRTPDrops; got != 1 {
		t.Fatalf("expected one SRTP drop, got %d", got)
	}
	// A re-INVITE from the core keeps the keys in use.
	reoffer, err := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(core, "sendonly")})
	if err != nil {
		t.Fatal(err)
	}
	proto, again := cryptoOf(t, reoffer)
	if proto != "RTP/SAVP" || len(again) != 1 || again[0].Inline != lines[0].Inline {
		t.Fatalf("re-offer to the phone: %s\n%s", proto, reoffer)
	}
	before := r.sessions["k"].streams[0].sec[0].Load()
	if _, err := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, Body: srtpSDP(phone, "RTP/SAVP", key)}); err != nil {
		t.Fatal(err)
	}
	if r.sessions["k"].streams[0].sec[0].Load() != before {
		t.Fatal("unchanged keys replaced the SRTP contexts")
	}
	// A phone offering only suites the relay lacks gets a 488.
	if _, err := r.Offer(ctx, SDP{Key: "k2", CallID: "c2", FromCaller: true, CallerSRTP: true,
		Body: []byte(strings.Replace(string(srtpSDP(phone, "RTP/SAVP")), "a=sendrecv", strings.TrimSuffix(unknown, "\r\n"), 1))}); err != ErrNoCrypto {
		t.Fatalf("unsupported suites: %v", err)
	}
}

func TestSRTPOfferToPhone(t *testing.T) {
	for _, name := range DefaultSRTPOffer {
		t.Run(name, func(t *testing.T) {
			r := relay(t)
			phone, core := newSRTPParty(t, 0x3333), newSRTPParty(t, 0x4444)
			ctx := context.Background()
			out, err := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CalleeSRTP: true, Body: plainSDP(core, "sendrecv")})
			if err != nil {
				t.Fatal(err)
			}
			secured, err := r.SecureOffer("k", false, out)
			if err != nil {
				t.Fatal(err)
			}
			proto, offered := cryptoOf(t, secured)
			if proto != "RTP/SAVP" || len(offered) != len(DefaultSRTPOffer) {
				t.Fatalf("%s with %d keys:\n%s", proto, len(offered), secured)
			}
			again, _ := r.SecureOffer("k", false, out)
			if _, o2 := cryptoOf(t, again); o2[0].Inline != offered[0].Inline {
				t.Fatal("a second fork got other keys")
			}
			var relayKey cryptoLine
			for _, c := range offered {
				if c.Key.Suite.Name == name {
					relayKey = c
				}
			}
			mine, _ := newCrypto(relayKey.Tag, relayKey.Key.Suite)
			ans, err := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: srtpSDP(phone, "RTP/SAVP", mine)})
			if err != nil {
				t.Fatal(err)
			}
			if proto, lines := cryptoOf(t, ans); proto != "RTP/AVP" || len(lines) != 0 {
				t.Fatalf("the core got %s:\n%s", proto, ans)
			}
			checkSRTPMedia(t, phone, core, target(t, secured), target(t, ans), mine.Key, relayKey.Key)
		})
	}
	// A phone answering the SRTP offer with plain RTP gets plain RTP.
	r := relay(t)
	phone, core := newSRTPParty(t, 0x5555), newSRTPParty(t, 0x6666)
	ctx := context.Background()
	out, _ := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CalleeSRTP: true, Body: plainSDP(core, "sendrecv")})
	secured, _ := r.SecureOffer("k", false, out)
	ans, err := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(phone, "sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	if r.sessions["k"].streams[0].sec[1].Load() != nil {
		t.Fatal("SRTP kept after a plain answer")
	}
	phone.write(t, target(t, secured), rtpPacket(phone.ssrc, 1, make([]byte, 160)))
	if got := core.recvRaw(time.Second); got == nil {
		t.Fatal("plain media from the phone was dropped")
	}
	_ = ans
}

func newSRTPParty(t *testing.T, ssrc uint32) *party {
	t.Helper()
	for i := 0; i < 20; i++ {
		p := newParty(t, "127.0.0.1", ssrc)
		if p.port()%2 == 0 && p.port() < 65000 {
			return p
		}
	}
	t.Fatal("no even port")
	return nil
}

// ---------------------------------------------------------------- generated audio

func alawTone(t *testing.T, freq float64, n int) []byte {
	t.Helper()
	enc, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	pcm := make([]int16, n)
	for i := range pcm {
		pcm[i] = int16(8000 * math.Sin(2*math.Pi*freq*float64(i)/8000))
	}
	b, _ := enc.Encode(pcm)
	return b
}

// level decodes an A-law packet's payload and returns its RMS.
func level(t *testing.T, p []byte) float64 {
	t.Helper()
	dec, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	defer dec.Close()
	pcm, err := dec.Decode(p[12:], nil)
	if err != nil {
		t.Fatal(err)
	}
	return rms(pcm)
}

func ssrcOf(p []byte) uint32 { return binary.BigEndian.Uint32(p[8:12]) }

func TestHoldAnnouncement(t *testing.T) {
	r := relay(t)
	r.SetAudio(func() mrf.Source { return mrf.Tones(mrf.ToneStep{Freqs: []float64{440}, Dur: 600 * time.Millisecond}) }, nil)
	a, b := newSRTPParty(t, 0xaaaa), newSRTPParty(t, 0xbbbb)
	ctx := context.Background()
	toB, _ := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CallerHold: true, Body: plainSDP(a, "sendrecv")})
	toA, _ := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(b, "sendrecv")})
	// A holds B.
	if _, err := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, Body: plainSDP(a, "sendonly")}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(b, "recvonly")}); err != nil {
		t.Fatal(err)
	}
	loud, fromA := 0, 0
	deadline := time.Now().Add(400 * time.Millisecond)
	for seq := uint16(1); time.Now().Before(deadline); seq++ {
		a.write(t, target(t, toA), rtpPacket(a.ssrc, seq, alawTone(t, 1000, 160)))
		for {
			p := b.recvRaw(5 * time.Millisecond)
			if p == nil {
				break
			}
			if ssrcOf(p) == a.ssrc {
				fromA++
			} else if level(t, p) > 1000 {
				loud++
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if loud < 10 || fromA != 0 {
		t.Fatalf("announcement packets %d, held-back packets let through %d", loud, fromA)
	}
	// After the announcement the holding party's media flows again.
	time.Sleep(400 * time.Millisecond)
	for b.recvRaw(20*time.Millisecond) != nil {
	}
	a.write(t, target(t, toA), rtpPacket(a.ssrc, 500, alawTone(t, 1000, 160)))
	if p := b.recvRaw(time.Second); p == nil || ssrcOf(p) != a.ssrc {
		t.Fatal("media did not resume after the announcement")
	}
	// Taking B off hold stops a running announcement at once.
	r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, Body: plainSDP(a, "sendonly")})
	r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(b, "recvonly")})
	time.Sleep(100 * time.Millisecond)
	r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, Body: plainSDP(a, "sendrecv")})
	r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(b, "sendrecv")})
	time.Sleep(60 * time.Millisecond)
	for b.recvRaw(20*time.Millisecond) != nil {
	}
	if p := b.recvRaw(100 * time.Millisecond); p != nil {
		t.Fatal("the announcement went on after the call was taken off hold")
	}
	_ = toB
}

func seqOf(p []byte) uint16 { return binary.BigEndian.Uint16(p[2:4]) }

func tsOf(p []byte) uint32 { return binary.BigEndian.Uint32(p[4:8]) }

// firstStream is a session's first stream (nil without the session).
func firstStream(r *Relay, key string) *stream {
	r.mu.Lock()
	sess := r.sessions[key]
	r.mu.Unlock()
	if sess == nil {
		return nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.streams[0]
}

// ringbackGen is the generator playing to the caller of a session's first
// stream (nil when none is).
func ringbackGen(r *Relay, key string) *generator {
	if st := firstStream(r, key); st != nil {
		return st.gen[0].Load()
	}
	return nil
}

// toldToStop reports whether a generator has been told to stop.
func toldToStop(g *generator) bool {
	select {
	case <-g.stop:
		return true
	default:
		return false
	}
}

// ringbackStops reports whether the audio the relay plays to the caller of
// a session's first stream stops within a few seconds: its generator's
// goroutine has then returned, so every packet it sent is at the caller's
// socket already.
func ringbackStops(r *Relay, key string) bool {
	st := firstStream(r, key)
	if st == nil {
		return false
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if st.gen[0].Load() == nil {
			return true
		}
	}
	return false
}

// fakeGenClock stands in for the clocks of the generators the relay starts
// (genAfter, genTicker): the test sees the wait and the interval each asks
// for, and ends each wait and gives each turn itself.
type fakeGenClock struct {
	waits   chan time.Duration // the wait each generator asked for
	start   chan time.Time     // ends a wait
	every   chan time.Duration // the interval each generator's ticker was asked for
	tick    chan time.Time     // a packet's turn
	stopped chan struct{}      // closed once a ticker is stopped
}

func useFakeGenClock(t *testing.T) *fakeGenClock {
	t.Helper()
	c := &fakeGenClock{waits: make(chan time.Duration, 8), start: make(chan time.Time), every: make(chan time.Duration, 8),
		tick: make(chan time.Time), stopped: make(chan struct{})}
	stop := sync.OnceFunc(func() { close(c.stopped) })
	after, ticker := genAfter, genTicker
	genAfter = func(d time.Duration) <-chan time.Time {
		select {
		case c.waits <- d:
		default:
		}
		return c.start
	}
	genTicker = func(d time.Duration) (<-chan time.Time, func()) {
		select {
		case c.every <- d:
		default:
		}
		return c.tick, stop
	}
	t.Cleanup(func() { genAfter, genTicker = after, ticker })
	return c
}

// within receives from c, failing the test when nothing comes within 5s.
func within[T any](t *testing.T, c chan T, what string) (v T) {
	t.Helper()
	select {
	case v = <-c:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: nothing within 5s", what)
	}
	return v
}

// give sends on c, failing the test when nothing takes it within 5s.
func give(t *testing.T, c chan<- time.Time, what string) {
	t.Helper()
	select {
	case c <- time.Now():
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: not taken within 5s", what)
	}
}

// TestRingbackPacedByItsClock: ringback for silent early media starts once
// its wait (ringbackWait) has ended, then plays a packet of 20ms on each
// turn of a 20ms clock: one packet a turn, in sequence, its timestamp 160
// samples on each time, the first one marked. The carrier's early media
// passes until it starts and is held back from then on, and the answer
// ends it at once: it ends with no further turn, its clock stopped. The
// test ends the wait and gives each turn itself, so none of this depends
// on the host's speed; TestRingbackForSilentEarlyMedia plays it on the
// real clocks.
func TestRingbackPacedByItsClock(t *testing.T) {
	clk := useFakeGenClock(t)
	r := relay(t)
	caller, carrier := newSRTPParty(t, 0xcccc), newSRTPParty(t, 0xdddd)
	ctx := context.Background()
	toCarrier, _ := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, EarlyRingback: true, Body: plainSDP(caller, "sendrecv")})
	r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Provisional: true, Body: plainSDP(carrier, "sendrecv")})
	to := target(t, toCarrier)
	silence := bytes.Repeat([]byte{0xD5}, 160) // A-law zero
	if d := within(t, clk.waits, "the ringback's wait"); d != ringbackWait {
		t.Fatalf("ringback waits %v, want ringbackWait (%v)", d, ringbackWait)
	}
	// While it waits, the carrier's early media reaches the caller.
	carrier.write(t, to, rtpPacket(carrier.ssrc, 1, silence))
	if p := caller.recvRaw(5 * time.Second); p == nil || ssrcOf(p) != carrier.ssrc || seqOf(p) != 1 {
		t.Fatalf("the carrier's early media while ringback waited did not reach the caller (got %x)", p)
	}
	give(t, clk.start, "the end of the ringback's wait")
	if d := within(t, clk.every, "the ringback's clock"); d != 20*time.Millisecond {
		t.Fatalf("ringback paced every %v, want 20ms", d)
	}
	const turns = 8
	var ssrc, ts uint32
	var seq uint16
	for i := range turns {
		give(t, clk.tick, "a turn of the ringback's clock")
		p := caller.recvRaw(5 * time.Second)
		switch {
		case p == nil:
			t.Fatalf("no ringback packet for turn %d of its clock", i+1)
		case ssrcOf(p) == carrier.ssrc:
			t.Fatalf("the carrier's packet %d reached the caller while ringback played", seqOf(p))
		case len(p) != 12+160 || p[1]&0x7F != 8 || level(t, p) <= 1000:
			t.Fatalf("ringback packet for turn %d: not 20ms of audible PCMA: %x", i+1, p)
		case (p[1]&0x80 != 0) != (i == 0):
			t.Fatalf("ringback packet for turn %d: marker %v", i+1, p[1]&0x80 != 0)
		case i > 0 && (ssrcOf(p) != ssrc || seqOf(p) != seq+1 || tsOf(p) != ts+160):
			t.Fatalf("ringback packet for turn %d: SSRC %x, sequence %d, timestamp %d after SSRC %x, sequence %d, timestamp %d",
				i+1, ssrcOf(p), seqOf(p), tsOf(p), ssrc, seq, ts)
		}
		ssrc, seq, ts = ssrcOf(p), seqOf(p), tsOf(p)
		if i == 0 {
			// Ringback plays: the carrier's silence is held back from now on.
			carrier.write(t, to, rtpPacket(carrier.ssrc, 2, silence))
		}
	}
	g := ringbackGen(r, "k")
	if g == nil {
		t.Fatal("no ringback playing")
	}
	r.Answered("k")
	if !toldToStop(g) {
		t.Fatal("ringback not told to stop by the time Answered returned")
	}
	if !ringbackStops(r, "k") {
		t.Fatal("ringback did not end after the answer without another turn of its clock")
	}
	select {
	case <-clk.stopped:
	default:
		t.Fatal("the ringback's clock was not stopped")
	}
	// It played one packet a turn and no more, and the carrier's silence
	// sent while it played never reached the caller: the carrier's early
	// media passes again, after everything the relay sent before.
	carrier.write(t, to, rtpPacket(carrier.ssrc, 3, alawTone(t, 950, 160)))
	for {
		p := caller.recvRaw(5 * time.Second)
		switch {
		case p == nil:
			t.Fatal("the carrier's early media after the answer did not reach the caller")
		case ssrcOf(p) != carrier.ssrc:
			t.Fatalf("a ringback packet beyond the %d turns of its clock (sequence %d)", turns, seqOf(p))
		case seqOf(p) == 2:
			t.Fatal("the carrier's silence reached the caller while ringback played")
		case seqOf(p) == 3:
			return
		}
	}
}

// TestRingbackForSilentEarlyMedia: while the callee's early media is
// silent, the relay plays ringback to the caller and holds the silence
// back; the callee's audible audio ends it, a new silent early dialog
// rings again, and the answer ends it. It runs on the real clocks. On a
// loaded host the relay's ticker and this test both fall behind, so each
// wait is bounded only, generously, for a relay that never does what is
// awaited, and the ringback's pace is judged against the test's own
// (TestRingbackPacedByItsClock checks the clocks it is given exactly).
// That the audible audio and the answer stop the ringback is judged by
// cause, not time: by the time the audio reaches the caller, and by the
// time Answered returns, the relay has told the ringback to stop. Where it
// is to have stopped, the test waits for its generator to have returned,
// so that none of its packets is still on its way.
func TestRingbackForSilentEarlyMedia(t *testing.T) {
	old := ringbackWait
	ringbackWait = 100 * time.Millisecond
	defer func() { ringbackWait = old }()
	r := relay(t)
	caller, carrier := newSRTPParty(t, 0xcccc), newSRTPParty(t, 0xdddd)
	ctx := context.Background()
	toCarrier, _ := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, EarlyRingback: true, Body: plainSDP(caller, "sendrecv")})
	toCaller, _ := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Provisional: true, Body: plainSDP(carrier, "sendrecv")})
	silence := bytes.Repeat([]byte{0xD5}, 160) // A-law zero
	// The carrier sends silence, a packet each turn of this loop (20ms or
	// more), until the caller has had 8 packets of ringback and the carrier
	// has sent 4 more packets since the first. The relay forwards the
	// silence until ringbackWait has passed (silent); once the first
	// ringback packet has reached the caller it plays ringback, so none of
	// the carrier's packets sent after that may reach the caller (leaked).
	// It plays at its own pace, a packet each 20ms: a host that holds it up
	// holds this loop up as well, so it is to keep up with the loop to
	// within a factor of 4.
	ring, silent, leaked, sentSince := 0, 0, 0, 0
	var heldFrom uint16 // the carrier's first packet sent after ringback reached the caller (0: none yet)
	seq := uint16(1)
	for end := time.Now().Add(10 * time.Second); (ring < 8 || sentSince < 4) && time.Now().Before(end); seq++ {
		if ring > 0 {
			if heldFrom == 0 {
				heldFrom = seq
			}
			sentSince++
		}
		carrier.write(t, target(t, toCarrier), rtpPacket(carrier.ssrc, seq, silence))
		for p := caller.recvRaw(5 * time.Millisecond); p != nil; p = caller.recvRaw(5 * time.Millisecond) {
			switch {
			case ssrcOf(p) != carrier.ssrc:
				if level(t, p) > 1000 {
					ring++
				}
			case heldFrom != 0 && seqOf(p) >= heldFrom:
				leaked++
			default:
				silent++
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if ring < 8 || leaked != 0 {
		t.Fatalf("ringback packets %d; the carrier's silent packets let through before ringback reached the caller %d, after %d", ring, silent, leaked)
	}
	if ring*4 < sentSince {
		t.Fatalf("ringback plays too slowly: %d packets while the carrier sent %d", ring, sentSince)
	}
	t.Logf("ringback: %d packets while the carrier sent %d", ring, sentSince)
	// The carrier's own announcement takes over: its second audible packet
	// in a row ends the ringback. The relay tells the ringback to stop
	// before it forwards that packet.
	g := ringbackGen(r, "k")
	if g == nil {
		t.Fatal("no ringback playing")
	}
	audibleFrom := seq
	for i := 0; i < 4; i++ {
		carrier.write(t, target(t, toCarrier), rtpPacket(carrier.ssrc, seq, alawTone(t, 950, 160)))
		seq++
		time.Sleep(20 * time.Millisecond)
	}
	for p := caller.recvRaw(5 * time.Second); ; p = caller.recvRaw(5 * time.Second) {
		if p == nil {
			t.Fatal("the carrier's audible early media did not reach the caller")
		}
		if ssrcOf(p) != carrier.ssrc {
			continue // ringback, sent before it was told to stop
		}
		if seqOf(p) < audibleFrom {
			t.Fatalf("the carrier's silent packet %d reached the caller after ringback had", seqOf(p))
		}
		if !toldToStop(g) {
			t.Fatal("the carrier's audible early media reached the caller before the ringback was told to stop")
		}
		break
	}
	if !ringbackStops(r, "k") {
		t.Fatal("the carrier's audible early media did not end the ringback")
	}
	for caller.recvRaw(10*time.Millisecond) != nil {
	}
	carrier.write(t, target(t, toCarrier), rtpPacket(carrier.ssrc, seq, alawTone(t, 950, 160)))
	if p := caller.recvRaw(5 * time.Second); p == nil || ssrcOf(p) != carrier.ssrc {
		t.Fatal("the carrier's audible early media did not replace the ringback")
	}
	if p := caller.recvRaw(100 * time.Millisecond); p != nil && ssrcOf(p) != carrier.ssrc {
		t.Fatal("ringback went on after the carrier's audio")
	}
	// A new silent early dialog rings again, once its early media has been
	// silent for ringbackWait, until the call is answered: by the time
	// Answered returns, the ringback has been told to stop.
	start := time.Now()
	r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Provisional: true, Body: plainSDP(carrier, "sendrecv")})
	if p := caller.recvRaw(5 * time.Second); p == nil || ssrcOf(p) == carrier.ssrc {
		t.Fatal("no ringback for the second early dialog")
	}
	if waited := time.Since(start); waited < ringbackWait {
		t.Fatalf("ringback for the second early dialog after %v, before its early media had been silent for %v", waited, ringbackWait)
	}
	if g = ringbackGen(r, "k"); g == nil {
		t.Fatal("no ringback playing for the second early dialog")
	}
	r.Answered("k")
	if !toldToStop(g) {
		t.Fatal("ringback not told to stop by the time Answered returned")
	}
	if !ringbackStops(r, "k") {
		t.Fatal("ringback after the answer: it did not stop")
	}
	for caller.recvRaw(10*time.Millisecond) != nil {
	}
	if p := caller.recvRaw(100 * time.Millisecond); p != nil {
		t.Fatal("ringback after the answer")
	}
	_ = toCaller
}
