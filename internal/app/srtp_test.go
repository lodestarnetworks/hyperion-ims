package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// savpSDP is an SRTP phone's PCMA offer or answer.
func savpSDP(port int, dir string, crypto ...string) []byte {
	b := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/SAVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n", port)
	for _, c := range crypto {
		b += "a=crypto:" + c + "\r\n"
	}
	return []byte(b + "a=" + dir + "\r\n")
}

func pcmaSDPAt(ip string, port int, dir string) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\na=%s\r\n", ip, ip, port, dir))
}

var cryptoRe = regexp.MustCompile(`(?m)^a=crypto:(.+?)\r?$`)

// mediaOf is an SDP's profile, media address and crypto lines.
func mediaOf(t *testing.T, body []byte) (string, netip.AddrPort, []string) {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		t.Fatalf("bad SDP:\n%s", body)
	}
	a, _ := s.Addr(s.Media[0])
	var lines []string
	for _, m := range cryptoRe.FindAllStringSubmatch(string(body), -1) {
		lines = append(lines, m[1])
	}
	return s.Media[0].Proto, netip.AddrPortFrom(a, uint16(s.Media[0].Port)), lines
}

func udpOn(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func portOf(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }

func rtpPCMA(ssrc uint32, seq uint16, payload []byte) []byte {
	p := make([]byte, 12, 12+len(payload))
	p[0], p[1] = 0x80, 8
	binary.BigEndian.PutUint16(p[2:], seq)
	binary.BigEndian.PutUint32(p[4:], uint32(seq)*160)
	binary.BigEndian.PutUint32(p[8:], ssrc)
	return append(p, payload...)
}

func readUDP(c *net.UDPConn, wait time.Duration) []byte {
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// loudness decodes an RTP packet's A-law payload and returns its RMS.
func loudness(t *testing.T, p []byte) float64 {
	t.Helper()
	dec, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	pcm, _ := dec.Decode(p[12:], nil)
	var sum float64
	for _, v := range pcm {
		sum += float64(v) * float64(v)
	}
	return math.Sqrt(sum / float64(max(len(pcm), 1)))
}

// srtpBothWays checks media between an SRTP phone and a plain carrier
// through the relay.
func srtpBothWays(t *testing.T, phone, carrier *net.UDPConn, phoneToRelay, carrierToRelay netip.AddrPort, phoneKey, relayKey string) {
	t.Helper()
	tx, err := media.NewSRTPSession(phoneKey)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := media.NewSRTPSession(relayKey)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		payload := bytes.Repeat([]byte{byte(0x30 + i)}, 160)
		plain := rtpPCMA(0x51515151, uint16(10+i), payload)
		enc, _ := tx.ProtectRTP(nil, plain)
		_, _ = phone.WriteToUDPAddrPort(enc, phoneToRelay)
		if got := readUDP(carrier, time.Second); !bytes.Equal(got, plain) {
			t.Fatalf("packet %d: the carrier got %x", i, got)
		}
		back := rtpPCMA(0x52525252, uint16(20+i), payload)
		_, _ = carrier.WriteToUDPAddrPort(back, carrierToRelay)
		got := readUDP(phone, time.Second)
		if got == nil {
			t.Fatalf("packet %d did not reach the phone", i)
		}
		if dec, err := rx.UnprotectRTP(got); err != nil || !bytes.Equal(dec, back) {
			t.Fatalf("packet %d at the phone: %v", i, err)
		}
	}
}

// TestAccountsSRTP: a Home Voice softphone using SRTP (SDES) calls out
// through a carrier that speaks plain RTP, then receives a call offered
// SRTP; ringback covers the carrier's silent early media and the hold
// announcement reaches the party the phone holds.
func TestAccountsSRTP(t *testing.T) {
	carrier := newCarrier(t)
	carrierRTP := udpOn(t, "127.0.0.2")
	answer := func() []byte { return pcmaSDPAt("127.0.0.2", portOf(carrierRTP), "sendrecv") }
	carrier.set(answer, 0)
	dir := t.TempDir()
	holdWAV := filepath.Join(dir, "hold.wav")
	tone := make([]int16, 8000) // one second at 440 Hz
	for i := range tone {
		tone[i] = int16(9000 * math.Sin(2*math.Pi*440*float64(i)/8000))
	}
	if err := (mrf.Audio{Rate: 8000, PCM: tone}).SaveWAV(holdWAV); err != nil {
		t.Fatal(err)
	}
	a, _ := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin"}
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 47000, 47999
		cfg.Media.Builtin.HoldAudio = holdWAV
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", FromDomain: "out.carrier.example", InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	phoneRTP := udpOn(t, "127.0.0.1")
	phoneKey, _ := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	phone, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass,
		PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
	if err != nil {
		t.Fatal(err)
	}
	phone.MediaPort = portOf(phoneRTP)
	phone.MediaSDP = func(port int) []byte { return savpSDP(port, "sendrecv", phoneKey) }
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := phone.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}

	// 1. The phone calls out with SRTP; the carrier sees plain RTP. The
	// carrier's early media is silent for a second: the phone hears
	// ringback (in SRTP) until the answer.
	carrier.set(answer, 1200*time.Millisecond)
	ringing := make(chan int, 1)
	go func() {
		// Collect what reaches the phone before the answer.
		loud := 0
		for end := time.Now().Add(time.Second); time.Now().Before(end); {
			if p := readUDP(phoneRTP, 50*time.Millisecond); len(p) > 12 {
				loud++
			}
		}
		ringing <- loud
	}()
	go func() {
		// The carrier's silent early media.
		silence := bytes.Repeat([]byte{0xD5}, 160)
		for i := 0; i < 50; i++ {
			if inv := carrier.lastInvite(); inv != nil {
				if _, to, _ := mediaOf(t, inv.Body); to.IsValid() {
					_, _ = carrierRTP.WriteToUDPAddrPort(rtpPCMA(0x52525252, uint16(i), silence), to)
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	dlg, res, err := phone.Call(ctx, "sip:02079460000@"+voiceDomain)
	if err != nil {
		t.Fatalf("SRTP call out: %v %+v", err, res)
	}
	if n := <-ringing; n < 10 {
		t.Fatalf("the phone got %d packets of ringback during silent early media", n)
	}
	proto, phoneToRelay, keys := mediaOf(t, res.Body)
	if proto != "RTP/SAVP" || len(keys) != 1 || !strings.HasPrefix(keys[0], "1 AES_CM_128_HMAC_SHA1_80 inline:") {
		t.Fatalf("answer to the phone:\n%s", res.Body)
	}
	inv := carrier.lastInvite()
	cproto, carrierToRelay, ckeys := mediaOf(t, inv.Body)
	if cproto != "RTP/AVP" || len(ckeys) != 0 {
		t.Fatalf("offer to the carrier:\n%s", inv.Body)
	}
	time.Sleep(100 * time.Millisecond)
	for readUDP(phoneRTP, 20*time.Millisecond) != nil {
	}
	for readUDP(carrierRTP, 20*time.Millisecond) != nil {
	}
	srtpBothWays(t, phoneRTP, carrierRTP, phoneToRelay, carrierToRelay, phoneKey, keys[0])

	// 2. The phone holds the carrier party: the carrier hears the hold
	// announcement, not the phone.
	reinv, err := phone.Send(ctx, dlg, sip.MethodInvite, "application/sdp", savpSDP(portOf(phoneRTP), "sendonly", phoneKey))
	if err != nil || reinv.StatusCode != 200 {
		t.Fatalf("hold re-INVITE: %v %+v", err, reinv)
	}
	loud := 0
	for end := time.Now().Add(600 * time.Millisecond); time.Now().Before(end); {
		if p := readUDP(carrierRTP, 50*time.Millisecond); len(p) > 12 && loudness(t, p) > 1000 {
			loud++
		}
	}
	if loud < 10 {
		t.Fatalf("the held carrier party got %d announcement packets", loud)
	}
	if _, err := phone.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	bs := a.A.Bindings(deskNumber)
	if len(bs) != 1 || !bs[0].SRTP {
		t.Fatalf("the phone's SRTP use was not remembered: %+v", bs)
	}

	// 3. The carrier calls the phone: the phone is offered SRTP, the
	// carrier gets a plain answer.
	carrier.set(answer, 0)
	offered := make(chan *sip.Message, 1)
	answerKey, _ := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
	phone.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		offered <- inv
		return 200, savpSDP(portOf(phoneRTP), "sendrecv", answerKey)
	})
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + deskNumber + "@127.0.0.1:26060"}
	in.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:441632960000@out.carrier.example>;tag=sw2"},
		{Name: sip.HdrTo, Value: "<sip:" + deskNumber + "@lodestar.example>"}, {Name: sip.HdrCallID, Value: "inbound-srtp@carrier"},
		{Name: sip.HdrCSeq, Value: "1 INVITE"}, {Name: sip.HdrContact, Value: "<sip:carrier@" + carrier.tr.Local().String() + ">"}}
	in.SetBody("application/sdp", pcmaSDPAt("127.0.0.2", portOf(carrierRTP), "sendrecv"))
	resp, err := carrier.tr.Do(ctx, in, netip.MustParseAddrPort("127.0.0.1:26060"), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("carrier call to the phone: %v %+v", err, resp)
	}
	got := <-offered
	oproto, relayForPhone, okeys := mediaOf(t, got.Body)
	if oproto != "RTP/SAVP" || len(okeys) < 2 || !strings.HasPrefix(okeys[0], "1 AES_CM_128_HMAC_SHA1_80 inline:") {
		t.Fatalf("offer to the phone:\n%s", got.Body)
	}
	aproto, relayForCarrier, akeys := mediaOf(t, resp.Body)
	if aproto != "RTP/AVP" || len(akeys) != 0 {
		t.Fatalf("answer to the carrier:\n%s", resp.Body)
	}
	for readUDP(phoneRTP, 20*time.Millisecond) != nil {
	}
	srtpBothWays(t, phoneRTP, carrierRTP, relayForPhone, relayForCarrier, answerKey, okeys[0])
}
