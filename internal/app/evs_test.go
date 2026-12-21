//go:build cgo && linux

package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// fakeEVSPlugin builds the codec package's test stand-in plug-in (not
// EVS: decimated mu-law in EVS-sized frames).
func fakeEVSPlugin(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		if cc, err = exec.LookPath("gcc"); err != nil {
			t.Skip("no C compiler to build the test plug-in")
		}
	}
	out := filepath.Join(t.TempDir(), "libfake-evs.so")
	if b, err := exec.Command(cc, "-shared", "-fPIC", "-O2", "-I../media/codec", "-o", out, "../media/codec/testdata/fake_evs.c").CombinedOutput(); err != nil {
		t.Fatalf("building the test plug-in: %v\n%s", err, b)
	}
	return out
}

// TestTranscodingTrunkEVSPlugin: with an EVS plug-in, a phone offering only
// EVS is answered in EVS Primary (no evs-mode-switch). The relay converts
// both SWB and FB phone audio to and from a narrowband PCMA carrier.
func TestTranscodingTrunkEVSPlugin(t *testing.T) {
	t.Run("SWB compact", func(t *testing.T) { testTrunkEVS(t, "br=24.4;bw=nb-swb;max-red=0", 61) })
	t.Run("FB header-full", func(t *testing.T) { testTrunkEVS(t, "br=64;bw=nb-fb;hf-only=1;cmr=-1", 161) })
}
func testTrunkEVS(t *testing.T, fmtp string, expectedBytes int) {
	plugin := os.Getenv("HYPERION_EVS_TEST_PLUGIN")
	if plugin == "" {
		plugin = fakeEVSPlugin(t)
	}
	t.Cleanup(func() { codec.UnregisterPlugin("EVS") })
	hss := &fakeHSS{}
	hss.start(t)
	carrierSIP, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(carrierSIP.Close)
	carrierRTP, phoneRTP := rtpSocket(t), rtpSocket(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Media, cfg.SCSCF.Media = "builtin", "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 34000, 34999
		cfg.Media.Builtin.CodecPlugins = []string{plugin}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrierSIP.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", AnchorMedia: true, Transcode: true, Codecs: []string{"PCMA"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	if !codec.EVSFull() {
		t.Fatalf("the plug-in is not in use: %v", codec.Missing())
	}
	var mu sync.Mutex
	var carrierOffer []byte
	carrierSIP.SetHandler(func(m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			mu.Lock()
			carrierOffer = m.Body
			mu.Unlock()
			port := carrierRTP.LocalAddr().(*net.UDPAddr).Port
			resp := sip.NewResponse(m, 200, "OK", "carrier1")
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:carrier@" + carrierSIP.Local().String() + ">"})
			resp.SetBody("application/sdp", []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
				"m=audio %d RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\n", port)))
			_ = carrierSIP.Send(resp, m.Recv.Src)
		case sip.MethodAck:
		default:
			carrierSIP.Respond(m, 200, "OK", "")
		}
	})
	phone := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := phone.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	phone.MediaPort = phoneRTP.LocalAddr().(*net.UDPAddr).Port
	phone.MediaSDP = func(port int) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 110 100\r\n"+
			"a=rtpmap:110 EVS/16000\r\na=fmtp:110 %s\r\na=rtpmap:100 telephone-event/16000\r\na=ptime:20\r\n", port, fmtp))
	}
	dlg, res, err := phone.Call(ctx, "tel:+441234567890")
	if err != nil {
		t.Fatalf("call to the carrier: %v %+v", err, res)
	}
	mu.Lock()
	offer := carrierOffer
	mu.Unlock()
	answer := string(res.Body)
	if !strings.Contains(answer, "EVS/16000") || !strings.Contains(answer, fmtp) || strings.Contains(answer, "evs-mode-switch") {
		t.Fatalf("the phone must be answered in EVS Primary:\n%s", answer)
	}
	transcoding := ""
	for _, s := range a.relay.Load().Sessions() {
		if s.Transcoding != "" {
			transcoding = s.Transcoding
		}
	}
	if transcoding != "EVS ↔ PCMA" {
		t.Fatalf("the trunk leg must transcode, sessions: %+v", a.relay.Load().Sessions())
	}
	enc, _ := codec.New(codec.Format{Name: "EVS", ClockRate: 16000, Fmtp: fmtp})
	pcma, _ := codec.New(codec.Format{Name: "PCMA"})
	defer enc.Close()
	defer pcma.Close()
	// Phone to carrier: EVS Primary in, PCMA out.
	sendCodecTone(t, phoneRTP, sdpTarget(t, res.Body), enc, 110, 16000, 1000, 25)
	pcm, n := receiveCodec(carrierRTP, pcma, 8, 400*time.Millisecond)
	if n < 20 || goertzel(pcm[len(pcm)/3:], 8000, 1000) < 0.7 {
		t.Fatalf("the carrier must hear the phone: %d PCMA packets, 1 kHz share %.2f", n, goertzel(pcm, 8000, 1000))
	}
	// Carrier to phone: PCMA in, the negotiated EVS Primary layout out.
	sendCodecTone(t, carrierRTP, sdpTarget(t, offer), pcma, 8, 8000, 600, 25)
	dec, _ := codec.New(codec.Format{Name: "EVS", ClockRate: 16000, Fmtp: fmtp})
	defer dec.Close()
	sizes := map[int]int{}
	pcm = nil
	buf := make([]byte, 2048)
	for {
		_ = phoneRTP.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		m, _, err := phoneRTP.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		if m > 12 && buf[1]&0x7F == 110 {
			sizes[m-12]++
			pcm, _ = dec.Decode(buf[12:m], pcm)
		}
	}
	if sizes[expectedBytes] < 20 || len(sizes) != 1 {
		t.Fatalf("want %d-byte EVS payloads at the phone; saw %v", expectedBytes, sizes)
	}
	if goertzel(pcm[len(pcm)/3:], dec.SampleRate(), 600) < 0.7 {
		t.Fatalf("the phone must hear the carrier: 600 Hz share %.2f", goertzel(pcm, dec.SampleRate(), 600))
	}
	if bye, err := phone.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// TestEVSPassThrough: between two EVS phones the relay leaves EVS alone,
// even when it could transcode: the answer keeps the callee's parameters
// and every payload arrives byte for byte, up to 128 kbit/s.
func TestEVSPassThrough(t *testing.T) {
	plugin := fakeEVSPlugin(t)
	t.Cleanup(func() { codec.UnregisterPlugin("EVS") })
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Media = "builtin"
		cfg.PCSCF.Transcode = true
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 35000, 35999
		cfg.Media.Builtin.CodecPlugins = []string{plugin}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	sdpFor := func(port int, fmtp string, amrwb bool) []byte {
		pts, extra := "110 100", ""
		if amrwb {
			pts, extra = "110 104 100", "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 mode-change-capability=2;max-red=0\r\n"
		}
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP %s\r\n"+
			"a=rtpmap:110 EVS/16000\r\na=fmtp:110 %s\r\n%sa=rtpmap:100 telephone-event/16000\r\na=ptime:20\r\n", port, pts, fmtp, extra))
	}
	aliceRTP, bobRTP := rtpSocket(t), rtpSocket(t)
	alice.MediaPort = aliceRTP.LocalAddr().(*net.UDPAddr).Port
	alice.MediaSDP = func(port int) []byte { return sdpFor(port, "br=5.9-128;bw=nb-fb;max-red=0", true) }
	const bobFmtp = "br=5.9-128;bw=nb-fb;max-red=0;ch-aw-recv=-1"
	offers := make(chan []byte, 2)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		offers <- inv.Body
		return 200, sdpFor(bobRTP.LocalAddr().(*net.UDPAddr).Port, bobFmtp, false)
	})
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	offer := <-offers
	if !strings.Contains(string(offer), "a=fmtp:110 br=5.9-128;bw=nb-fb;max-red=0") {
		t.Fatalf("the callee must get the caller's EVS offer:\n%s", offer)
	}
	if !strings.Contains(string(res.Body), "a=fmtp:110 "+bobFmtp) || strings.Contains(string(res.Body), "evs-mode-switch") {
		t.Fatalf("the caller must get the callee's EVS answer unchanged:\n%s", res.Body)
	}
	for _, s := range a.relay.Load().Sessions() {
		if s.Transcoding != "" {
			t.Fatalf("EVS between EVS phones must not be transcoded: %+v", s)
		}
	}
	toBob, toAlice := sdpTarget(t, res.Body), sdpTarget(t, offer)
	buf := make([]byte, 2048)
	for i, size := range []int{61, 320, 33, 6} { // 24.4, 128, 13.2 kbit/s and a SID
		for _, dir := range []struct {
			from, to *net.UDPConn
			dst      netip.AddrPort
		}{{aliceRTP, bobRTP, toBob}, {bobRTP, aliceRTP, toAlice}} {
			payload := bytes.Repeat([]byte{byte(0x11 * (i + 1))}, size)
			p := make([]byte, 12+size)
			p[0], p[1] = 0x80, 110
			binary.BigEndian.PutUint16(p[2:], uint16(i))
			binary.BigEndian.PutUint32(p[8:], 0xE5)
			copy(p[12:], payload)
			if _, err := dir.from.WriteToUDPAddrPort(p, dir.dst); err != nil {
				t.Fatal(err)
			}
			_ = dir.to.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := dir.to.ReadFromUDPAddrPort(buf)
			if err != nil || n != 12+size || !bytes.Equal(buf[12:n], payload) || buf[1]&0x7F != 110 {
				t.Fatalf("%d-byte EVS payload towards %s was not passed through: %v (%d bytes)", size, dir.dst, err, n)
			}
		}
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}
