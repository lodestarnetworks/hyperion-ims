package app

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func init() {
	if d := os.Getenv("HYPERION_CODEC_DIR"); d != "" {
		codec.SetLibraryDirs(strings.Split(d, ":"))
	}
}

func goertzel(s []int16, rate, hz int) float64 {
	k := 2 * math.Cos(2*math.Pi*float64(hz)/float64(rate))
	var s1, s2, total float64
	for _, v := range s {
		x := float64(v)
		s0 := x + k*s1 - s2
		s2, s1 = s1, s0
		total += x * x
	}
	if total == 0 {
		return 0
	}
	return 2 * (s1*s1 + s2*s2 - k*s1*s2) / (float64(len(s)) * total)
}

// sendCodecTone sends 20 ms packets of a tone in one codec.
func sendCodecTone(t *testing.T, conn *net.UDPConn, to netip.AddrPort, c codec.Codec, pt uint8, clock, hz, packets int) {
	t.Helper()
	rate := c.SampleRate()
	per := rate / 50
	for i := 0; i < packets; i++ {
		pcm := make([]int16, per)
		for j := range pcm {
			pcm[j] = int16(8000 * math.Sin(2*math.Pi*float64(hz)*float64(i*per+j)/float64(rate)))
		}
		payload, err := c.Encode(pcm)
		if err != nil {
			t.Fatal(err)
		}
		p := make([]byte, 12+len(payload))
		p[0], p[1] = 0x80, pt
		binary.BigEndian.PutUint16(p[2:], uint16(i))
		binary.BigEndian.PutUint32(p[4:], uint32(i*per*clock/rate))
		binary.BigEndian.PutUint32(p[8:], 0x5EED)
		copy(p[12:], payload)
		if _, err := conn.WriteToUDPAddrPort(p, to); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// receiveCodec decodes what arrives in one payload type.
func receiveCodec(conn *net.UDPConn, c codec.Codec, pt uint8, wait time.Duration) ([]int16, int) {
	var pcm []int16
	n := 0
	buf := make([]byte, 2048)
	deadline := time.Now().Add(wait)
	for {
		_ = conn.SetReadDeadline(deadline)
		m, _, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return pcm, n
		}
		if m > 12 && buf[1]&0x7F == pt {
			n++
			pcm, _ = c.Decode(buf[12:m], pcm)
		}
	}
}

// TestTranscodingTrunk: a VoLTE phone that only offers AMR-WB calls a
// carrier that only takes PCMA. The S-CSCF's trunk offers the carrier
// PCMA, answers the phone in AMR-WB, and the relay translates the audio
// both ways.
func TestTranscodingTrunk(t *testing.T) {
	transcodingTrunk(t, "AMR-WB", 104, "mode-change-capability=2;max-red=0", "mode-change-capability=2;max-red=0")
}

// TestTranscodingTrunkEVS: the same with a phone that offers only EVS.
// The phone is answered in EVS with evs-mode-switch=1, so it sends and
// receives AMR-WB IO frames, which the relay turns into PCMA and back.
func TestTranscodingTrunkEVS(t *testing.T) {
	transcodingTrunk(t, "EVS", 110, "br=5.9-24.4;bw=nb-swb", "evs-mode-switch=1")
}

func transcodingTrunk(t *testing.T, name string, pt uint8, fmtp, wantFmtp string) {
	if _, ok := codec.Lookup(name); !ok {
		t.Skipf("%s codec libraries not available: %s", name, codec.Missing()[name])
	}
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
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrierSIP.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", AnchorMedia: true, Transcode: true, Codecs: []string{"PCMA"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	// The carrier answers with PCMA only.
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
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP %d 100\r\n"+
			"a=rtpmap:%d %s/16000\r\na=fmtp:%d %s\r\na=rtpmap:100 telephone-event/16000\r\na=ptime:20\r\n", port, pt, pt, name, pt, fmtp))
	}
	dlg, res, err := phone.Call(ctx, "tel:+441234567890")
	if err != nil {
		t.Fatalf("call to the carrier: %v %+v", err, res)
	}
	mu.Lock()
	offer := carrierOffer
	mu.Unlock()
	if strings.Contains(string(offer), "AMR") || strings.Contains(string(offer), "EVS") || !strings.Contains(string(offer), "PCMA/8000") {
		t.Fatalf("the carrier must be offered PCMA only:\n%s", offer)
	}
	if !strings.Contains(string(res.Body), name+"/16000") || strings.Contains(string(res.Body), "PCMA") || !strings.Contains(string(res.Body), wantFmtp) {
		t.Fatalf("the phone must be answered in %s (%s):\n%s", name, wantFmtp, res.Body)
	}
	transcoding := ""
	for _, s := range a.relay.Load().Sessions() {
		if s.Transcoding != "" {
			transcoding = s.Transcoding
		}
	}
	if transcoding != name+" ↔ PCMA" {
		t.Fatalf("the trunk leg must transcode, sessions: %+v", a.relay.Load().Sessions())
	}
	amrwb, _ := codec.New(codec.Format{Name: name, Fmtp: wantFmtp})
	pcma, _ := codec.New(codec.Format{Name: "PCMA"})
	defer amrwb.Close()
	defer pcma.Close()
	// Phone to carrier: AMR-WB (or EVS) in, PCMA out.
	sendCodecTone(t, phoneRTP, sdpTarget(t, res.Body), amrwb, pt, 16000, 1000, 25)
	pcm, n := receiveCodec(carrierRTP, pcma, 8, 400*time.Millisecond)
	if n < 20 || goertzel(pcm[len(pcm)/3:], 8000, 1000) < 0.8 {
		t.Fatalf("the carrier must hear the phone: %d PCMA packets, 1 kHz share %.2f", n, goertzel(pcm, 8000, 1000))
	}
	// Carrier to phone: PCMA in, AMR-WB out.
	amrwbDec, _ := codec.New(codec.Format{Name: name, Fmtp: wantFmtp})
	defer amrwbDec.Close()
	sendCodecTone(t, carrierRTP, sdpTarget(t, offer), pcma, 8, 8000, 600, 25)
	pcm, n = receiveCodec(phoneRTP, amrwbDec, pt, 400*time.Millisecond)
	if n < 20 || goertzel(pcm[len(pcm)/3:], 16000, 600) < 0.8 {
		t.Fatalf("the phone must hear the carrier: %d AMR-WB packets, 600 Hz share %.2f", n, goertzel(pcm, 16000, 600))
	}
	if bye, err := phone.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
	time.Sleep(200 * time.Millisecond)
	for _, c := range a.Calls.Recent(10, "") {
		if c.CallID == dlg.CallID && c.Function == "scscf" && (c.MediaStats == nil || c.MediaStats.FromCaller.Packets < 20 || c.MediaStats.FromCallee.Packets < 20) {
			t.Errorf("trunk leg record: %+v", c.MediaStats)
		}
	}
}
