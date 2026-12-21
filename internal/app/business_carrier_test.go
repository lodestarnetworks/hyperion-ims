package app

import (
	"context"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A carrier calls a business number. The incoming Lua service answers before
// originating another call to the desk, so audio crosses two relay sessions and
// two distinct TAS endpoints. Confirm the actual waveforms at both subscribers.
func TestBusinessCarrierBridgeAudio(t *testing.T) {
	needLua(t)
	const public = "127.0.0.4"
	const border = public + ":26061"
	const registrar = public + ":28060"
	script := filepath.Join(t.TempDir(), "business.lua")
	err := os.WriteFile(script, []byte(`
session:answer()
session:streamFile('tone_stream://%(100,0,440)')
session:setVariable('call_timeout', '4')
session:setVariable('hangup_after_bridge', 'true')
session:execute('bridge', 'sofia/internal/' .. session:getVariable('destination_number') .. '@example.invalid;transport=udp')
`), 0600)
	if err != nil {
		t.Fatal(err)
	}

	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners,
			config.Listener{Name: "carrier", Proto: "udp", Address: border},
			config.Listener{Name: "desk", Proto: "udp", Address: registrar})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "carrier")
		c.SCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 47000, 47999
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: public}}
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Test carrier", Enabled: true, AnchorMedia: true, Transcode: true,
			Codecs: []string{"PCMA", "PCMU", "G722"}, Address: "127.0.0.2:5060", Transport: "udp", Listener: "carrier", InboundIPs: []string{"127.0.0.2/32"}}}
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"desk"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", MediaInterface: "external", SRTP: "always"}
		c.TAS.Numbers = []config.ServiceNumber{{Number: deskNumber, Incoming: true, App: "script", Command: []string{os.Args[0], "hx-lua", script}}}
		c.TAS.Media.Codecs = []string{"AMR", "G722", "PCMA"}
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	endpoint := func(address string, cfg ua.Config) *ua.UA {
		t.Helper()
		tr, err := ua.Listen(address + ":0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	desk := endpoint("127.0.0.3", ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort(registrar)})
	if err := desk.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	carrier := endpoint("127.0.0.2", ua.Config{IMSI: "441632960000", Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(border)})
	carrierRTP, deskRTP := udpOn(t, "127.0.0.2"), udpOn(t, "127.0.0.3")
	carrier.MediaPort = portOf(carrierRTP)
	carrier.MediaSDP = func(port int) []byte {
		return []byte(strings.Replace(string(pcmaSDPAt("127.0.0.2", port, "sendrecv")), "RTP/AVP 8 101\r\n", "RTP/AVP 96 8 101\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 octet-align=1\r\n", 1))
	}
	deskKey, err := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
	if err != nil {
		t.Fatal(err)
	}
	offer := make(chan *sip.Message, 1)
	dialog := make(chan *ua.Dialog, 1)
	desk.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
		offer <- m
		dialog <- d
		body := strings.NewReplacer("127.0.0.1", "127.0.0.3", "SAVP 8 101", "SAVP 9 101", "8 PCMA/8000", "9 G722/8000").Replace(string(savpSDP(portOf(deskRTP), "sendrecv", deskKey)))
		return 200, []byte(body)
	})
	call, res, err := carrier.Call(ctx, "sip:"+deskNumber+"@"+border)
	if err != nil {
		t.Fatalf("carrier call: %v", err)
	}
	carrierSDP, err := sdp.Parse(res.Body)
	if err != nil || len(carrierSDP.Media) != 1 {
		t.Fatalf("carrier SDP: %v", err)
	}
	formats := carrierSDP.Media[0].Formats
	if len(formats) == 0 || formats[0] != "8" || strings.Contains(" "+strings.Join(formats, " ")+" ", " 96 ") {
		t.Fatalf("carrier answer formats %v, want PCMA and optional DTMF", formats)
	}
	phoneOffer := next(t, offer, "business script to desk INVITE")
	profile, deskRelay, keys := mediaOf(t, phoneOffer.Body)
	carrierRelay := sdpTarget(t, res.Body)
	if profile != "RTP/SAVP" || len(keys) == 0 || deskRelay.Addr().String() != public || carrierRelay.Addr().String() != public {
		t.Fatalf("unexpected relay profile %s, desk %v, carrier %v", profile, deskRelay, carrierRelay)
	}
	deskDialog := <-dialog
	phoneSender, err := media.NewSRTPSession(deskKey)
	if err != nil {
		t.Fatal(err)
	}
	phoneReceiver, err := media.NewSRTPSession(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	alaw, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer alaw.Close()
	g722, err := codec.New(codec.Format{Name: "G722", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer g722.Close()

	// RTP timestamps use 8 kHz for both formats; G.722's PCM uses 16 kHz.
	tonePacket := func(c codec.Codec, pt byte, freq int, seq uint16) []byte {
		t.Helper()
		rate := c.SampleRate()
		pcm := make([]int16, rate/50)
		for i := range pcm {
			pcm[i] = int16(9000 * math.Sin(2*math.Pi*float64(freq)*float64((int(seq)*len(pcm))+i)/float64(rate)))
		}
		payload, err := c.Encode(pcm)
		if err != nil {
			t.Fatal(err)
		}
		p := rtpPCMA(uint32(0xab00)+uint32(pt), seq, payload)
		p[1] = pt
		return p
	}
	for seq := uint16(1); seq <= 60; seq++ {
		deskPkt, err := phoneSender.ProtectRTP(nil, tonePacket(g722, 9, 1000, seq))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = deskRTP.WriteToUDPAddrPort(deskPkt, deskRelay); err != nil {
			t.Fatal(err)
		}
		if _, err = carrierRTP.WriteToUDPAddrPort(tonePacket(alaw, 8, 600, seq), carrierRelay); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	checkTone := func(conn *net.UDPConn, c codec.Codec, pt byte, freq int, unprotect *media.SRTPSession) {
		t.Helper()
		total, good := 0, 0
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			p := readUDP(conn, 30*time.Millisecond)
			if p == nil {
				break
			}
			if unprotect != nil {
				p, err = unprotect.UnprotectRTP(p)
				if err != nil {
					t.Fatalf("desk SRTP authentication: %v", err)
				}
			}
			if len(p) < 12 || p[1]&0x7f != pt {
				continue
			}
			pcm, err := c.Decode(p[12:], nil)
			if err != nil {
				t.Fatal(err)
			}
			total++
			if goertzel(pcm, c.SampleRate(), freq) > 0.55 {
				good++
			}
			if good >= 8 {
				return
			}
		}
		t.Fatalf("missing %d Hz across TAS: %d matching frames of %d", freq, good, total)
	}
	checkTone(carrierRTP, alaw, 8, 1000, nil)
	checkTone(deskRTP, g722, 9, 600, phoneReceiver)
	bye, err := carrier.Hangup(ctx, call)
	if err != nil || bye.StatusCode != 200 {
		t.Fatalf("carrier BYE: %v (%v)", err, bye)
	}
	waitEnded(t, "business desk BYE", deskDialog.Ended, 3*time.Second)
	deadline := time.Now().Add(time.Second)
	for {
		live, _ := a.Calls.Count()
		relays := len(a.relay.Load().Sessions())
		if live == 0 && relays == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d live calls and %d relay sessions remain", live, relays)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
