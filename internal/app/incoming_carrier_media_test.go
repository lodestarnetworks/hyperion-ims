package app

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// An application answering before the phone must still speak through the
// trunk's public relay. Separate loopback addresses make a private SDP leak
// observable even with every component in the same test process.
func TestCarrierMediaToNativeVoicemail(t *testing.T) {
	a, newUE := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "carrier", Proto: "udp", Address: "127.0.0.4:26061"})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "carrier")
		c.SCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 47000, 47999
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: "127.0.0.4"}}
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: "127.0.0.2:5060", Listener: "carrier", Transport: "udp", AnchorMedia: true, InboundIPs: []string{"127.0.0.2/32"}}}
	})
	_, _ = newUE("001010000000002")
	svc, _ := a.T.Services(bobPhone)
	svc.Forwarding.Unconditional = "voicemail"
	if err := a.T.SaveServices(bobPhone, svc); err != nil {
		t.Fatal(err)
	}
	tr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	carrier, err := ua.New(tr, ua.Config{IMSI: "441632960000", Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort("127.0.0.4:26061")})
	if err != nil {
		t.Fatal(err)
	}
	rtp := udpOn(t, "127.0.0.2")
	carrier.MediaSDP = func(port int) []byte { return pcmaSDPAt("127.0.0.2", port, "sendrecv") }
	carrier.MediaPort = portOf(rtp)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	d, resp, err := carrier.Call(ctx, "sip:"+bobPhone+"@127.0.0.4:26061")
	if err != nil {
		t.Fatalf("carrier call: %v", err)
	}
	target := sdpTarget(t, resp.Body)
	if target.Addr().String() != "127.0.0.4" || !strings.Contains(strings.Join(resp.Values("Record-Route"), ","), ";ingress") {
		t.Fatalf("unexpected carrier media or dialog route: %v, %v", target, resp.Values("Record-Route"))
	}
	go pcmaTone(rtp, target, 710, 30)
	alaw, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	pcm, frames := receiveCodec(rtp, alaw, 8, 1500*time.Millisecond)
	audible := false
	for _, sample := range pcm {
		if sample > 1500 || sample < -1500 {
			audible = true
			break
		}
	}
	if frames < 5 || !audible {
		t.Fatalf("missing native voicemail greeting: %d frames, audible=%v", frames, audible)
	}
	res, err := carrier.Hangup(ctx, d)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("carrier hangup: %v %+v", err, res)
	}
}

// Separate addresses model the external carrier, internal IMS and the desk phone.
// Exercise both production entry points, including a trusted carrier delivering
// directly to the public accounts listener.
func TestCarrierMediaToRegisteredPhone(t *testing.T) {
	const public = "127.0.0.4"
	const border = public + ":26061"
	const registrar = public + ":28060"
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "carrier", Proto: "udp", Address: border}, config.Listener{Name: "accounts", Proto: "udp", Address: registrar})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "carrier")
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"accounts"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", MediaInterface: "external", SRTP: "off", Trusted: []string{"127.0.0.2/32"}}
		c.SCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 47000, 47999
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: public}}
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: "127.0.0.2:5060", Listener: "carrier", Transport: "udp", AnchorMedia: true, InboundIPs: []string{"127.0.0.2/32"}}}
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	endpoint := func(t *testing.T, address string, cfg ua.Config) *ua.UA {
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	phone := endpoint(t, "127.0.0.3", ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort(registrar)})
	if err := phone.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, entry string }{{"IMS trunk", border}, {"direct accounts listener", registrar}} {
		t.Run(tc.name, func(t *testing.T) {
			phoneRTP, carrierRTP := udpOn(t, "127.0.0.3"), udpOn(t, "127.0.0.2")
			offers := make(chan *sip.Message, 1)
			phone.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
				offers <- m
				return 200, pcmaSDPAt("127.0.0.3", portOf(phoneRTP), "sendrecv")
			})
			carrier := endpoint(t, "127.0.0.2", ua.Config{IMSI: "441632960000", Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(tc.entry)})
			carrier.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
			carrier.MediaPort = portOf(carrierRTP)
			dialog, reply, err := carrier.Call(ctx, "sip:"+deskNumber+"@"+tc.entry)
			if err != nil {
				t.Fatalf("carrier INVITE: %v", err)
			}
			phoneRelay := sdpTarget(t, next(t, offers, "desk phone INVITE").Body)
			carrierRelay := sdpTarget(t, reply.Body)
			if phoneRelay.Addr().String() != public || carrierRelay.Addr().String() != public {
				t.Fatalf("relay addresses at desk phone %v, carrier %v", phoneRelay, carrierRelay)
			}
			dec, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
			if err != nil {
				t.Fatal(err)
			}
			defer dec.Close()
			for _, leg := range []struct {
				from, to  *net.UDPConn
				relay     netip.AddrPort
				frequency int
			}{{carrierRTP, phoneRTP, carrierRelay, 600}, {phoneRTP, carrierRTP, phoneRelay, 1000}} {
				sendCodecTone(t, leg.from, leg.relay, dec, 8, 8000, leg.frequency, 20)
				pcm, n := receiveCodec(leg.to, dec, 8, 300*time.Millisecond)
				if n < 15 || goertzel(pcm, 8000, leg.frequency) < 0.7 {
					t.Fatalf("missing %d Hz at far end: %d decoded packets", leg.frequency, n)
				}
			}
			if bye, err := carrier.Hangup(ctx, dialog); err != nil || bye.StatusCode != 200 {
				t.Fatalf("carrier BYE: %v %+v", err, bye)
			}
		})
	}
}
