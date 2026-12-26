package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// sdpStreams is an offer of n audio streams at ip.
func sdpStreams(ip string, n int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n", ip, ip)
	for i := range n {
		fmt.Fprintf(&b, "m=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n", 4000+2*i)
	}
	return []byte(b.String())
}

// callLegs lists the legs, live or ended, that a call reached.
func callLegs(a *App, callID string) []string {
	var out []string
	for _, c := range append(a.Calls.Live(), a.Calls.Recent(100, "")...) {
		if c.CallID == callID {
			out = append(out, c.Function+"/"+c.Leg)
		}
	}
	return out
}

// TestHomeVoicePhoneBehindNAT: a Home Voice phone behind a home router
// writes its private address in its SDP (192.168.1.20:4000), while its SIP
// and its RTP come from the router's address (127.0.0.3 here), from other
// ports. Under the default media policy (learn: sdp), its calls out
// through the carrier and the carrier's calls to it have audio both ways,
// and a third host (127.0.0.5) that sends to the phone's relay port before
// the phone does is neither relayed nor learnt. An offer of more streams
// than the relay carries is refused, not passed on unanchored.
func TestHomeVoicePhoneBehindNAT(t *testing.T) {
	const public = "127.0.0.4"
	const border = public + ":26061"
	const registrar = public + ":28060"
	carrier := newCarrier(t)
	carrierRTP, phoneRTP, stranger := udpOn(t, "127.0.0.2"), udpOn(t, "127.0.0.3"), udpOn(t, "127.0.0.5")
	carrier.set(func() []byte { return pcmaSDPAt("127.0.0.2", portOf(carrierRTP), "sendrecv") }, 0)
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "carrier", Proto: "udp", Address: border}, config.Listener{Name: "accounts", Proto: "udp", Address: registrar})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "carrier")
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"accounts"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", MediaInterface: "external", SRTP: "off"}
		c.SCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 47000, 47999
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: public}}
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Listener: "carrier", Transport: "udp",
			AnchorMedia: true, DialFormat: "e164", CLIFormat: "e164", FromDomain: "out.carrier.example", InboundIPs: []string{"127.0.0.2/32"}}}
		c.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	if l := a.Env.Cfg().Media.Policy.Learn; l != "" && l != media.LearnSDP {
		t.Fatalf("the test runs with media.policy.learn %q, not the default", l)
	}
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	tr, err := ua.Listen("127.0.0.3:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	phone, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort(registrar)})
	if err != nil {
		t.Fatal(err)
	}
	// Behind the router, the phone knows only its private address. Its
	// answers to re-INVITEs give its latest SDP.
	natted := pcmaSDPAt("192.168.1.20", 4000, "sendrecv")
	var current atomic.Pointer[[]byte]
	current.Store(&natted)
	phone.MediaSDP = func(int) []byte { return *current.Load() }
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := phone.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	dec, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	silent := func(t *testing.T, c *net.UDPConn, what string) {
		t.Helper()
		if _, n := receiveCodec(c, dec, 8, 300*time.Millisecond); n > 0 {
			t.Fatalf("%s: %d packets", what, n)
		}
	}
	// talk checks the call's media with the phone sending to phoneRelay
	// and the carrier to carrierRelay.
	talk := func(t *testing.T, phoneRelay, carrierRelay netip.AddrPort) {
		t.Helper()
		if phoneRelay.Addr().String() != public || carrierRelay.Addr().String() != public {
			t.Fatalf("relay addresses at the phone %v, at the carrier %v", phoneRelay, carrierRelay)
		}
		sendCodecTone(t, stranger, phoneRelay, dec, 8, 8000, 1700, 10)
		silent(t, carrierRTP, "a third host was relayed before the phone spoke")
		// The phone speaks first: until it does, the relay knows only its
		// private address to send to.
		for _, leg := range []struct {
			from, to  *net.UDPConn
			relay     netip.AddrPort
			frequency int
		}{{phoneRTP, carrierRTP, phoneRelay, 1000}, {carrierRTP, phoneRTP, carrierRelay, 600}} {
			sendCodecTone(t, leg.from, leg.relay, dec, 8, 8000, leg.frequency, 20)
			pcm, n := receiveCodec(leg.to, dec, 8, 300*time.Millisecond)
			if n < 15 || goertzel(pcm, 8000, leg.frequency) < 0.7 {
				t.Fatalf("missing %d Hz at the far end: %d decoded packets", leg.frequency, n)
			}
		}
		sendCodecTone(t, stranger, phoneRelay, dec, 8, 8000, 1700, 10)
		silent(t, carrierRTP, "a third host was relayed once the phone was learnt")
		silent(t, stranger, "the third host received the call's media")
	}

	t.Run("phone calls out", func(t *testing.T) {
		dlg, res, err := phone.Call(ctx, "sip:02079460000@"+voiceDomain)
		if err != nil {
			t.Fatalf("call out: %v %+v", err, res)
		}
		inv := carrier.lastInvite()
		if inv == nil {
			t.Fatal("the carrier got no INVITE")
		}
		talk(t, sdpTarget(t, res.Body), sdpTarget(t, inv.Body))
		if bye, err := phone.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("phone BYE: %v %+v", err, bye)
		}
	})

	t.Run("carrier calls the phone", func(t *testing.T) {
		offers := make(chan *sip.Message, 1)
		phone.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
			offers <- m
			return 200, natted
		})
		ctr, err := ua.Listen("127.0.0.2:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ctr.Close)
		caller, err := ua.New(ctr, ua.Config{IMSI: "441632960000", Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(border)})
		if err != nil {
			t.Fatal(err)
		}
		caller.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
		caller.MediaPort = portOf(carrierRTP)
		dlg, res, err := caller.Call(ctx, "sip:"+deskNumber+"@"+border)
		if err != nil {
			t.Fatalf("carrier INVITE: %v %+v", err, res)
		}
		talk(t, sdpTarget(t, next(t, offers, "the phone's INVITE").Body), sdpTarget(t, res.Body))
		if bye, err := caller.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("carrier BYE: %v %+v", err, bye)
		}
	})

	// Mid-call offers keep the phone's audio. The relay keeps what it learnt
	// while the phone's SDP and signalling address stay the same, so after a
	// session refresh the carrier may speak first and the phone hears it; a
	// re-offer that lost the phone's signalling address would send its audio
	// to 192.168.1.20 for the rest of the call. When the phone moves to a new
	// private port (a new mapping on its router), the relay learns it again
	// from its packets, and never from a third host that sends first.
	hears := func(t *testing.T, from, to *net.UDPConn, relay netip.AddrPort, hz int, what string) {
		t.Helper()
		sendCodecTone(t, from, relay, dec, 8, 8000, hz, 20)
		pcm, n := receiveCodec(to, dec, 8, 300*time.Millisecond)
		if n < 15 || goertzel(pcm, 8000, hz) < 0.7 {
			t.Fatalf("%s: missing %d Hz at the far end: %d decoded packets", what, hz, n)
		}
	}
	// move has the phone re-offer from a new private port, behind a new
	// mapping (newRTP), and checks the relay learns it from the phone only.
	move := func(t *testing.T, phoneDialog *ua.Dialog, oldRTP *net.UDPConn, carrierRelay func() netip.AddrPort) (*net.UDPConn, netip.AddrPort) {
		t.Helper()
		moved := pcmaSDPAt("192.168.1.20", 4002, "sendrecv")
		current.Store(&moved)
		re, err := phone.Send(ctx, phoneDialog, sip.MethodInvite, "application/sdp", moved)
		if err != nil || re.StatusCode != 200 {
			t.Fatalf("the phone's re-INVITE from a new port: %v %+v", err, re)
		}
		phoneRelay := sdpTarget(t, re.Body)
		newRTP := udpOn(t, "127.0.0.3")
		sendCodecTone(t, stranger, phoneRelay, dec, 8, 8000, 1700, 10)
		silent(t, carrierRTP, "a third host was relayed after the phone moved")
		hears(t, newRTP, carrierRTP, phoneRelay, 1000, "after the move, phone to carrier")
		hears(t, carrierRTP, newRTP, carrierRelay(), 600, "after the move, carrier to phone")
		silent(t, oldRTP, "the phone's old mapping still got the call's media")
		silent(t, stranger, "the third host received the call's media")
		return newRTP, phoneRelay
	}

	t.Run("mid-call offers, carrier calls the phone", func(t *testing.T) {
		defer current.Store(&natted)
		offers, reoffers, carrierReoffers := make(chan *sip.Message, 1), make(chan *sip.Message, 4), make(chan *sip.Message, 4)
		phone.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
			offers <- m
			return 200, *current.Load()
		})
		phone.SetOnReinvite(func(m *sip.Message) { reoffers <- m })
		defer phone.SetOnReinvite(nil)
		ctr, err := ua.Listen("127.0.0.2:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ctr.Close)
		caller, err := ua.New(ctr, ua.Config{IMSI: "441632960000", Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(border)})
		if err != nil {
			t.Fatal(err)
		}
		caller.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
		caller.MediaPort = portOf(carrierRTP)
		caller.SetOnReinvite(func(m *sip.Message) { carrierReoffers <- m })
		dlg, res, err := caller.Call(ctx, "sip:"+deskNumber+"@"+border)
		if err != nil {
			t.Fatalf("carrier INVITE: %v %+v", err, res)
		}
		inv := next(t, offers, "the phone's INVITE")
		phoneRelay, carrierRelay := sdpTarget(t, inv.Body), sdpTarget(t, res.Body)
		talk(t, phoneRelay, carrierRelay)
		phoneDialog := phone.Dialog(inv.CallID())
		if phoneDialog == nil {
			t.Fatal("the phone has no dialog")
		}
		rtp := phoneRTP
		refresh := func(what string) {
			t.Helper()
			re, err := caller.Send(ctx, dlg, sip.MethodInvite, "application/sdp", pcmaSDPAt("127.0.0.2", portOf(carrierRTP), "sendrecv"))
			if err != nil || re.StatusCode != 200 {
				t.Fatalf("%s: the carrier's re-INVITE: %v %+v", what, err, re)
			}
			carrierRelay = sdpTarget(t, re.Body)
			phoneRelay = sdpTarget(t, next(t, reoffers, what+": the re-INVITE at the phone").Body)
			// The carrier speaks first.
			hears(t, carrierRTP, rtp, carrierRelay, 600, what+", carrier to phone")
			hears(t, rtp, carrierRTP, phoneRelay, 1000, what+", phone to carrier")
		}
		refresh("first refresh")
		rtp, phoneRelay = move(t, phoneDialog, rtp, func() netip.AddrPort {
			return sdpTarget(t, next(t, carrierReoffers, "the phone's re-INVITE at the carrier").Body)
		})
		refresh("refresh after the move")
		if bye, err := caller.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("carrier BYE: %v %+v", err, bye)
		}
	})

	t.Run("mid-call offers, phone calls out", func(t *testing.T) {
		defer current.Store(&natted)
		dlg, res, err := phone.Call(ctx, "sip:02079460000@"+voiceDomain)
		if err != nil {
			t.Fatalf("call out: %v %+v", err, res)
		}
		inv := carrier.lastInvite()
		if inv == nil {
			t.Fatal("the carrier got no INVITE")
		}
		phoneRelay, carrierRelay := sdpTarget(t, res.Body), sdpTarget(t, inv.Body)
		talk(t, phoneRelay, carrierRelay)
		// The phone refreshes the session with the same SDP: the carrier
		// may speak first.
		re, err := phone.Send(ctx, dlg, sip.MethodInvite, "application/sdp", natted)
		if err != nil || re.StatusCode != 200 {
			t.Fatalf("the phone's refresh: %v %+v", err, re)
		}
		if got := carrier.lastInvite(); got == nil || got.ToTag() == "" {
			t.Fatalf("the refresh at the carrier: %v", got)
		} else {
			carrierRelay = sdpTarget(t, got.Body)
		}
		phoneRelay = sdpTarget(t, re.Body)
		hears(t, carrierRTP, phoneRTP, carrierRelay, 600, "after the phone's refresh, carrier to phone")
		hears(t, phoneRTP, carrierRTP, phoneRelay, 1000, "after the phone's refresh, phone to carrier")
		move(t, dlg, phoneRTP, func() netip.AddrPort { return sdpTarget(t, carrier.lastInvite().Body) })
		if bye, err := phone.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("phone BYE: %v %+v", err, bye)
		}
	})

	t.Run("too many streams", func(t *testing.T) {
		before := carrier.inviteCount()
		_, res, err := phone.InviteBody(ctx, "sip:02079460000@"+voiceDomain, "application/sdp", sdpStreams("192.168.1.20", 9))
		if err == nil || res == nil || res.StatusCode != 488 {
			t.Fatalf("an offer of nine streams: %v %+v", err, res)
		}
		if carrier.inviteCount() != before {
			t.Fatal("an offer of nine streams reached the carrier")
		}
		// Refused where it came in, not left to the trunk.
		time.Sleep(300 * time.Millisecond)
		if legs := callLegs(a, res.CallID()); len(legs) != 1 || legs[0] != "accounts/orig" {
			t.Fatalf("an offer of nine streams reached %v", legs)
		}
		eventuallyApp(t, "no anchorings left", func() bool { return len(a.relay.Load().Sessions()) == 0 })
	})
}

// TestHandsetOversizedOffer: a handset's offer of more streams than the
// relay carries is refused at the P-CSCF (488) and goes no further; its
// next call, with an ordinary offer, is anchored and has media both ways.
func TestHandsetOversizedOffer(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMSWith(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 33000, 33999
	}, nil)
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	aliceRTP, bobRTP := rtpSocket(t), rtpSocket(t)
	alice.MediaPort = portOf(aliceRTP)
	offers := make(chan []byte, 4)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		offers <- inv.Body
		return 200, bob.SDP(portOf(bobRTP))
	})
	_, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", sdpStreams("127.0.0.1", 9))
	if err == nil || res == nil || res.StatusCode != 488 {
		t.Fatalf("an offer of nine streams: %v %+v", err, res)
	}
	select {
	case <-offers:
		t.Fatal("an offer of nine streams reached the callee")
	case <-time.After(500 * time.Millisecond):
	}
	// Refused where it came in: the callee's P-CSCF would refuse it too,
	// but a call to a carrier finds no relay on its way when the trunk
	// does not anchor media.
	if legs := callLegs(a, res.CallID()); len(legs) != 1 || legs[0] != "pcscf/orig" {
		t.Fatalf("an offer of nine streams reached %v", legs)
	}
	eventuallyApp(t, "no anchorings left", func() bool { return len(a.relay.Load().Sessions()) == 0 })

	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	var offer []byte
	select {
	case offer = <-offers:
	case <-time.After(2 * time.Second):
		t.Fatal("the callee saw no offer")
	}
	toBob, toAlice := sdpTarget(t, res.Body), sdpTarget(t, offer)
	for _, ap := range []netip.AddrPort{toBob, toAlice} {
		if ap.Port() < 33000 || ap.Port() > 33999 {
			t.Fatalf("media is not anchored: handsets send to %v and %v", toBob, toAlice)
		}
	}
	var seq uint16
	rtpBetween(t, aliceRTP, bobRTP, toBob, toAlice, 5, &seq)
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}
