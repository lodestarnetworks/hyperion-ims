package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const amrFmtp = "mode-change-capability=2;max-red=0"

// handsetSDP is a VoLTE handset's audio: AMR-WB and AMR, and nothing a desk
// phone speaks.
func handsetSDP(port int, dir string) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 104 102 105 100\r\nb=AS:41\r\n"+
		"a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 %s\r\na=rtpmap:102 AMR/8000\r\na=fmtp:102 %s\r\n"+
		"a=rtpmap:105 telephone-event/16000\r\na=fmtp:105 0-15\r\na=rtpmap:100 telephone-event/8000\r\na=fmtp:100 0-15\r\n"+
		"a=ptime:20\r\na=maxptime:240\r\na=%s\r\n", port, amrFmtp, amrFmtp, dir))
}

// deskSDP is a desk phone's audio in a Yealink's order: G.722, G.711 and
// G.729, and nothing a handset speaks.
func deskSDP(port int, dir string) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 9 0 8 18 101\r\na=rtpmap:9 G722/8000\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n"+
		"a=rtpmap:18 G729/8000\r\na=fmtp:18 annexb=no\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"+
		"a=ptime:20\r\na=%s\r\n", port, dir))
}

// offered finds a codec in an SDP's audio by name (and clock rate, when
// one is given).
func offered(body []byte, name string, rate int) (sdp.Codec, bool) {
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		return sdp.Codec{}, false
	}
	for _, c := range s.Media[0].Codecs() {
		if strings.EqualFold(c.Name, name) && (rate == 0 || c.Rate == rate) {
			return c, true
		}
	}
	return sdp.Codec{}, false
}

// answerIn answers an offer in the first of the named codecs it has, with
// the offer's payload types, as phones do; nil when it has none of them
// (the phone can only refuse).
func answerIn(offer []byte, port int, names ...string) []byte {
	for _, name := range names {
		c, ok := offered(offer, name, 0)
		if !ok {
			continue
		}
		rtpName := strings.ToUpper(c.Name)
		b := fmt.Sprintf("v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP %s", port, c.PT)
		te, hasTE := offered(offer, "telephone-event", c.Rate)
		if hasTE {
			b += " " + te.PT
		}
		b += fmt.Sprintf("\r\na=rtpmap:%s %s/%d\r\n", c.PT, rtpName, c.Rate)
		if strings.HasPrefix(rtpName, "AMR") {
			b += "a=fmtp:" + c.PT + " " + amrFmtp + "\r\n"
		}
		if hasTE {
			b += fmt.Sprintf("a=rtpmap:%s telephone-event/%d\r\na=fmtp:%s 0-15\r\n", te.PT, te.Rate, te.PT)
		}
		return []byte(b + "a=ptime:20\r\na=sendrecv\r\n")
	}
	return nil
}

func drainUDP(c *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
}

// strictPhone makes a test phone behave as a real one does about codecs:
// it answers a call in a codec it takes, with the offer's payload types,
// and refuses a call that offers none (488), as a Pixel did on the edge proxy
// when a Yealink rang it. offers collects what reached it.
type strictPhone struct {
	u      *ua.UA
	rtp    *net.UDPConn
	takes  []string
	own    func(port int, dir string) []byte
	mu     sync.Mutex
	offers []*sip.Message // INVITEs and re-INVITEs with an offer
	reply  []byte         // the answer to the re-INVITE being handled
}

func newStrictPhone(u *ua.UA, rtp *net.UDPConn, own func(int, string) []byte, takes ...string) *strictPhone {
	p := &strictPhone{u: u, rtp: rtp, takes: takes, own: own}
	port := rtp.LocalAddr().(*net.UDPAddr).Port
	u.MediaPort = port
	u.MediaSDP = func(port int) []byte {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.reply != nil {
			r := p.reply
			p.reply = nil
			return r
		}
		return own(port, "sendrecv")
	}
	u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		p.mu.Lock()
		p.offers = append(p.offers, inv)
		p.mu.Unlock()
		if a := answerIn(inv.Body, port, takes...); a != nil {
			return 200, a
		}
		return 488, nil
	})
	u.SetOnReinvite(func(m *sip.Message) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.offers = append(p.offers, m)
		// A real phone would refuse an offer with none of its codecs;
		// the test phone always answers, so the test checks the offer.
		p.reply = answerIn(m.Body, port, takes...)
	})
	return p
}

func (p *strictPhone) last() *sip.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.offers) == 0 {
		return nil
	}
	return p.offers[len(p.offers)-1]
}

// TestCodecFallback: a desk phone on a SIP account offers G.722, G.711
// and G.729; a VoLTE handset takes AMR-WB and AMR. Neither has a codec of
// the other's, and on the edge proxy a Yealink's call to a Pixel (dialled with
// 141) was refused by the handset itself: 488, "Codec Not Supported". The
// old platform translated such calls at the registrar. Now the edge that
// delivers a call adds what its kind of phone takes to an offer that has
// none of it, and the relay translates: in both directions, with the
// number withheld, and through a hold and a resume from either phone.
func TestCodecFallback(t *testing.T) {
	for _, name := range []string{"AMR-WB", "AMR"} {
		if _, ok := codec.Lookup(name); !ok {
			t.Skipf("%s codec library not available: %s", name, codec.Missing()[name])
		}
	}
	t.Run("translated", func(t *testing.T) { codecFallback(t, true) })
	// Switched off, the handset refuses the desk phone as it did on
	// the edge proxy, and the desk phone the handset.
	t.Run("switched off", func(t *testing.T) { codecFallback(t, false) })
}

func codecFallback(t *testing.T, on bool) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", SRTP: "auto"}
		cfg.PCSCF.Media, cfg.SCSCF.Media = "builtin", "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 34000, 34999
		cfg.Media.Builtin.CodecFallback = &on
		cfg.TAS.CLIRPrefix = "141"
		// As on the edge proxy: neither edge adds every codec to every offer.
		cfg.PCSCF.Transcode, cfg.Accounts.Transcode = false, false
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	deskUA, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
	if err != nil {
		t.Fatal(err)
	}
	desk := newStrictPhone(deskUA, rtpSocket(t), deskSDP, "G722", "PCMA", "PCMU", "G729")
	if err := deskUA.Register(ctx, 600); err != nil {
		t.Fatalf("desk phone REGISTER: %v", err)
	}
	aliceUA, aliceRTP := newUE("001010000000001")
	handset := newStrictPhone(aliceUA, aliceRTP, handsetSDP, "AMR-WB", "AMR")

	toHandset := "sip:0" + alicePhone[2:] + "@" + voiceDomain
	toDesk := "tel:+" + deskNumber

	// The console's checks say which it is.
	for _, c := range a.Checks() {
		if want := map[bool]string{true: "ok", false: "warn"}[on]; c.ID == "codecs" && c.Status != want {
			t.Errorf("the transcoding check is %q, want %q: %s", c.Status, want, c.Detail)
		}
	}
	if !on {
		_, res, err := deskUA.Call(ctx, toHandset)
		if err == nil || res == nil || res.StatusCode != 488 {
			t.Fatalf("desk phone to handset with the fallback off: %v %+v, want the handset's 488", err, res)
		}
		if inv := handset.last(); inv == nil || strings.Contains(string(inv.Body), "AMR") {
			t.Fatalf("with the fallback off the handset must get the desk phone's offer as it came: %v", inv)
		}
		_, res, err = aliceUA.Call(ctx, toDesk)
		if err == nil || res == nil || res.StatusCode != 488 {
			t.Fatalf("handset to desk phone with the fallback off: %v %+v, want the desk phone's 488", err, res)
		}
		return
	}

	g722Enc, _ := codec.New(codec.Format{Name: "G722"})
	g722Dec, _ := codec.New(codec.Format{Name: "G722"})
	wbEnc, _ := codec.New(codec.Format{Name: "AMR-WB", Fmtp: amrFmtp})
	wbDec, _ := codec.New(codec.Format{Name: "AMR-WB", Fmtp: amrFmtp})
	for _, c := range []codec.Codec{g722Enc, g722Dec, wbEnc, wbDec} {
		defer c.Close()
	}
	// bothHear: a tone from each phone arrives at the other in the other's
	// own codec. deskTo and handsetTo are where each sends (the relay);
	// wbPT is the AMR-WB payload type of the handset's side.
	bothHear := func(what string, deskTo, handsetTo netip.AddrPort, wbPT uint8) {
		t.Helper()
		drainUDP(handset.rtp)
		sendCodecTone(t, desk.rtp, deskTo, g722Enc, 9, 8000, 1000, 25)
		pcm, n := receiveCodec(handset.rtp, wbDec, wbPT, 400*time.Millisecond)
		if n < 20 || goertzel(pcm[len(pcm)/3:], 16000, 1000) < 0.8 {
			t.Fatalf("%s: the handset must hear the desk phone in AMR-WB: %d packets, 1 kHz share %.2f", what, n, goertzel(pcm, 16000, 1000))
		}
		drainUDP(desk.rtp)
		sendCodecTone(t, handset.rtp, handsetTo, wbEnc, wbPT, 16000, 600, 25)
		pcm, n = receiveCodec(desk.rtp, g722Dec, 9, 400*time.Millisecond)
		if n < 20 || goertzel(pcm[len(pcm)/3:], 16000, 600) < 0.8 {
			t.Fatalf("%s: the desk phone must hear the handset in G.722: %d packets, 600 Hz share %.2f", what, n, goertzel(pcm, 16000, 600))
		}
	}
	pt := func(body []byte, name string) uint8 {
		t.Helper()
		c, ok := offered(body, name, 0)
		if !ok {
			t.Fatalf("no %s in:\n%s", name, body)
		}
		n, _ := strconv.Atoi(c.PT)
		return uint8(n)
	}
	// translating: the one leg of the call whose media the relay translates.
	translating := func(callID string) (key, codecs string) {
		t.Helper()
		for _, s := range a.relay.Load().Sessions() {
			if s.CallID == callID && s.Transcoding != "" {
				if key != "" {
					t.Fatalf("two legs of one call translate: %s and %s", key, s.Key)
				}
				key, codecs = s.Key, s.Transcoding
			}
		}
		return key, codecs
	}
	// deskAnswered and handsetAnswered check what each phone was given as
	// the answer to its own offer: its own codec, none of the other's.
	deskAnswered := func(what string, body []byte) {
		t.Helper()
		if !strings.Contains(string(body), "G722/8000") || strings.Contains(string(body), "AMR") {
			t.Fatalf("%s: the desk phone must be answered in G.722:\n%s", what, body)
		}
	}
	handsetAnswered := func(what string, body []byte) {
		t.Helper()
		if !strings.Contains(string(body), "AMR-WB/16000") || strings.Contains(string(body), "G722") || strings.Contains(string(body), "PCM") {
			t.Fatalf("%s: the handset must be answered in AMR-WB:\n%s", what, body)
		}
	}

	// 1. The desk phone rings the handset, first as itself and then with
	// its number withheld (141), the call that failed on the edge proxy.
	for _, call := range []struct{ what, target string }{
		{"desk phone to handset", toHandset},
		{"desk phone to handset with 141", "sip:1410" + alicePhone[2:] + "@" + voiceDomain},
	} {
		dlg, res, err := deskUA.Call(ctx, call.target)
		if err != nil {
			t.Fatalf("%s: %v %+v", call.what, err, res)
		}
		inv := handset.last()
		if inv == nil || inv.CallID() != dlg.CallID {
			t.Fatalf("%s: the handset did not ring", call.what)
		}
		// The handset is offered what the desk phone has, and after it
		// AMR-WB and AMR with DTMF at AMR-WB's clock rate.
		body := string(inv.Body)
		if g, wb := strings.Index(body, "G722/8000"), strings.Index(body, "AMR-WB/16000"); g < 0 || wb < g || !strings.Contains(body, "AMR/8000") {
			t.Fatalf("%s: the offer at the handset:\n%s", call.what, body)
		}
		if _, ok := offered(inv.Body, "telephone-event", 16000); !ok {
			t.Fatalf("%s: no DTMF at 16 kHz in the offer at the handset:\n%s", call.what, body)
		}
		if strings.Contains(call.what, "141") {
			// What a handset shows its user: no one. (The Contact still
			// names the account; TestWithheldNumber covers the rest.)
			if f := inv.Get(sip.HdrFrom); !strings.Contains(f, "sip:anonymous@anonymous.invalid") || inv.Has(sip.HdrPAssertedIdentity) || !sip.Withheld(inv) {
				t.Fatalf("%s: the handset is shown the caller: From %q, P-Asserted-Identity %q, Privacy %q", call.what, f,
					inv.Get(sip.HdrPAssertedIdentity), inv.Get(sip.HdrPrivacy))
			}
		} else if !strings.Contains(inv.Get(sip.HdrFrom)+inv.Get(sip.HdrPAssertedIdentity), deskNumber) {
			t.Fatalf("%s: the handset is not shown the caller: %s", call.what, inv.Get(sip.HdrFrom))
		}
		deskAnswered(call.what, res.Body)
		if key, codecs := translating(dlg.CallID); !strings.HasPrefix(key, "pcscf") || codecs != "G722 ↔ AMR-WB" {
			t.Fatalf("%s: the leg to the handset must translate, got %q on %q; sessions: %+v", call.what, codecs, key, a.relay.Load().Sessions())
		}
		wbPT := pt(inv.Body, "AMR-WB")
		deskTo, handsetTo := sdpTarget(t, res.Body), sdpTarget(t, inv.Body)
		bothHear(call.what, deskTo, handsetTo, wbPT)

		if !strings.Contains(call.what, "141") {
			// The handset holds the call and takes it back: its offers
			// reach the desk phone with G.722 and G.711 in them, and the
			// handset is answered in AMR-WB.
			hd := aliceUA.Dialog(dlg.CallID)
			if hd == nil {
				t.Fatalf("%s: the handset has no dialog", call.what)
			}
			port := handset.rtp.LocalAddr().(*net.UDPAddr).Port
			for _, dir := range []string{"sendonly", "sendrecv"} {
				re, err := aliceUA.Send(ctx, hd, sip.MethodInvite, "application/sdp", handsetSDP(port, dir))
				if err != nil || re.StatusCode != 200 {
					t.Fatalf("%s: the handset's re-INVITE (%s): %v %+v", call.what, dir, err, re)
				}
				handsetAnswered(call.what+", the handset's re-INVITE ("+dir+")", re.Body)
				if got := desk.last(); got == nil || got.ToTag() == "" || answerIn(got.Body, 1, desk.takes...) == nil {
					t.Fatalf("%s: the handset's re-INVITE (%s) at the desk phone: %v", call.what, dir, got)
				}
				handsetTo = sdpTarget(t, re.Body)
			}
			if key, codecs := translating(dlg.CallID); !strings.HasPrefix(key, "pcscf") {
				t.Fatalf("%s: after the handset's hold and resume, %q on %q", call.what, codecs, key)
			}
			bothHear(call.what+" after the handset's hold and resume", deskTo, handsetTo, 104)
			// And the desk phone does the same.
			for _, dir := range []string{"sendonly", "sendrecv"} {
				re, err := deskUA.Send(ctx, dlg, sip.MethodInvite, "application/sdp", deskSDP(desk.rtp.LocalAddr().(*net.UDPAddr).Port, dir))
				if err != nil || re.StatusCode != 200 {
					t.Fatalf("%s: the desk phone's re-INVITE (%s): %v %+v", call.what, dir, err, re)
				}
				deskAnswered(call.what+", the desk phone's re-INVITE ("+dir+")", re.Body)
				got := handset.last()
				if got == nil || got.ToTag() == "" || answerIn(got.Body, 1, handset.takes...) == nil {
					t.Fatalf("%s: the desk phone's re-INVITE (%s) at the handset: %v", call.what, dir, got)
				}
				deskTo, handsetTo, wbPT = sdpTarget(t, re.Body), sdpTarget(t, got.Body), pt(got.Body, "AMR-WB")
			}
			bothHear(call.what+" after the desk phone's hold and resume", deskTo, handsetTo, wbPT)
		}
		if bye, err := deskUA.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("%s: BYE: %v %+v", call.what, err, bye)
		}
	}

	// 2. The handset rings the desk phone: the desk phone is offered
	// G.722 and G.711 after the handset's own codecs.
	dlg, res, err := aliceUA.Call(ctx, toDesk)
	if err != nil {
		t.Fatalf("handset to desk phone: %v %+v", err, res)
	}
	inv := desk.last()
	if inv == nil || inv.CallID() != dlg.CallID {
		t.Fatal("handset to desk phone: the desk phone did not ring")
	}
	body := string(inv.Body)
	if wb, g := strings.Index(body, "AMR-WB/16000"), strings.Index(body, "G722/8000"); wb < 0 || g < wb || !strings.Contains(body, "PCMA/8000") || !strings.Contains(body, "PCMU/8000") {
		t.Fatalf("handset to desk phone: the offer at the desk phone:\n%s", body)
	}
	if strings.Contains(body, "opus") || strings.Contains(body, "G729") {
		t.Fatalf("handset to desk phone: more than a desk phone needs was added:\n%s", body)
	}
	handsetAnswered("handset to desk phone", res.Body)
	if key, codecs := translating(dlg.CallID); !strings.HasPrefix(key, "accounts") || codecs != "AMR-WB ↔ G722" {
		t.Fatalf("handset to desk phone: the leg to the desk phone must translate, got %q on %q; sessions: %+v", codecs, key, a.relay.Load().Sessions())
	}
	bothHear("handset to desk phone", sdpTarget(t, inv.Body), sdpTarget(t, res.Body), 104)
	if bye, err := aliceUA.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("handset to desk phone: BYE: %v %+v", err, bye)
	}

	// 3. Phones that already share a codec are left alone: a handset that
	// also takes G.711 is offered the desk phone's codecs and the added
	// ones, answers in G.711, and nothing is translated.
	handset.mu.Lock()
	handset.takes = []string{"PCMA"}
	handset.mu.Unlock()
	aliceUA.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		return 200, answerIn(inv.Body, handset.rtp.LocalAddr().(*net.UDPAddr).Port, "PCMA")
	})
	dlg, res, err = deskUA.Call(ctx, toHandset)
	if err != nil {
		t.Fatalf("desk phone to a handset that takes G.711: %v %+v", err, res)
	}
	if !strings.Contains(string(res.Body), "PCMA/8000") || strings.Contains(string(res.Body), "AMR") {
		t.Fatalf("desk phone to a handset that takes G.711: answered\n%s", res.Body)
	}
	if key, codecs := translating(dlg.CallID); key != "" {
		t.Fatalf("a call with a codec in common is translated: %q on %q", codecs, key)
	}
	if bye, err := deskUA.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}
