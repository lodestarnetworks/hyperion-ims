package app

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const (
	alicePhone = "447700900101"
	bobPhone   = "447700900102"
	carolPhone = "447700900103"
)

// pcmaSDP is a handset offer of A-law with RFC 4733 events.
func pcmaSDP(port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\na=sendrecv\r\n", port))
}

// startTAS runs the IMS with the application server serving everyone.
func startTAS(t *testing.T, tweak func(cfg *config.Config)) (*App, func(imsi string) (*ua.UA, *net.UDPConn)) {
	t.Helper()
	return startTASWithSubscribers(t, nil, tweak)
}

func startTASWithSubscribers(t *testing.T, extra map[string]string, tweak func(cfg *config.Config)) (*App, func(imsi string) (*ua.UA, *net.UDPConn)) {
	t.Helper()
	hss := &fakeHSS{subs: extra}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:27060"})
		cfg.TAS.Enabled = true
		cfg.TAS.Listeners = []string{"t"}
		cfg.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 46000, PortMax: 46999, Codecs: []string{"PCMA"}}
		cfg.TAS.Defaults.NoReply = config.D(5 * time.Second)
		// Prompts are pips in these tests (they time digits and audio
		// around them); TestTASBuiltinVoice hears the voice.
		off := false
		cfg.TAS.BuiltinVoice = &off
		if tweak != nil {
			tweak(cfg)
		}
	})
	if a.T == nil {
		t.Fatal("the application server did not start")
	}
	return a, func(imsi string) (*ua.UA, *net.UDPConn) {
		u := newUE(imsi)
		rtp := rtpSocket(t)
		u.MediaPort = rtp.LocalAddr().(*net.UDPAddr).Port
		u.MediaSDP = pcmaSDP
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", imsi, err)
		}
		return u, rtp
	}
}

func setServices(t *testing.T, a *App, key string, change func(s *tas.Services)) {
	t.Helper()
	s, _ := a.T.Services(key)
	change(&s)
	if err := a.T.Store.Set(key, s); err != nil {
		t.Fatal(err)
	}
}

// sendDigit sends one RFC 4733 event (three packets, the last two ending it).
func sendDigit(conn *net.UDPConn, to netip.AddrPort, digit byte, seq *uint16, ts uint32) {
	ev := map[byte]byte{'*': 10, '#': 11}[digit]
	if digit >= '0' && digit <= '9' {
		ev = digit - '0'
	}
	for i := 0; i < 4; i++ {
		p := make([]byte, 16)
		p[0], p[1] = 0x80, 101
		*seq++
		binary.BigEndian.PutUint16(p[2:], *seq)
		binary.BigEndian.PutUint32(p[4:], ts)
		binary.BigEndian.PutUint32(p[8:], 0xD7F)
		p[12] = ev
		if i >= 2 {
			p[13] = 0x80
		}
		binary.BigEndian.PutUint16(p[14:], uint16(400*(i+1)))
		_, _ = conn.WriteToUDPAddrPort(p, to)
		time.Sleep(10 * time.Millisecond)
	}
}

func waitEnded(t *testing.T, what string, ch <-chan struct{}, d time.Duration) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(d):
		t.Fatalf("%s: the call was not ended", what)
	}
}

// TestTASForwardingOnBusy: Bob forwards busy calls to Carol. Alice's call
// reaches Carol with the TS 24.604 History-Info (cause 486) and Diversion,
// after the S-CSCF routes the retargeted request as originating-cdiv.
func TestTASForwardingOnBusy(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Forwarding.Busy = "+" + carolPhone })
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 486, nil })
	var mu sync.Mutex
	var got *sip.Message
	carol.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		mu.Lock()
		got = inv
		mu.Unlock()
		return 200, pcmaSDP(41000)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	mu.Lock()
	inv := got
	mu.Unlock()
	if inv == nil {
		t.Fatal("Carol was not called")
	}
	hi := strings.Join(inv.Values(sip.HdrHistoryInfo), ", ")
	if !strings.Contains(hi, "cause=486") || !strings.Contains(hi, "index=1.1") || !strings.Contains(hi, bobPhone) {
		t.Fatalf("History-Info: %s", hi)
	}
	if div := inv.Get(sip.HdrDiversion); !strings.Contains(div, "reason=user-busy") || !strings.Contains(div, bobPhone) {
		t.Fatalf("Diversion: %q", div)
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// TestTASVoicemail verifies deposit, MWI, playback and deletion both for
// caller hangup and for the optional legacy hash key.
func TestTASVoicemail(t *testing.T) {
	t.Run("busy-hangup", func(t *testing.T) { testVoicemail(t, true) })
	t.Run("no-answer-hash", func(t *testing.T) { testVoicemail(t, false) })
}

func testVoicemail(t *testing.T, hangup bool) {
	a, newUE := startTAS(t, nil)
	alice, aliceRTP := newUE("001010000000001")
	bob, bobRTP := newUE("001010000000002")
	summaries := make(chan string, 16)
	bob.SetOnNotify(func(m *sip.Message) {
		if strings.Contains(m.Get(sip.HdrEvent), "message-summary") {
			summaries <- string(m.Body)
		}
	})
	waitSummary := func(want string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case s := <-summaries:
				if strings.Contains(s, want) {
					return
				}
			case <-deadline:
				// An empty mailbox means no message was recorded; a message
				// means the NOTIFY was lost or refused.
				t.Fatalf("no message-summary NOTIFY with %q (mailbox %+v)", want, a.T.Boxes.List(bobPhone))
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	res, err := bob.Subscribe(ctx, "sip:+"+bobPhone+"@"+testDomain, "message-summary", "application/simple-message-summary", 600)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("MWI SUBSCRIBE: %v %+v", err, res)
	}
	waitSummary("Voice-Message: 0/0")

	if hangup {
		bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 486, nil })
		// Reaching the recorder and hanging up without audio must not
		// leave an empty message or trigger a false notification.
		empty, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil {
			t.Fatalf("empty call: %v %+v", err, res)
		}
		time.Sleep(1600 * time.Millisecond)
		if bye, err := alice.Hangup(ctx, empty); err != nil || bye.StatusCode != 200 {
			t.Fatalf("empty BYE: %v %+v", err, bye)
		}
	} else {
		bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 0, nil }) // rings, never answers
	}
	// What the earlier call left unread must not pass for this call's beep.
	for readUDP(aliceRTP, 20*time.Millisecond) != nil {
	}
	start := time.Now()
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	if waited := time.Since(start); !hangup && waited < 4*time.Second {
		t.Fatalf("voicemail answered after %v, before the 5 s no-reply timer", waited)
	}
	tasMedia := sdpTarget(t, res.Body)
	if !strings.Contains(string(res.Body), "PCMA/8000") {
		t.Fatalf("voicemail answer:\n%s", res.Body)
	}
	// Greeting (a pip without speech) and the beep, then the message: the
	// recording starts as the beep ends, and the phone talks in real time.
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	waitBeepEnd(t, aliceRTP, tasMedia, pcma, 8*time.Second)
	sendPacedTone(t, aliceRTP, tasMedia, pcma, 8, 440, 75) // 1.5 s
	var seq uint16 = 500
	if hangup {
		if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("BYE after message: %v %+v", err, bye)
		}
	} else {
		sendDigit(aliceRTP, tasMedia, '#', &seq, 99999)
		waitEnded(t, "voicemail after #", dlg.Ended, 10*time.Second)
	}

	// BYE can be acknowledged before the recording is written to disk.
	waitSummary("Voice-Message: 1/0")
	msgs := a.T.Boxes.List(bobPhone)
	if len(msgs) != 1 || !msgs[0].New || msgs[0].From != "+"+alicePhone || msgs[0].Seconds < 1.0 || (hangup && msgs[0].Reason != "busy") {
		t.Fatalf("mailbox: %+v", msgs)
	}

	// Bob calls his own number: the mailbox. The message plays (after the
	// "you have" and message header prompts), then 7 deletes it.
	vm, res, err := bob.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("mailbox call: %v %+v", err, res)
	}
	vmMedia := sdpTarget(t, res.Body)
	pcm, _ := receiveCodec(bobRTP, pcma, 8, 4500*time.Millisecond)
	heard := goertzel(pcm[len(pcm)-12000:], 8000, 440)
	if heard < 0.2 {
		t.Fatalf("the message was not played (440 Hz level %.2f over %d samples)", heard, len(pcm))
	}
	sendDigit(bobRTP, vmMedia, '7', &seq, 199999)
	waitSummary("Voice-Message: 0/0")
	if msgs := a.T.Boxes.List(bobPhone); len(msgs) != 0 {
		t.Fatalf("message not deleted: %+v", msgs)
	}
	if bye, err := bob.Hangup(ctx, vm); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// TestTASBuiltinVoice: with nothing configured for speech, a caller who
// reaches voicemail hears the built-in voice: several seconds of speech
// (voiced stretches and the pauses between words), not a pip.
func TestTASBuiltinVoice(t *testing.T) {
	_, newUE := startTAS(t, func(cfg *config.Config) {
		on := true
		cfg.TAS.BuiltinVoice = &on
	})
	alice, aliceRTP := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 0, nil }) // rings, never answers
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	pcm, _ := receiveCodec(aliceRTP, pcma, 8, 8*time.Second)
	if len(pcm) < 8000*6 {
		t.Fatalf("only %d samples of greeting", len(pcm))
	}
	voiced, quiet := 0, 0
	for i := 0; i+160 <= len(pcm); i += 160 {
		var sum float64
		for _, v := range pcm[i : i+160] {
			sum += float64(v) * float64(v)
		}
		switch rms := math.Sqrt(sum / 160); {
		case rms > 800:
			voiced++
		case rms < 150:
			quiet++
		}
	}
	frames := len(pcm) / 160
	if voiced < frames/3 || quiet < frames/20 {
		t.Fatalf("the greeting does not sound like speech: %d voiced and %d quiet frames of %d", voiced, quiet, frames)
	}
	// Speech, not a tone: no single frequency carries it.
	for _, hz := range []int{400, 440, 1000} {
		if g := goertzel(pcm[8000:8000*5], 8000, hz); g > 0.5 {
			t.Fatalf("the greeting is a %d Hz tone (%.2f)", hz, g)
		}
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// TestTASWebhook: a service number driven by a web application: it greets,
// collects two digits, receives them and hangs up.
func TestTASWebhook(t *testing.T) {
	var mu sync.Mutex
	var events []tas.HookEvent
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev tas.HookEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		switch {
		case ev.Event == "call":
			fmt.Fprint(w, `{"actions":[{"say":"Welcome. Enter two digits."},{"gather":{"max_digits":2,"timeout":4,"action":"/digits"}}]}`)
		case r.URL.Path == "/digits":
			fmt.Fprint(w, `[{"set":{"seen":true}},{"say":"Thank you."},{"hangup":true}]`)
		default:
			fmt.Fprint(w, `[]`)
		}
	}))
	defer app.Close()
	_, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: "150", App: "webhook", URL: app.URL + "/start"}}
	})
	alice, aliceRTP := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "sip:150@"+testDomain+";user=phone")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	media := sdpTarget(t, res.Body)
	time.Sleep(1200 * time.Millisecond) // the greeting
	var seq uint16
	sendDigit(aliceRTP, media, '4', &seq, 1000)
	sendDigit(aliceRTP, media, '2', &seq, 3000)
	waitEnded(t, "application hang-up", dlg.Ended, 10*time.Second)
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(events) < 2 || events[0].Event != "call" || events[0].From != "+"+alicePhone || events[0].To != "150" {
		t.Fatalf("events: %+v", events)
	}
	if ev := events[1]; ev.Event != "gather" || ev.Digits == nil || *ev.Digits != "42" {
		t.Fatalf("gather event: %+v", ev)
	}
	last := events[len(events)-1]
	if last.Event != "hangup" || last.Vars["seen"] != true {
		t.Fatalf("hang-up event: %+v", last)
	}
}

// TestTASBarringAndPrivacy: anonymous call rejection, outgoing
// international barring, and permanent identity restriction.
func TestTASBarringAndPrivacy(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Barring.Anonymous = true })
	_, res, err := alice.CallWith(ctx, "tel:+"+bobPhone, sip.Header{Name: sip.HdrPrivacy, Value: "id"})
	if err == nil || res == nil || res.StatusCode != 433 {
		t.Fatalf("anonymous call: want 433, got %v %+v", err, res)
	}
	setServices(t, a, alicePhone, func(s *tas.Services) { s.Barring.International = true; s.OIR = "permanent" })
	_, res, err = alice.Call(ctx, "tel:+33142424242")
	if err == nil || res == nil || res.StatusCode != 603 {
		t.Fatalf("international call: want 603, got %v %+v", err, res)
	}
	// Bob no longer rejects anonymous calls; Alice's number is withheld
	// permanently, so Bob's INVITE carries Privacy: id.
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Barring.Anonymous = false })
	var mu sync.Mutex
	privacy := ""
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		mu.Lock()
		privacy = inv.Get(sip.HdrPrivacy)
		mu.Unlock()
		return 200, pcmaSDP(41000)
	})
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	mu.Lock()
	p := privacy
	mu.Unlock()
	if !strings.Contains(p, "id") {
		t.Fatalf("Privacy at the callee: %q", p)
	}
	_, _ = alice.Hangup(ctx, dlg)
	if lc, ok := a.T.LastCaller(bobPhone); !ok || !lc.Withheld {
		t.Fatalf("last caller: %+v", lc)
	}
}

// TestTASCallWaiting: a second call to a busy subscriber carries the call
// waiting indication; with call waiting off it is refused as busy.
func TestTASCallWaiting(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Forwarding = tas.Forwarding{}; s.CallWaiting = true })
	alerts := make(chan string, 4)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		alerts <- inv.Get(sip.HdrAlertInfo)
		return 200, pcmaSDP(41000)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	first, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("first call: %v %+v", err, res)
	}
	<-alerts
	second, res, err := carol.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("second call: %v %+v", err, res)
	}
	if alertInfo := <-alerts; !strings.Contains(alertInfo, "urn:alert:service:call-waiting") {
		t.Fatalf("Alert-Info of the waiting call: %q", alertInfo)
	}
	_, _ = carol.Hangup(ctx, second)
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CallWaiting = false })
	if _, res, err := carol.Call(ctx, "tel:+"+bobPhone); err == nil || res == nil || res.StatusCode != 486 {
		t.Fatalf("call to a busy subscriber without call waiting: %v %+v", err, res)
	}
	_, _ = alice.Hangup(ctx, first)
	time.Sleep(200 * time.Millisecond)
	if n := a.T.Status().BusyUsers; n != 0 {
		t.Fatalf("%d subscribers still counted busy after the BYE", n)
	}
}

// TestTASLegacyEntry: an existing core sends vm-<number> straight to the
// TAS, as it did to FreeSWITCH: the TAS answers with that mailbox's
// greeting; the same request from an untrusted source is not served.
func TestTASLegacyEntry(t *testing.T) {
	_, _ = startTAS(t, func(cfg *config.Config) { cfg.TAS.LegacySources = []string{"127.0.0.1/32"} })
	core, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	inv := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:vm-" + bobPhone + "@127.0.0.1:27060"}
	inv.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:+" + alicePhone + "@" + testDomain + ">;tag=k1"},
		{Name: sip.HdrTo, Value: "<sip:vm-" + bobPhone + "@127.0.0.1:27060>"}, {Name: sip.HdrCallID, Value: "legacy-vm-1"},
		{Name: sip.HdrCSeq, Value: "1 INVITE"}, {Name: sip.HdrContact, Value: "<sip:core@" + core.Local().String() + ">"}}
	inv.SetBody("application/sdp", pcmaSDP(41300))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := core.Do(ctx, inv, netip.MustParseAddrPort("127.0.0.1:27060"), nil)
	if err != nil || res.StatusCode != 200 || !strings.Contains(string(res.Body), "PCMA") {
		t.Fatalf("vm- request: %v %+v", err, res)
	}
}

// waitBeepEnd waits for the end of the voicemail's beep, which conn receives
// from the address from: the recording starts then. The greeting's pip has
// the same pitch but is shorter (100 ms against 250 ms), so a run of at least
// ten 20 ms packets of the tone, then one without it, is the beep.
func waitBeepEnd(t *testing.T, conn *net.UDPConn, from netip.AddrPort, dec codec.Codec, within time.Duration) {
	t.Helper()
	buf := make([]byte, 2048)
	deadline := time.Now().Add(within)
	run := 0
	for {
		_ = conn.SetReadDeadline(deadline)
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("no end of a beep from %v within %v", from, within)
		}
		if netip.AddrPortFrom(src.Addr().Unmap(), src.Port()) != from || n <= 12 || buf[1]&0x7F != 8 {
			continue
		}
		pcm, _ := dec.Decode(buf[12:n], nil)
		if goertzel(pcm, 8000, 1000) > 0.5 {
			run++
			continue
		}
		if run >= 10 {
			return
		}
		run = 0
	}
}

// sendPacedTone sends a tone as a phone does: a 20 ms PCMA packet every
// 20 ms, on a fixed schedule.
func sendPacedTone(t *testing.T, conn *net.UDPConn, to netip.AddrPort, c codec.Codec, pt uint8, hz, packets int) {
	t.Helper()
	rate := c.SampleRate()
	per := rate / 50
	start := time.Now()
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
		binary.BigEndian.PutUint32(p[4:], uint32(i*per))
		binary.BigEndian.PutUint32(p[8:], 0x5EED)
		copy(p[12:], payload)
		time.Sleep(time.Until(start.Add(time.Duration(i) * 20 * time.Millisecond)))
		if _, err := conn.WriteToUDPAddrPort(p, to); err != nil {
			t.Fatal(err)
		}
	}
}
