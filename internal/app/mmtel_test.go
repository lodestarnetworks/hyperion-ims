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
	"net/url"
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

// invites records the INVITEs a handset receives and answers them.
type invites struct {
	mu   sync.Mutex
	list []*sip.Message
	got  chan *sip.Message
}

func answerAll(u *ua.UA, port int) *invites {
	iv := &invites{got: make(chan *sip.Message, 8)}
	u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		iv.mu.Lock()
		iv.list = append(iv.list, inv)
		iv.mu.Unlock()
		iv.got <- inv
		return 200, pcmaSDP(port)
	})
	return iv
}

// pcmaTone sends 20 ms A-law packets of a tone in real time (from any
// goroutine).
func pcmaTone(conn *net.UDPConn, to netip.AddrPort, hz, packets int) {
	c, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	for i := 0; i < packets; i++ {
		pcm := make([]int16, 160)
		for j := range pcm {
			pcm[j] = int16(8000 * math.Sin(2*math.Pi*float64(hz)*float64(i*160+j)/8000))
		}
		payload, _ := c.Encode(pcm)
		p := make([]byte, 12+len(payload))
		p[0], p[1] = 0x80, 8
		binary.BigEndian.PutUint16(p[2:], uint16(i))
		binary.BigEndian.PutUint32(p[4:], uint32(i*160))
		binary.BigEndian.PutUint32(p[8:], 0xB0B)
		copy(p[12:], payload)
		_, _ = conn.WriteToUDPAddrPort(p, to)
		time.Sleep(20 * time.Millisecond)
	}
}

func next(t *testing.T, ch chan *sip.Message, what string) *sip.Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(10 * time.Second):
		t.Fatalf("no %s", what)
	}
	return nil
}

// TestTASConference: Alice, in calls with Bob and Carol, merges them (TS
// 24.605): an INVITE to the conference factory, then REFERs to the focus
// with Replaces for Bob's call. Bob and Carol are called into the
// conference, Alice is told by NOTIFY, sees the participants with the
// conference event package, and Bob's voice reaches Carol through the
// mixer.
func TestTASConference(t *testing.T) {
	_, newUE := startTAS(t, nil)
	alice, aliceRTP := newUE("001010000000001")
	bob, bobRTP := newUE("001010000000002")
	carol, carolRTP := newUE("001010000000003")
	_ = aliceRTP
	bobIn := answerAll(bob, bob.MediaPort)
	carolIn := answerAll(carol, carol.MediaPort)
	notes := make(chan *sip.Message, 16)
	alice.SetOnNotify(func(m *sip.Message) { notes <- m })
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	toBob, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call Bob: %v %+v", err, res)
	}
	next(t, bobIn.got, "Bob's first INVITE")
	if _, res, err := alice.Call(ctx, "tel:+"+carolPhone); err != nil {
		t.Fatalf("call Carol: %v %+v", err, res)
	}
	next(t, carolIn.got, "Carol's first INVITE")

	conf, res, err := alice.Call(ctx, "sip:mmtel@conf-factory."+testDomain)
	if err != nil {
		t.Fatalf("conference factory: %v %+v", err, res)
	}
	focus, err := sip.ParseAddr(res.First(sip.HdrContact))
	if err != nil || !strings.Contains(res.First(sip.HdrContact), "isfocus") {
		t.Fatalf("focus Contact %q", res.First(sip.HdrContact))
	}
	replaces := url.QueryEscape(toBob.CallID + ";to-tag=" + toBob.RemoteTag + ";from-tag=" + toBob.LocalTag)
	for _, target := range []string{"<tel:+" + bobPhone + "?Replaces=" + replaces + ">", "<tel:+" + carolPhone + ">"} {
		r, err := alice.Send(ctx, conf, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: target},
			sip.Header{Name: sip.HdrReferredBy, Value: "<sip:+" + alicePhone + "@" + testDomain + ">"})
		if err != nil || r.StatusCode != 202 {
			t.Fatalf("REFER %s: %v %+v", target, err, r)
		}
	}
	bobConf := next(t, bobIn.got, "Bob's INVITE from the conference")
	if rep := bobConf.Get(sip.HdrReplaces); !strings.Contains(rep, toBob.CallID) {
		t.Fatalf("Bob's conference INVITE Replaces %q", rep)
	}
	carolConf := next(t, carolIn.got, "Carol's INVITE from the conference")
	done := 0
	for done < 2 {
		m := next(t, notes, "REFER progress")
		if strings.Contains(m.Get(sip.HdrEvent), "refer") && strings.Contains(string(m.Body), "200 OK") {
			done++
		}
	}
	// The participant list (RFC 4575).
	if res, err := alice.Subscribe(ctx, focus.URI.String(), "conference", "application/conference-info+xml", 600); err != nil || res.StatusCode != 200 {
		t.Fatalf("conference SUBSCRIBE: %v %+v", err, res)
	}
	for {
		m := next(t, notes, "conference-info NOTIFY")
		if strings.Contains(m.Get(sip.HdrEvent), "conference") {
			if n := strings.Count(string(m.Body), "<user "); n != 3 {
				t.Fatalf("conference-info lists %d users:\n%s", n, m.Body)
			}
			break
		}
	}
	// Bob speaks; Carol hears him through the mixer.
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	go pcmaTone(bobRTP, sdpTarget(t, bobConf.Body), 700, 100)
	pcm, _ := receiveCodec(carolRTP, pcma, 8, 3*time.Second)
	if len(pcm) < 8000 {
		t.Fatalf("Carol got %d samples from the conference", len(pcm))
	}
	_ = carolConf
	best := 0.0
	for i := 0; i+4000 <= len(pcm); i += 2000 {
		if l := goertzel(pcm[i:i+4000], 8000, 700); l > best {
			best = l
		}
	}
	if best < 0.3 {
		t.Fatalf("Bob's tone at Carol: level %.2f", best)
	}
	if bye, err := alice.Hangup(ctx, conf); err != nil || bye.StatusCode != 200 {
		t.Fatalf("leaving the conference: %v %+v", err, bye)
	}
}

// TestTASTransfer: Alice transfers Bob to Carol with a REFER (TS 24.629).
// The TAS calls Carol, moves Bob onto its media server, reports success
// to Alice and releases her; Bob's voice reaches Carol.
func TestTASTransfer(t *testing.T) {
	_, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, bobRTP := newUE("001010000000002")
	carol, carolRTP := newUE("001010000000003")
	answerAll(bob, bob.MediaPort)
	carolIn := answerAll(carol, carol.MediaPort)
	reinvites := make(chan *sip.Message, 4)
	bob.SetOnReinvite(func(m *sip.Message) { reinvites <- m })
	notes, byes := make(chan *sip.Message, 8), make(chan *sip.Message, 4)
	alice.SetOnNotify(func(m *sip.Message) { notes <- m })
	alice.SetHooks(nil, func(m *sip.Message) { byes <- m })
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	toBob, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call Bob: %v %+v", err, res)
	}
	r, err := alice.Send(ctx, toBob, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + ">"},
		sip.Header{Name: sip.HdrReferredBy, Value: "<sip:+" + alicePhone + "@" + testDomain + ">"})
	if err != nil || r.StatusCode != 202 {
		t.Fatalf("REFER: %v %+v", err, r)
	}
	inv := next(t, carolIn.got, "Carol's INVITE")
	if !strings.Contains(inv.Get(sip.HdrReferredBy), alicePhone) {
		t.Fatalf("Referred-By at Carol: %q", inv.Get(sip.HdrReferredBy))
	}
	re := next(t, reinvites, "re-INVITE moving Bob")
	for {
		m := next(t, notes, "transfer result")
		if strings.Contains(string(m.Body), "200 OK") {
			break
		}
	}
	next(t, byes, "BYE releasing Alice")
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	go pcmaTone(bobRTP, sdpTarget(t, re.Body), 900, 100)
	pcm, _ := receiveCodec(carolRTP, pcma, 8, 3*time.Second)
	best := 0.0
	for i := 0; i+4000 <= len(pcm); i += 2000 {
		if l := goertzel(pcm[i:i+4000], 8000, 900); l > best {
			best = l
		}
	}
	if best < 0.3 {
		t.Fatalf("Bob's tone at Carol after the transfer: level %.2f (%d samples)", best, len(pcm))
	}
}

// TestTASRingback: while Bob's phone rings without early media, Alice
// hears network ringback (400+450 Hz) as early media, then Bob answers.
func TestTASRingback(t *testing.T) {
	_, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.Ringback = config.Ringback{Enabled: true, For: "all"} })
	alice, aliceRTP := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	bob.SetRingDelay(2 * time.Second)
	answerAll(bob, bob.MediaPort)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, res, err := alice.Call(ctx, "tel:+"+bobPhone); err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	pcm, _ := receiveCodec(aliceRTP, pcma, 8, 500*time.Millisecond)
	if len(pcm) < 6400 {
		t.Fatalf("Alice got %d samples of early media", len(pcm))
	}
	if l := goertzel(pcm[:3200], 8000, 400) + goertzel(pcm[:3200], 8000, 450); l < 0.5 {
		t.Fatalf("ringback level %.2f", l)
	}
}

// TestTASDialMusic: a web application dials out with music instead of
// ringback (the business line's welcome), then connects the call.
func TestTASDialMusic(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev tas.HookEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		if ev.Event == "call" {
			fmt.Fprintf(w, `[{"dial":{"to":"+%s","music":"tone:440","timeout":10}}]`, bobPhone)
			return
		}
		fmt.Fprint(w, `[]`)
	}))
	defer app.Close()
	_, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: "160", App: "webhook", URL: app.URL}}
	})
	alice, aliceRTP := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	bob.SetRingDelay(2 * time.Second)
	answered := make(chan struct{}, 1)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		answered <- struct{}{}
		return 200, pcmaSDP(bob.MediaPort)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, res, err := alice.Call(ctx, "sip:160@"+testDomain+";user=phone"); err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	pcm, _ := receiveCodec(aliceRTP, pcma, 8, 1200*time.Millisecond)
	if len(pcm) < 6400 {
		t.Fatalf("Alice got %d samples while Bob's phone rang", len(pcm))
	}
	tail := pcm[len(pcm)-3200:]
	if m, rb := goertzel(tail, 8000, 440), goertzel(tail, 8000, 400)+goertzel(tail, 8000, 450); m < 0.5 || rb > 0.1 {
		t.Fatalf("music level %.2f, ringback level %.2f", m, rb)
	}
	select {
	case <-answered:
	case <-time.After(5 * time.Second):
		t.Fatal("Bob's phone was never called")
	}
}
