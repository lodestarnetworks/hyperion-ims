package app

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const (
	deskNumber  = "441632960747"
	deskNoPSTN  = "441632960701"
	deskPass    = "desk-secret"
	voiceDomain = "voice.test"
)

// fakeCarrier is a SIP trunk peer on its own address (127.0.0.2), as
// Carrier is: it records what it receives and answers calls.
type fakeCarrier struct {
	t       *testing.T
	tr      *ua.Transport
	mu      sync.Mutex
	invites []*sip.Message
	byes    chan *sip.Message
	// answer writes the SDP of its answers (default PCMA at 127.0.0.1:41500);
	// early, when set, answers new calls 183 with SDP first and 200 after it.
	answer     func() []byte
	early      time.Duration
	reject     int // answer new calls with this failure instead
	retryAfter string
	// earlyHeaders are added to the 183; with ringOnly the provisional
	// response is a 180 with no SDP instead.
	earlyHeaders []sip.Header
	ringOnly     bool
	asks         int // how many times a new call is asked for credentials (407) first
}

func newCarrier(t *testing.T) *fakeCarrier {
	tr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(tr.Close)
	c := &fakeCarrier{t: t, tr: tr, byes: make(chan *sip.Message, 8)}
	tr.SetHandler(func(m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			c.mu.Lock()
			c.invites = append(c.invites, m)
			answer, early, reject, after := c.answer, c.early, c.reject, c.retryAfter
			earlyHeaders, ringOnly := c.earlyHeaders, c.ringOnly
			asks, asked := c.asks, 0
			c.mu.Unlock()
			if cred, err := sip.ParseAuth(m.Get(sip.HdrProxyAuthorization)); err == nil {
				asked, _ = strconv.Atoi(cred.Get("nonce"))
			}
			if asked < asks && m.ToTag() == "" {
				resp := sip.NewResponse(m, 407, "Proxy Authentication Required", "carrier")
				resp.Set(sip.HdrProxyAuthenticate, `Digest realm="carrier.example", nonce="`+strconv.Itoa(asked+1)+`", algorithm=MD5, qop="auth"`)
				_ = tr.Send(resp, m.Recv.Src)
				return
			}
			if reject != 0 && m.ToTag() == "" {
				if after == "" {
					tr.Respond(m, reject, sip.ReasonPhrase(reject), "")
				} else {
					resp := sip.NewResponse(m, reject, sip.ReasonPhrase(reject), "carrier")
					resp.Set(sip.HdrRetryAfter, after)
					_ = tr.Send(resp, m.Recv.Src)
				}
				return
			}
			body := pcmaSDP(41500)
			if answer != nil {
				body = answer()
			}
			reply := func(code int, reason string) {
				resp := sip.NewResponse(m, code, reason, "carrier")
				for _, v := range m.GetAll(sip.HdrRecordRoute) {
					resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
				}
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:carrier@" + tr.Local().String() + ">"})
				resp.SetBody("application/sdp", body)
				_ = tr.Send(resp, m.Recv.Src)
			}
			if early > 0 && m.ToTag() == "" && ringOnly {
				ring := sip.NewResponse(m, 180, "Ringing", "carrier")
				ring.Headers = append(ring.Headers, earlyHeaders...)
				_ = tr.Send(ring, m.Recv.Src)
				go func() {
					time.Sleep(early)
					reply(200, "OK")
				}()
				return
			}
			if early > 0 && m.ToTag() == "" {
				progress := sip.NewResponse(m, 183, "Session Progress", "carrier")
				for _, v := range m.GetAll(sip.HdrRecordRoute) {
					progress.Headers = append(progress.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
				}
				progress.Headers = append(progress.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:carrier@" + tr.Local().String() + ">"})
				progress.Headers = append(progress.Headers, earlyHeaders...)
				progress.SetBody("application/sdp", body)
				_ = tr.Send(progress, m.Recv.Src)
				go func() {
					time.Sleep(early)
					reply(200, "OK")
				}()
				return
			}
			reply(200, "OK")
		case sip.MethodBye:
			c.byes <- m
			tr.Respond(m, 200, "OK", "")
		case sip.MethodAck:
		default:
			tr.Respond(m, 200, "OK", "")
		}
	})
	return c
}

// set changes how the carrier answers (safe while it runs).
func (c *fakeCarrier) set(answer func() []byte, early time.Duration) {
	c.mu.Lock()
	c.answer, c.early = answer, early
	c.mu.Unlock()
}

func (c *fakeCarrier) lastInvite() *sip.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.invites) == 0 {
		return nil
	}
	return c.invites[len(c.invites)-1]
}

func (c *fakeCarrier) inviteCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.invites)
}

// TestAccountsThroughCarrier: home voice desk phones on SIP accounts,
// calling out through a carrier trunk with prepaid rating, receiving the
// carrier's calls for their numbers, and calling to and from mobiles.
func TestAccountsThroughCarrier(t *testing.T) {
	carrier := newCarrier(t)
	dir := t.TempDir()
	ratingLog := filepath.Join(dir, "rating.log")
	script := filepath.Join(dir, "rating")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> "+ratingLog+"\ncase \"$1\" in\n  authorize) printf 'ALLOW\\tres-1\\t2\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", FromDomain: "out.carrier.example", PAI: true, InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
		cfg.TAS.Rating = config.Rating{Command: []string{script}}
		cfg.TAS.CLIRPrefix = "141"
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, u := range []accounts.User{
		{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true},
		{Username: deskNoPSTN, HA1: accounts.HA1(deskNoPSTN, "lodestar", deskPass), Enabled: true},
	} {
		if err := a.A.Users.Put(u); err != nil {
			t.Fatal(err)
		}
	}
	desk := func(user string) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
		if err != nil {
			t.Fatal(err)
		}
		u.MediaSDP, u.MediaPort = pcmaSDP, 41200
		return u
	}
	phone, noPSTN := desk(deskNumber), desk(deskNoPSTN)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	for _, p := range []*ua.UA{phone, noPSTN} {
		if err := p.Register(ctx, 600); err != nil {
			t.Fatalf("desk phone REGISTER: %v", err)
		}
	}
	if n := len(a.A.Bindings(deskNumber)); n != 1 {
		t.Fatalf("%d bindings for the desk phone", n)
	}
	alice, _ := newUE("001010000000001")

	// 1. The desk phone dials a national number: out through the carrier
	// in E.164 from the account's number, rated, and cut off after the
	// 2 seconds granted.
	dlg, res, err := phone.Call(ctx, "sip:02079460000@"+voiceDomain)
	if err != nil {
		t.Fatalf("outbound call: %v %+v", err, res)
	}
	inv := carrier.lastInvite()
	if inv == nil || !strings.HasPrefix(inv.RequestURI, "sip:442079460000@") {
		t.Fatalf("the carrier got %v", inv)
	}
	if f := inv.Get(sip.HdrFrom); !strings.Contains(f, deskNumber) {
		t.Fatalf("caller ID to the carrier: %q", f)
	}
	for _, h := range []string{"X-Hyperion-Account", sip.HdrProxyAuthorization, sip.HdrPServedUser} {
		if inv.Get(h) != "" {
			t.Fatalf("%s leaked to the carrier", h)
		}
	}
	select {
	case <-carrier.byes:
	case <-time.After(6 * time.Second):
		t.Fatal("the carrier leg was not cut off when the allowance ran out")
	}
	waitEnded(t, "desk phone after the allowance", dlg.Ended, 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	logb, _ := os.ReadFile(ratingLog)
	lines := strings.Split(strings.TrimSpace(string(logb)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "authorize "+deskNumber+" 442079460000 ") || !strings.HasPrefix(lines[1], "complete ") ||
		!strings.HasSuffix(lines[1], " 2") || strings.Fields(lines[0])[3] != strings.Fields(lines[1])[1] {
		t.Fatalf("rating calls:\n%s", logb)
	}

	// 2. An account without PSTN calling out hears the refusal; nothing
	// reaches the carrier.
	before := carrier.inviteCount()
	refused, res, err := noPSTN.Call(ctx, "sip:02079460000@"+voiceDomain)
	if err != nil {
		t.Fatalf("refused call: %v %+v", err, res)
	}
	waitEnded(t, "refusal announcement", refused.Ended, 15*time.Second)
	if carrier.inviteCount() != before {
		t.Fatal("a call from an account without PSTN reached the carrier")
	}

	// 3. The carrier delivers a call for the desk phone's number.
	rang := make(chan *sip.Message, 2)
	phone.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- inv; return 200, pcmaSDP(41200) })
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + deskNumber + "@127.0.0.1:26060"}
	in.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:441632960000@out.carrier.example>;tag=sw1"},
		{Name: sip.HdrTo, Value: "<sip:" + deskNumber + "@lodestar.example>"}, {Name: sip.HdrCallID, Value: "inbound-1@carrier"},
		{Name: sip.HdrCSeq, Value: "1 INVITE"}, {Name: sip.HdrContact, Value: "<sip:carrier@" + carrier.tr.Local().String() + ">"}}
	in.SetBody("application/sdp", pcmaSDP(41500))
	resp, err := carrier.tr.Do(ctx, in, netip.MustParseAddrPort("127.0.0.1:26060"), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("carrier call to the desk phone: %v %+v", err, resp)
	}
	select {
	case got := <-rang:
		// The desk phone shows the caller with the '+'; the carrier gets
		// its own From back.
		if f := got.Get(sip.HdrFrom); !strings.Contains(f, "<sip:+441632960000@"+voiceDomain+";user=phone>") || !strings.Contains(f, "tag=sw1") {
			t.Fatalf("caller ID at the desk phone: From %q", f)
		}
	default:
		t.Fatal("the desk phone did not ring")
	}
	if f := resp.Get(sip.HdrFrom); f != "<sip:441632960000@out.carrier.example>;tag=sw1" {
		t.Fatalf("the carrier's answer carries From %q", f)
	}
	if d := phone.Dialog("inbound-1@carrier"); d == nil {
		t.Fatal("the desk phone has no dialog for the carrier's call")
	} else if _, err := phone.Hangup(ctx, d); err != nil {
		t.Fatal(err)
	}
	select {
	case bye := <-carrier.byes:
		if to := bye.Get(sip.HdrTo); !strings.Contains(to, "sip:441632960000@out.carrier.example") {
			t.Fatalf("the desk phone's BYE reached the carrier with To %q", to)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the desk phone's BYE did not reach the carrier")
	}

	// 4. A mobile calls the desk phone, and the desk phone calls a mobile.
	mob, res, err := alice.Call(ctx, "tel:+"+deskNumber)
	if err != nil {
		t.Fatalf("mobile to desk phone: %v %+v", err, res)
	}
	_, _ = alice.Hangup(ctx, mob)
	for len(rang) > 0 {
		<-rang
	}
	// The mobile withholds its number for one call (141): the desk phone
	// is shown no one, and is given no identity the network asserts.
	mob, res, err = alice.Call(ctx, "tel:1410"+deskNumber[2:]+";phone-context="+testDomain)
	if err != nil {
		t.Fatalf("mobile to desk phone with 141: %v %+v", err, res)
	}
	select {
	case got := <-rang:
		if f := got.Get(sip.HdrFrom); !strings.Contains(f, "sip:anonymous@anonymous.invalid") {
			t.Fatalf("a withheld caller at the desk phone: From %q", f)
		}
		if got.Has(sip.HdrPAssertedIdentity) || strings.Contains(got.String(), "447700900101") {
			t.Fatalf("the withheld number reached the desk phone:\n%s", got.String())
		}
	default:
		t.Fatal("the desk phone did not ring for the 141 call")
	}
	if f := res.Get(sip.HdrFrom); strings.Contains(f, "anonymous") {
		t.Fatalf("the mobile was answered with From %q", f)
	}
	if bye, err := alice.Hangup(ctx, mob); err != nil || bye.StatusCode != 200 {
		t.Fatalf("mobile BYE after a 141 call: %v %+v", err, bye)
	}
	toMobile, res, err := phone.Call(ctx, "sip:07700900101@"+voiceDomain)
	if err != nil {
		t.Fatalf("desk phone to mobile: %v %+v", err, res)
	}
	if bye, err := phone.Hangup(ctx, toMobile); err != nil || bye.StatusCode != 200 {
		t.Fatalf("desk phone BYE: %v %+v", err, bye)
	}
}
