package app

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// ocCarrier is a carrier that takes part in overload control (RFC 7339):
// it answers calls and, while told to, asks for all of them to be held
// back, in the Via of its answers.
type ocCarrier struct {
	tr       *ua.Transport
	invites  atomic.Int32
	marked   atomic.Int32 // INVITEs whose Via said the sender takes part
	overload atomic.Bool
	asks     atomic.Bool // for credentials (407)
}

func newOCCarrier(t *testing.T) *ocCarrier {
	t.Helper()
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	c := &ocCarrier{tr: tr}
	tr.SetHandler(func(m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			c.invites.Add(1)
			if strings.Contains(m.First(sip.HdrVia), `;oc;oc-algo="loss"`) {
				c.marked.Add(1)
			}
			resp := sip.NewResponse(m, 200, "OK", "oc1")
			asks := c.asks.Load() && !m.Has(sip.HdrProxyAuthorization)
			if asks {
				resp = sip.NewResponse(m, 407, "Proxy Authentication Required", "oc1")
				resp.Set(sip.HdrProxyAuthenticate, `Digest realm="carrier.example", nonce="n", algorithm=MD5, qop="auth"`)
			}
			if c.overload.Load() {
				vias := resp.Values(sip.HdrVia)
				resp.Del(sip.HdrVia)
				resp.Add(sip.HdrVia, strings.Replace(vias[0], `;oc;oc-algo="loss"`, "", 1)+`;oc=100;oc-algo="loss";oc-validity=1500;oc-seq=`+time.Now().Format("150405.000"))
				for _, v := range vias[1:] {
					resp.Add(sip.HdrVia, v)
				}
			}
			if asks {
				_ = tr.Send(resp, m.Recv.Src)
				return
			}
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:carrier@" + tr.Local().String() + ">"})
			resp.SetBody("application/sdp", pcmaSDP(int(tr.Local().Port())))
			_ = tr.Send(resp, m.Recv.Src)
		case sip.MethodAck:
		default:
			tr.Respond(m, 200, "OK", "")
		}
	})
	return c
}

// TestOverloadControlTrunks: with overload control on, calls to a carrier
// say this node takes part; when the carrier asks for fewer, the calls
// held back from it go to the next carrier instead of failing, a call in
// progress still ends properly, and when the carrier's word runs out it
// gets calls again.
func TestOverloadControlTrunks(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	first, second := newOCCarrier(t), newOCCarrier(t)
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Overload = config.Overload{Control: true}
		trunk := func(id string, c *ocCarrier) config.Trunk {
			return config.Trunk{ID: id, Name: id, Enabled: true, Address: c.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}
		}
		cfg.Routing.Trunks = []config.Trunk{trunk("first", first), trunk("second", second)}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"first", "second"}}}
	})
	alice := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	call := func(what string) *ua.Dialog {
		t.Helper()
		dlg, res, err := alice.Call(ctx, "tel:+442079460000")
		if err != nil {
			t.Fatalf("%s: %v %+v", what, err, res)
		}
		return dlg
	}
	hangup := func(what string, d *ua.Dialog) {
		t.Helper()
		if bye, err := alice.Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
			t.Fatalf("%s: BYE %v %+v", what, err, bye)
		}
	}
	hangup("an ordinary call", call("an ordinary call"))
	if first.invites.Load() != 1 || first.marked.Load() != 1 || second.invites.Load() != 0 {
		t.Fatalf("the first carrier should get the call, marked: %d calls, %d marked; second %d", first.invites.Load(), first.marked.Load(), second.invites.Load())
	}
	// The first carrier is overloaded: its answer to this call says so.
	first.overload.Store(true)
	held := call("the call during which the carrier asks for fewer")
	// The next calls are held back from it and go to the second carrier.
	for i := 0; i < 3; i++ {
		hangup("a call held back from the first carrier", call("a call held back from the first carrier"))
	}
	if first.invites.Load() != 2 || second.invites.Load() != 3 {
		t.Fatalf("calls after the carrier asked for fewer: first %d (want 2), second %d (want 3)", first.invites.Load(), second.invites.Load())
	}
	// The call in progress with the overloaded carrier still ends there.
	hangup("the call in progress with the overloaded carrier", held)
	// Its word runs out: it gets calls again.
	first.overload.Store(false)
	time.Sleep(1600 * time.Millisecond)
	hangup("a call after the carrier's word ran out", call("a call after the carrier's word ran out"))
	if first.invites.Load() != 3 {
		t.Fatalf("the first carrier should get calls again: %d", first.invites.Load())
	}
}

// TestEmergencyTranslatedDuringPeerOverload exercises both the route
// precheck and actual forwarding to an overloaded, participating carrier.
func TestEmergencyTranslatedDuringPeerOverload(t *testing.T) {
	first, second := newOCCarrier(t), newOCCarrier(t)
	first.overload.Store(true)
	a, newUE := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
		c.Overload = config.Overload{Control: true}
		c.Routing.Trunks = []config.Trunk{
			{ID: "first", Enabled: true, Address: first.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
			{ID: "second", Enabled: true, Address: second.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
		}
		c.Routing.Rules = []config.Rule{{ID: "outside", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"first", "second"}}}
		c.Emergency.Trunks = []string{"first"}
		c.Emergency.Dial = "999"
	})
	desk := deskPhone(t, a)
	handset, _ := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	call := func(p *ua.UA, to string) {
		t.Helper()
		d, res, err := p.Call(ctx, to)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call %s failed: %v", to, err)
		}
		if bye, e := p.Hangup(ctx, d); e != nil || bye.StatusCode != 200 {
			t.Fatalf("BYE failed: %v", e)
		}
	}
	call(handset, "tel:+442079460000")
	call(handset, "tel:+442079460001")
	if first.invites.Load() != 1 || second.invites.Load() != 1 {
		t.Fatalf("carrier reduction inactive first=%d second=%d", first.invites.Load(), second.invites.Load())
	}
	call(desk, "sip:112@"+voiceDomain)
	call(desk, "sip:999@"+voiceDomain)
	call(handset, "tel:+442079460002")
	if first.invites.Load() != 3 || second.invites.Load() != 2 {
		t.Fatalf("incorrect trunk selection first=%d second=%d", first.invites.Load(), second.invites.Load())
	}
}
