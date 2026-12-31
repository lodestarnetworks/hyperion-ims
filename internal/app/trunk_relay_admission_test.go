package app

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A occupies both pairs of a single dedicated pool. Even when other
// interfaces have spare pairs, B must not go direct, disturb A or leave
// a pending session behind. C must work once the pool is free again.
func TestTrunkRelayAdmission(t *testing.T) {
	for _, strict := range []bool{true, false} {
		name := "legacy"
		if strict {
			name = "required"
		}
		t.Run(name, func(t *testing.T) {
			carrier := newCarrier(t)
			hss := &fakeHSS{}
			hss.start(t)
			const lo = 19340
			a, newUE := startIMS(t, hss, func(c *config.Config) {
				c.SCSCF.Media = "builtin"
				c.PCSCF.Media = "none"
				c.Media.Builtin.Address = "127.0.0.1"
				c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = lo+4, lo+15
				c.Media.Builtin.Interfaces = []config.MediaInterface{
					{Name: "core", Address: "127.0.0.1", PortMin: lo, PortMax: lo + 3},
					{Name: "external", Address: "127.0.0.1", PortMin: lo, PortMax: lo + 3},
				}
				trunk := config.Trunk{ID: "lab", Name: "Test", Address: carrier.tr.Local().String(), Enabled: true, Transport: "udp", AnchorMedia: true, DialFormat: "e164"}
				trunk.RequireMediaRelay = strict
				c.Routing.Trunks = []config.Trunk{trunk}
				c.Routing.Rules = []config.Rule{{ID: "lab", Enabled: true, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"lab"}}}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			alice, bob := newUE("001010000000001"), newUE("001010000000002")
			for _, u := range []*ua.UA{alice, bob} {
				if err := u.Register(ctx, 600); err != nil {
					t.Fatal(err)
				}
			}
			phone, peer := rtpSocket(t), rtpSocket(t)
			alice.MediaPort = portOf(phone)
			carrier.set(func() []byte { return pcmaSDP(portOf(peer)) }, 0)
			relay := a.relay.Load()
			slots := a.Env.Routing().Trunk("lab")
			check := func(want int) {
				t.Helper()
				until := time.Now().Add(2 * time.Second)
				for {
					n, free, total, pools := relay.Capacity()
					live, _ := a.Calls.Count()
					active := slots.Active.Load()
					if n == want && active == int64(want) && free == total-2*want && free > 0 && (want > 0 || live == 0) {
						return
					}
					if time.Now().After(until) {
						t.Fatalf("want %d relayed, got sessions=%d slots=%d live legs=%d pools=%+v", want, n, active, live, pools)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			call := func() (*ua.Dialog, func()) {
				t.Helper()
				dlg, res, err := alice.Call(ctx, "tel:+442079460001")
				if err != nil {
					t.Fatal(err)
				}
				outbound, inbound := sdpTarget(t, res.Body), sdpTarget(t, carrier.lastInvite().Body)
				if outbound.Port() < lo || outbound.Port() > lo+3 || inbound.Port() < lo || inbound.Port() > lo+3 {
					t.Fatalf("unanchored SDP %v %v", outbound, inbound)
				}
				var seq uint16
				return dlg, func() { rtpBetween(t, phone, peer, outbound, inbound, 5, &seq) }
			}
			end := func(u *ua.UA, d *ua.Dialog) {
				t.Helper()
				if resp, err := u.Hangup(ctx, d); err != nil || resp.StatusCode != 200 {
					t.Fatalf("BYE: %v %v", resp, err)
				}
			}
			first, audio := call()
			audio()
			check(1)
			spare, resp, err := bob.Call(ctx, "tel:+442079460002")
			if resp == nil {
				t.Fatal(err)
			}
			got := carrier.inviteCount()
			bypass := a.Env.M.Unanchored.With("scscf", "no_ports").Value()
			t.Logf("B returned %d, carrier INVITEs including A=%d, no_ports bypass=%d", resp.StatusCode, got, bypass)
			if strict {
				if a.Env.M.RelayRejected.With("offer", "no_ports").Value() != 1 {
					t.Fatal("missing relay refusal metric")
				}
				if resp.StatusCode != 503 || got != 1 || err == nil || bypass != 0 {
					t.Error("B must be refused before the carrier is contacted")
					if spare != nil {
						end(bob, spare)
					}
				}
			} else {
				if err != nil || resp.StatusCode != 200 || got != 2 || bypass != 1 {
					t.Fatalf("legacy behaviour changed: %v", err)
				}
				end(bob, spare)
			}
			check(1)
			audio()
			if strict {
				// Removing the policy for new calls must not open this leg.
				reload := a.Env.Cfg().Clone()
				reload.Routing.Trunks[0].RequireMediaRelay = false
				a.Env.SetConfig(reload)
				// A failed renegotiation must preserve the first call.
				update := append(pcmaSDP(portOf(phone)), []byte("m=application 40012 UDP/DTLS/SCTP webrtc-datachannel\r\n")...)
				res, err := alice.Send(ctx, first, sip.MethodUpdate, "application/sdp", update)
				if err != nil || res.StatusCode != 488 {
					t.Fatalf("unsupported UPDATE: %v %v", res, err)
				}
				audio()
				if d, r, err := bob.Call(ctx, "tel:+442079460002"); err != nil || r.StatusCode != 200 {
					t.Fatalf("new call did not pick up rollback: %v %v", r, err)
				} else {
					end(bob, d)
				}
				reload = reload.Clone()
				reload.Routing.Trunks[0].RequireMediaRelay = true
				a.Env.SetConfig(reload)
				check(1)
			}
			end(alice, first)
			check(0)
			third, audio := call()
			audio()
			end(alice, third)
			check(0)
		})
	}
}

// A failed carrier answer must never be forwarded as a successful
// unanchored call, including when the 200 contains a delayed offer.
func TestTrunkRelayRejectedAnswer(t *testing.T) {
	for _, kind := range []string{"early-and-final", "late-offer", "missing"} {
		t.Run(kind, func(t *testing.T) {
			carrier := newCarrier(t)
			ack, bye := make(chan *sip.Message, 4), make(chan *sip.Message, 4)
			repeat := make(chan func(int, string), 1)
			carrier.tr.SetHandler(func(m *sip.Message) {
				switch m.Method {
				case sip.MethodInvite:
					reply := func(code int, tag string) {
						resp := sip.NewResponse(m, code, sip.ReasonPhrase(code), tag)
						resp.Add(sip.HdrContact, "<sip:carrier@"+carrier.tr.Local().String()+">")
						if kind == "missing" {
							resp.Add(sip.HdrRecordRoute, "<sip:edge.example.test;lr>")
						}
						for _, v := range m.Values(sip.HdrRecordRoute) {
							resp.Add(sip.HdrRecordRoute, v)
						}
						if kind != "missing" {
							resp.SetBody("application/sdp", append(pcmaSDP(45500), []byte("m=application 40012 UDP/DTLS/SCTP webrtc-datachannel\r\n")...))
						}
						_ = carrier.tr.Send(resp, m.Recv.Src)
					}
					if kind == "early-and-final" {
						reply(183, "carrier")
						time.Sleep(60 * time.Millisecond)
					}
					select {
					case repeat <- reply:
					default:
					}
					reply(200, "carrier")
				case sip.MethodAck:
					select {
					case ack <- m:
					default:
					}
				case sip.MethodBye:
					carrier.tr.Respond(m, 200, "OK", "")
					select {
					case bye <- m:
					default:
					}
				}
			})
			hss := &fakeHSS{}
			hss.start(t)
			a, newUE := startIMS(t, hss, func(c *config.Config) {
				c.SCSCF.Media = "builtin"
				c.PCSCF.Media = "none"
				c.Media.Builtin.Address = "127.0.0.1"
				c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 19360, 19379
				c.Routing.Trunks = []config.Trunk{{ID: "lab", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", AnchorMedia: true, RequireMediaRelay: true, TopologyHiding: kind == "missing"}}
				c.Routing.Rules = []config.Rule{{ID: "lab", Enabled: true, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"lab"}}}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			u := newUE("001010000000001")
			if err := u.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			var leaked atomic.Bool
			u.OnProvisional = func(m *sip.Message) {
				if len(m.SDP()) != 0 {
					leaked.Store(true)
				}
			}
			var offer []byte
			if kind != "late-offer" {
				offer = pcmaSDP(45502)
			}
			_, res, err := u.InviteBody(ctx, "tel:+442079460001", "application/sdp", offer)
			if res == nil || res.StatusCode != 488 || len(res.SDP()) > 0 || leaked.Load() {
				t.Fatalf("want 488 without raw media, got %v %v", res, err)
			}
			received := func(ch chan *sip.Message, method string) *sip.Message {
				t.Helper()
				select {
				case msg := <-ch:
					return msg
				case <-time.After(2 * time.Second):
					t.Fatalf("missing carrier %s", method)
					return nil
				}
			}
			am, bm := received(ack, "ACK"), received(bye, "BYE")
			as, _, _ := am.CSeq()
			bs, _, _ := bm.CSeq()
			if am.ToTag() != "carrier" || am.ToTag() != bm.ToTag() || am.CallID() != bm.CallID() || as+1 != bs {
				t.Fatal("rejected dialog release used different identifiers")
			}
			if kind == "late-offer" && !strings.Contains(string(am.SDP()), "m=audio 0 ") {
				t.Fatal("failed to decline delayed offer in ACK")
			}
			if kind == "missing" {
				for _, request := range []*sip.Message{am, bm} {
					if rr := request.Values(sip.HdrRoute); len(rr) != 1 || rr[0] != "<sip:edge.example.test;lr>" {
						t.Fatalf("wrong carrier routes on %s: %v", request.Method, rr)
					}
				}
				// A repeat needs the original ACK alone. A new fork is
				// a distinct dialog that must also be released.
				answer := <-repeat
				answer(200, "carrier")
				if got := received(ack, "repeated ACK"); got.Get(sip.HdrVia) != am.Get(sip.HdrVia) {
					t.Fatal("ACK was rebuilt")
				}
				answer(200, "second")
				if received(ack, "fork ACK").ToTag() != "second" || received(bye, "fork BYE").ToTag() != "second" {
					t.Fatal("release repeated or wrong dialog ended")
				}
			}
			eventuallyApp(t, "rejected downstream dialog cleanup", func() bool {
				return a.Calls.LiveCount() == 0 && len(a.relay.Load().Sessions()) == 0 && a.Env.Routing().Trunk("lab").Active.Load() == 0
			})
			if a.Env.M.RelayRejected.With("answer", "sdp").Value() != 1 {
				t.Fatal("answer refusal not counted exactly once")
			}
			if kind == "early-and-final" && a.Env.M.RelayRejected.With("provisional", "sdp").Value() == 0 {
				t.Fatal("provisional SDP was not refused")
			}
		})
	}
}

func TestTrunkRelayBackup(t *testing.T) {
	bad, direct, good := newCarrier(t), newCarrier(t), newCarrier(t)
	bad.mu.Lock()
	bad.reject = 503
	bad.mu.Unlock()
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(c *config.Config) {
		c.SCSCF.Media = "builtin"
		c.PCSCF.Media = "none"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 19380, 19399
		c.Routing.Trunks = []config.Trunk{
			{ID: "primary", Enabled: true, Address: bad.tr.Local().String(), Transport: "udp", AnchorMedia: true, RequireMediaRelay: true},
			{ID: "direct", Enabled: true, Address: direct.tr.Local().String(), Transport: "udp"},
			{ID: "backup", Enabled: true, Address: good.tr.Local().String(), Transport: "udp", AnchorMedia: true}}
		c.Routing.Rules = []config.Rule{{ID: "lab", Enabled: true, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"primary", "direct", "backup"}}}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	u := newUE("001010000000001")
	if err := u.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	phone, peer := rtpSocket(t), rtpSocket(t)
	u.MediaPort = portOf(phone)
	good.set(func() []byte { return pcmaSDP(portOf(peer)) }, 0)
	const to = "tel:+442079460001"
	d, res, err := u.Call(ctx, to)
	if err != nil {
		t.Fatal(err)
	}
	if bad.inviteCount() != 1 || direct.inviteCount() != 0 || good.inviteCount() != 1 {
		t.Fatalf("wrong trunk attempts %d %d %d", bad.inviteCount(), direct.inviteCount(), good.inviteCount())
	}
	var seq uint16
	rtpBetween(t, phone, peer, sdpTarget(t, res.Body), sdpTarget(t, good.lastInvite().Body), 4, &seq)
	if _, err := u.Hangup(ctx, d); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "backup session release", func() bool { return a.Calls.LiveCount() == 0 && len(a.relay.Load().Sessions()) == 0 })
	a.Env.SetAnchors(nil)
	if _, res, err := u.Call(ctx, to); res == nil || res.StatusCode != 503 || err == nil || bad.inviteCount() != 1 || direct.inviteCount() != 0 || good.inviteCount() != 1 {
		t.Fatalf("missing relay should reject locally: %v %v", res, err)
	}
	if a.Env.M.RelayRejected.With("offer", "unavailable").Value() != 1 {
		t.Fatal("missing relay not counted")
	}
}

// brokenRelay stands in for the external control plane. It can reply
// successfully without changing the media endpoint, or fail mid-offer.
type brokenRelay struct {
	media.Anchor
	mode    string
	deletes atomic.Int64
}

func (r *brokenRelay) Name() string { return "external-test" }
func (r *brokenRelay) Offer(ctx context.Context, d media.SDP) ([]byte, error) {
	switch r.mode {
	case "echo":
		return d.Body, nil
	case "empty":
		return nil, nil
	case "timeout":
		<-ctx.Done()
		return d.Body, ctx.Err()
	default:
		return d.Body, context.Canceled
	}
}
func (r *brokenRelay) Delete(context.Context, string) (media.Stats, error) {
	r.deletes.Add(1)
	return media.Stats{}, nil
}
func TestTrunkRelayExternal(t *testing.T) {
	carrier := newCarrier(t)
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(c *config.Config) {
		c.SCSCF.Media = "builtin"
		c.PCSCF.Media = "none"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Routing.Trunks = []config.Trunk{{ID: "lab", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", AnchorMedia: true, RequireMediaRelay: true}}
		c.Routing.Rules = []config.Rule{{ID: "lab", Enabled: true, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"lab"}}}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	u := newUE("001010000000001")
	if err := u.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	original := a.Env.Anchors()
	defer a.Env.SetAnchors(original)
	for i, mode := range []string{"echo", "empty", "cancelled", "timeout"} {
		broken := &brokenRelay{Anchor: original["builtin"], mode: mode}
		a.Env.SetAnchors(map[string]media.Anchor{"builtin": broken})
		if _, resp, err := u.Call(ctx, "tel:+442079460001"); err == nil || resp == nil || resp.StatusCode != 503 || carrier.inviteCount() != 0 {
			t.Fatalf("%s: invalid offer reached carrier or wrong response: %v %v", mode, resp, err)
		}
		eventuallyApp(t, "release "+mode, func() bool {
			return broken.deletes.Load() == 1 && a.Calls.LiveCount() == 0 && a.Env.Routing().Trunk("lab").Active.Load() == 0
		})
		if a.Env.M.RelayRejected.With("offer", "error").Value() != uint64(i+1) {
			t.Fatalf("%s: incorrect rejection count", mode)
		}
	}
}
