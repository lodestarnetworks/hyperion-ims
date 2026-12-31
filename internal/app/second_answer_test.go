package app

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// laterAnswers are the answers to a phone's INVITE after the first.
func laterAnswers(u *ua.UA) chan *sip.Message {
	ch := make(chan *sip.Message, 4)
	u.T.SetLate(func(m *sip.Message) {
		if m.StatusCode == 200 && m.CSeqMethod() == sip.MethodInvite {
			ch <- m
		}
	})
	return ch
}

// dialogOf is a caller's dialog with a phone that has answered as well.
func dialogOf(res *sip.Message) *ua.Dialog {
	to, _ := sip.ParseAddr(res.First(sip.HdrContact))
	d := &ua.Dialog{CallID: res.CallID(), RemoteTag: res.ToTag(), Local: res.Get(sip.HdrFrom), Remote: res.Get(sip.HdrTo),
		Target: to.URI.String(), RouteSet: slices.Clone(res.Values(sip.HdrRecordRoute)), CSeq: 1, Ended: make(chan struct{})}
	slices.Reverse(d.RouteSet)
	return d
}

func acknowledge(t *testing.T, u *ua.UA, d *ua.Dialog) {
	t.Helper()
	m := proxy.NewRequest(sip.MethodAck, d.Target, d.Local, d.Remote, d.CallID, d.CSeq)
	for _, r := range d.RouteSet {
		m.Add(sip.HdrRoute, r)
	}
	m.Prepend(sip.HdrVia, sip.FormatVia("UDP", u.T.Local().Addr().String(), int(u.T.Local().Port()), sip.NewBranch(), true))
	if err := u.T.Send(m, u.Cfg.PCSCF); err != nil {
		t.Error(err)
	}
}

// silent checks that a phone hears nothing any more.
func silent(t *testing.T, c *net.UDPConn, who string) {
	t.Helper()
	b := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := c.ReadFromUDPAddrPort(b); err == nil {
		t.Errorf("%s got %d bytes of a call that it is not in", who, n)
	}
}

// TestTwoPhonesAnswer: a carrier has two phones ring for a number, and both answer.
// The caller acknowledges both, keeps one and hangs up the other (RFC 3261
// §13.2.2.4). The call goes on with the one that is left, with its leg, its credit,
// its place at the trunk and its audio, and is over with that one. The carrier gets
// each hang-up as it knows the call.
func TestTwoPhonesAnswer(t *testing.T) {
	const second, leg = "second", "orig to " + legsOne + " answered through carrier, charged"
	for _, tc := range []struct {
		name, over, left string // the phone whose call ends first, and the one that is left
		callee, direct   bool   // that phone hangs up, not the caller; no relay
		soon             bool   // the caller's hang-up overtakes its ACK of the second
	}{
		{name: "the caller hangs up the second", over: second, left: legsOne},
		{name: "the caller hangs up the second, no relay", over: second, left: legsOne, direct: true},
		{name: "the caller hangs up the first", over: legsOne, left: second},
		{name: "the caller hangs up the first at once", over: legsOne, left: second, soon: true},
		{name: "the first phone hangs up", over: legsOne, left: second, callee: true},
		{name: "the second is not acknowledged", over: legsOne},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			relays := 2
			g := newLegsRig(t, ctx, func(c *config.Config) {
				c.PCSCF.Media = "builtin"
				if tc.direct {
					c.PCSCF.Media, c.Routing.Trunks[0].AnchorMedia, relays = "none", false, 0
				}
			})
			phone, far := rtpSocket(t), map[string]*net.UDPConn{legsOne: rtpSocket(t), second: rtpSocket(t)}
			g.alice.MediaSDP, g.alice.MediaPort = pcmaSDP, portOf(phone)
			g.carrier.sdp = func(string) []byte { return pcmaSDP(portOf(far[legsOne])) }
			later, answered := laterAnswers(g.alice), make(chan *sip.Message, 1)
			got := make(chan *ua.Dialog, 1)
			go func() {
				d, res, _ := g.alice.Call(ctx, "tel:+"+legsOne)
				answered <- res
				got <- d
			}()
			g.carrier.say(t, legsOne, 200)
			res, d := <-answered, <-got
			if d == nil {
				t.Fatal("the call was not connected")
			}
			g.carrier.also(legsOne, second, pcmaSDP(portOf(far[second])))
			other := next(t, later, "answer of the second phone")
			if a, b := sdpTarget(t, res.Body), sdpTarget(t, other.Body); (a == b) == tc.direct {
				t.Errorf("the caller's audio goes to %v for the first phone, and to %v for the second", a, b)
			}
			dialogs := map[string]*ua.Dialog{legsOne: d, second: dialogOf(other)}
			if tc.left != "" && !tc.soon {
				acknowledge(t, g.alice, dialogs[second])
			}
			eventuallyApp(t, "the ACK", func() bool {
				return g.carrier.look(legsOne).acked && (tc.left == "" || tc.soon || g.carrier.look(second).acked)
			})
			var seq uint16
			toFar, toPhone := sdpTarget(t, res.Body), sdpTarget(t, g.carrier.look(legsOne).inv.Body)
			talk := func(who string) {
				t.Helper()
				if !tc.direct {
					rtpBetween(t, phone, far[who], toFar, toPhone, 10, &seq)
				}
			}
			if !tc.soon {
				talk(legsOne)
			}
			hangUp := func(who string, callee bool) {
				t.Helper()
				var res *sip.Message
				if callee {
					res = g.carrier.hangUp(ctx, who)
				} else {
					res, _ = g.alice.Hangup(ctx, dialogs[who])
				}
				if statusOf(res) != "200 OK" {
					t.Errorf("the hang-up of %s got %s", who, statusOf(res))
				}
				time.Sleep(50 * time.Millisecond) // the answer can be faster than the leg's end
			}
			if tc.soon {
				time.AfterFunc(20*time.Millisecond, func() { acknowledge(t, g.alice, dialogs[second]) })
			}
			hangUp(tc.over, tc.callee)
			if tc.left != "" {
				if live, sessions := g.legs(g.Calls.Live()), g.sessions(); !slices.Equal(live, []string{leg}) || sessions != "credit 1 begun 0 closed, accounting 1 begun 0 closed" {
					t.Errorf("the call goes on with %q, %s", live, sessions)
				}
				if n, taken := len(g.relay.Load().Sessions()), g.S.Routing().Trunk("carrier").Active.Load(); n != relays || taken != 1 {
					t.Errorf("the call goes on with %d relay sessions and %d places at the trunk, want %d and 1", n, taken, relays)
				}
				talk(tc.left)
				silent(t, far[tc.over], tc.over)
				hangUp(tc.left, false)
			}
			eventuallyApp(t, "the call over", func() bool {
				return len(g.Calls.Live()) == 0 && len(g.relay.Load().Sessions()) == 0 && g.S.Routing().Trunk("carrier").Active.Load() == 0 &&
					g.sessions() == "credit 1 begun 1 closed, accounting 1 begun 1 closed"
			})
			g.recorded(t, strings.Replace(leg, "answered", "ended", 1))
			for _, who := range []string{legsOne, second} {
				eventuallyApp(t, "the end of the call at "+who, func() bool { return tc.callee && who == tc.over || g.carrier.look(who).ended })
				if k := g.carrier.look(who); len(k.refused) > 0 {
					t.Errorf("%s refused %q", who, k.refused)
				}
			}
		})
	}
}

// TestAnswerThatComesTooLate: a phone at the carrier answers as it is given up,
// when the caller has hung up already, or talks to somebody else. The core hangs that
// phone up by itself, and the caller does not hear of it: nothing is left that would
// translate its hang-up for the carrier.
func TestAnswerThatComesTooLate(t *testing.T) {
	late := func(t *testing.T, g *legsRig, later chan *sip.Message, who string, relays int) {
		t.Helper()
		eventuallyApp(t, "the end of the late answer", func() bool { k := g.carrier.look(who); return k.acked && k.ended })
		if k := g.carrier.look(who); len(k.refused) > 0 {
			t.Errorf("the carrier refused %q", k.refused)
		}
		if len(later) > 0 {
			t.Error("the caller got the late answer")
		}
		if n := len(g.relay.Load().Sessions()); n != relays {
			t.Errorf("%d relay sessions, want %d", n, relays)
		}
	}
	t.Run("the caller has hung up", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		g := newLegsRig(t, ctx, nil)
		later, got := laterAnswers(g.alice), make(chan *ua.Dialog, 1)
		go func() {
			d, _, _ := g.alice.Call(ctx, "tel:+"+legsOne)
			got <- d
		}()
		g.carrier.say(t, legsOne, 200)
		d := <-got
		if d == nil {
			t.Fatal("the call was not connected")
		}
		if res, err := g.alice.Hangup(ctx, d); statusOf(res) != "200 OK" {
			t.Fatalf("the hang-up got %s %v", statusOf(res), err)
		}
		eventuallyApp(t, "the call over", func() bool { return len(g.Calls.Live()) == 0 })
		g.carrier.also(legsOne, "second", pcmaSDP(41600))
		late(t, g, later, "second", 0)
	})
	t.Run("another number has answered", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		(&forkingServer{numbers: []string{legsOne, legsTwo}}).start(t)
		g := newLegsRig(t, ctx, func(c *config.Config) { c.SCSCF.ISC.Enabled = true })
		later, got := laterAnswers(g.alice), g.call(ctx)
		eventuallyApp(t, "both numbers ringing", func() bool { return g.carrier.look(legsOne).inv != nil && g.carrier.look(legsTwo).inv != nil })
		// The call's own leg is that of the number which came back first.
		first, other := legsOne, legsTwo
		for _, c := range g.Calls.LegsOf("scscf", g.carrier.look(legsOne).inv.CallID()) {
			if c.Callee == "tel:+"+legsOne {
				first, other = legsTwo, legsOne
			}
		}
		g.carrier.mu.Lock()
		g.carrier.slow = first
		g.carrier.mu.Unlock()
		g.carrier.say(t, other, 200)
		d := <-got
		if d == nil {
			t.Fatal("the call was not connected")
		}
		g.carrier.say(t, first, 200)
		late(t, g, later, first, 1)
		want := []string{"orig to " + bobPhone + " answered, charged", "orig to " + other + " answered through carrier within orig"}
		if slices.Sort(want); !slices.Equal(g.legs(g.Calls.Live()), want) {
			t.Errorf("the legs are %q, want %q", g.legs(g.Calls.Live()), want)
		}
		if res, err := g.alice.Hangup(ctx, d); statusOf(res) != "200 OK" {
			t.Errorf("the hang-up got %s %v", statusOf(res), err)
		}
		eventuallyApp(t, "the call over", func() bool {
			return len(g.Calls.Live()) == 0 && len(g.relay.Load().Sessions()) == 0 && g.S.Routing().Trunk("carrier").Active.Load() == 0
		})
	})
}

// TestTwoDevicesAnswer: a carrier calls a subscriber with two devices, and both
// answer. The carrier keeps one and hangs up the other.
func TestTwoDevicesAnswer(t *testing.T) {
	for _, keeps := range []string{"first", "second"} {
		t.Run("the carrier keeps the "+keeps, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			g := newLegsRig(t, ctx, func(c *config.Config) { c.PCSCF.Media = "builtin" })
			rtp, asked, answer := map[string]*net.UDPConn{}, map[string]chan *sip.Message{}, map[string]chan bool{}
			ring := func(name string, u *ua.UA) {
				rtp[name], asked[name], answer[name] = rtpSocket(t), make(chan *sip.Message, 1), make(chan bool, 1)
				port, inv, now := portOf(rtp[name]), asked[name], answer[name]
				u.SetOnInvite(func(_ *ua.Dialog, m *sip.Message) (int, []byte) {
					inv <- m
					<-now
					return 200, pcmaSDP(port)
				})
			}
			other := g.phone("001010000000001")
			other.Cfg.ContactParams = ";reg-id=2"
			if err := other.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			ring("first", g.alice)
			ring("second", other)
			acked := make(chan *sip.Message, 1)
			other.SetOnAck(func(m *sip.Message) { acked <- m })
			tr, err := ua.Listen("127.0.0.2:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(tr.Close)
			carrier, err := ua.New(tr, ua.Config{IMSI: "441632960000", Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort("127.0.0.1:26060")})
			if err != nil {
				t.Fatal(err)
			}
			far := rtpSocket(t)
			carrier.MediaSDP, carrier.MediaPort = pcmaSDP, portOf(far)
			later, answered := laterAnswers(carrier), make(chan *sip.Message, 1)
			got := make(chan *ua.Dialog, 1)
			go func() {
				d, res, _ := carrier.Call(ctx, "sip:"+alicePhone+"@127.0.0.1:26060")
				answered <- res
				got <- d
			}()
			invites := map[string]*sip.Message{"first": next(t, asked["first"], "call at the first device"), "second": next(t, asked["second"], "call at the second device")}
			answer["first"] <- true
			res, d := <-answered, <-got
			if d == nil {
				t.Fatalf("the call was not connected: %s", statusOf(res))
			}
			answer["second"] <- true
			also := next(t, later, "answer of the second device")
			if a, b := sdpTarget(t, res.Body), sdpTarget(t, also.Body); a != b {
				t.Errorf("the carrier's audio goes to %v for the first device, and to %v for the second", a, b)
			}
			dialogs := map[string]*ua.Dialog{"first": d, "second": dialogOf(also)}
			acknowledge(t, carrier, dialogs["second"])
			next(t, acked, "ACK at the second device")
			live := g.legs(g.Calls.Live())
			var seq uint16
			rtpBetween(t, far, rtp["first"], sdpTarget(t, res.Body), sdpTarget(t, invites["first"].Body), 10, &seq)
			over := map[string]string{"first": "second", "second": "first"}[keeps]
			if res, err := carrier.Hangup(ctx, dialogs[over]); statusOf(res) != "200 OK" {
				t.Fatalf("the hang-up of the %s device got %s %v", over, statusOf(res), err)
			}
			time.Sleep(50 * time.Millisecond) // the answer can be faster than the leg's end
			if now := g.legs(g.Calls.Live()); !slices.Equal(now, live) || len(now) == 0 {
				t.Errorf("the call goes on with %q, and had %q", now, live)
			}
			if n := len(g.relay.Load().Sessions()); n != 2 {
				t.Errorf("the call goes on with %d relay sessions, want 2", n)
			}
			rtpBetween(t, far, rtp[keeps], sdpTarget(t, res.Body), sdpTarget(t, invites[keeps].Body), 10, &seq)
			silent(t, rtp[over], "the "+over+" device")
			if res, err := carrier.Hangup(ctx, dialogs[keeps]); statusOf(res) != "200 OK" {
				t.Errorf("the hang-up of the %s device got %s %v", keeps, statusOf(res), err)
			}
			eventuallyApp(t, "the call over", func() bool { return len(g.Calls.Live()) == 0 && len(g.relay.Load().Sessions()) == 0 })
		})
	}
}
