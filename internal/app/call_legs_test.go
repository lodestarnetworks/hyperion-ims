package app

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Two numbers of the carrier in these tests, and one that no trunk takes.
const (
	legsOne, legsTwo, legsNoTrunk = "442079460001", "442079460002", "443301234567"
)

// numberCarrier is a carrier that lets each number ring until a test says what
// becomes of it. It asks for credentials, and holds the requests of a call to the
// identity and the sequence numbers that its INVITE had, as a carrier does.
type numberCarrier struct {
	tr    *ua.Transport
	sdp   func(dir string) []byte
	over  func(callID string) // is told of a BYE
	slow  string              // a number that goes on ringing for a moment when it is given up
	mu    sync.Mutex
	calls map[string]*numberCall // by the number called
}

type numberCall struct {
	name    string       // of the phone, in its tag and Contact: the number, if it is the only one there
	inv     *sip.Message // the INVITE with credentials
	seq     uint32
	said    int  // the final answer
	acked   bool // the answer
	ended   bool // by a BYE
	refused []string
}

func newNumberCarrier(t *testing.T, at string) *numberCarrier {
	t.Helper()
	tr, err := ua.Listen(at)
	if err != nil {
		t.Skipf("cannot bind %s: %v", at, err)
	}
	t.Cleanup(tr.Close)
	c := &numberCarrier{tr: tr, calls: map[string]*numberCall{}, over: func(string) {}}
	c.sdp = func(string) []byte { return pcmaSDP(41500) }
	tr.SetHandler(c.handle)
	return c
}

// reply answers the INVITE of a number. c.mu is held.
func (c *numberCarrier) reply(k *numberCall, code int) {
	r := sip.NewResponse(k.inv, code, "", k.name)
	for _, v := range k.inv.GetAll(sip.HdrRecordRoute) {
		r.Add(sip.HdrRecordRoute, v)
	}
	r.Add(sip.HdrContact, "<sip:"+k.name+"@"+c.tr.Local().String()+">")
	if code == 200 {
		r.SetBody("application/sdp", c.sdp("sendrecv"))
	}
	_ = c.tr.Send(r, k.inv.Recv.Src)
}

func (c *numberCarrier) handle(m *sip.Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u, _ := sip.ParseURI(m.RequestURI)
	k := c.calls[u.User]
	seq, _, _ := m.CSeq()
	switch {
	case m.Method == sip.MethodInvite && m.ToTag() == "":
		if !m.Has(sip.HdrProxyAuthorization) {
			r := sip.NewResponse(m, 407, "Proxy Authentication Required", "carrier")
			r.Set(sip.HdrProxyAuthenticate, `Digest realm="carrier.example", nonce="n", algorithm=MD5, qop="auth"`)
			_ = c.tr.Send(r, m.Recv.Src)
		} else if k == nil {
			k = &numberCall{name: u.User, inv: m, seq: seq}
			c.calls[u.User] = k
			c.reply(k, 180)
		}
	case k == nil:
	case m.Method == sip.MethodAck:
		if k.said != 200 || m.ToTag() != u.User { // of the request for credentials
			return
		}
		if seq == k.seq {
			k.acked = true
		} else if seq < k.seq { // a higher one is that of a hold
			k.refused = append(k.refused, fmt.Sprintf("ACK with number %d, not %d", seq, k.seq))
		}
	case m.Method == sip.MethodCancel:
		_ = c.tr.Send(sip.NewResponse(m, 200, "OK", "carrier"), m.Recv.Src)
		if k.said == 0 && k.name != c.slow {
			k.said = 487
			c.reply(k, 487)
		}
	default:
		if seq <= k.seq && !k.ended || m.Get(sip.HdrFrom) != k.inv.Get(sip.HdrFrom) {
			k.refused = append(k.refused, fmt.Sprintf("%s with number %d from %s", m.Method, seq, m.Get(sip.HdrFrom)))
			_ = c.tr.Send(sip.NewResponse(m, 500, "Out of order", ""), m.Recv.Src)
			return
		}
		r := sip.NewResponse(m, 200, "OK", "")
		switch {
		case m.Method == sip.MethodBye && !k.ended:
			k.ended = true
			c.over(m.CallID())
		case m.Method == sip.MethodInvite: // a hold
			r.Add(sip.HdrContact, "<sip:"+u.User+"@"+c.tr.Local().String()+">")
			r.SetBody("application/sdp", c.sdp("recvonly"))
		}
		_ = c.tr.Send(r, m.Recv.Src)
	}
}

// look reads a number's call.
func (c *numberCarrier) look(number string) (k numberCall) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if x := c.calls[number]; x != nil {
		k = *x
	}
	return k
}

// say gives the final answer for a number once it rings.
func (c *numberCarrier) say(t *testing.T, number string, code int) {
	t.Helper()
	eventuallyApp(t, "the carrier's phone "+number+" ringing", func() bool { return c.look(number).inv != nil })
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls[number].said = code
	c.reply(c.calls[number], code)
}

// also has another phone at a number answer the same call.
func (c *numberCarrier) also(number, name string, sdp []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := &numberCall{name: name, inv: c.calls[number].inv, seq: c.calls[number].seq, said: 200}
	c.calls[name], c.sdp = k, func(string) []byte { return sdp }
	c.reply(k, 200)
}

// hangUp has the phone at a number end its call, and returns the answer.
func (c *numberCarrier) hangUp(ctx context.Context, number string) *sip.Message {
	k := c.look(number)
	to, _ := sip.ParseAddr(k.inv.First(sip.HdrContact))
	m := &sip.Message{Method: sip.MethodBye, RequestURI: to.URI.String()}
	m.Add(sip.HdrMaxForwards, "70")
	for _, v := range k.inv.Values(sip.HdrRecordRoute) {
		m.Add(sip.HdrRoute, v)
	}
	m.Add(sip.HdrFrom, k.inv.Get(sip.HdrTo)+";tag="+number)
	m.Add(sip.HdrTo, k.inv.Get(sip.HdrFrom))
	m.Add(sip.HdrCallID, k.inv.CallID())
	m.Add(sip.HdrCSeq, "1 BYE")
	res, _ := c.tr.Do(ctx, m, k.inv.Recv.Src, nil)
	return res
}

// legsRig is one server with an application server, whose calls to the carrier go
// through a trunk with credentials and a relay, and are charged.
type legsRig struct {
	*App
	hss     *fakeHSS
	carrier *numberCarrier
	phone   func(imsi string) *ua.UA
	alice   *ua.UA // calls bob
	carol   *ua.UA
	answer  chan struct{} // has carol answer
}

func newLegsRig(t *testing.T, ctx context.Context, tweak func(c *config.Config)) *legsRig {
	t.Helper()
	g := &legsRig{hss: &fakeHSS{}, carrier: newNumberCarrier(t, "127.0.0.2:0"), answer: make(chan struct{}, 1)}
	g.hss.grant.Store(600)
	g.hss.start(t)
	a, phone := startIMS(t, g.hss, func(c *config.Config) {
		chargedCore(c)
		c.Cluster.RecoverCharging = false
		c.Listeners = append(c.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:27060"})
		c.TAS.Enabled, c.TAS.Listeners = true, []string{"t"}
		c.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 46000, PortMax: 46999, Codecs: []string{"PCMA"}}
		c.SCSCF.Media, c.Media.Builtin.Address = "builtin", "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 34000, 34099
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: g.carrier.tr.Local().String(), Transport: "udp",
			Username: "u", Password: "p", AnchorMedia: true, MaxCalls: 4, InboundIPs: []string{"127.0.0.2/32"}}, {ID: "off", Name: "Off", Address: "127.0.0.2:5999"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"carrier"},
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}}, {ID: "off", Name: "Off", Enabled: true, Priority: 50, Action: "route", Trunks: []string{"off"},
			Match: config.Match{Direction: "originating", Prefixes: []string{"4433"}}}}
		if tweak != nil {
			tweak(c)
		}
	})
	g.App, g.phone, g.alice, g.carol = a, phone, phone("001010000000001"), phone("001010000000003")
	g.carol.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) {
		<-g.answer
		return 200, pcmaSDP(41700)
	})
	t.Cleanup(func() { close(g.answer) })
	for _, u := range []*ua.UA{g.alice, phone("001010000000002"), g.carol} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

// legs describes the S-CSCF's live legs, or those of the call that has ended.
func (g *legsRig) legs(list []calls.Call) (out []string) {
	for _, c := range list {
		if c.Function != "scscf" {
			continue
		}
		s := fmt.Sprintf("%s to %s %s", c.Leg, strings.TrimPrefix(c.Callee, "tel:+"), c.State)
		if c.State == "failed" {
			s += fmt.Sprintf(" %d", c.Code)
		}
		if c.Trunk != "" {
			s += " through " + c.Trunk
		}
		if c.Within != "" {
			s += " within orig"
			if c.Within != calls.Key("scscf", c.CallID, "orig") {
				s += " of another call"
			}
		}
		if c.Charged {
			s += ", charged"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// sessions counts the credit and accounting sessions begun, and those closed.
func (g *legsRig) sessions() string {
	n := map[string]int{}
	for _, app := range []string{"Ro", "Rf"} {
		for _, c := range g.hss.chargesOf(app) {
			n[fmt.Sprint(app, c.Type)]++
		}
	}
	return fmt.Sprintf("credit %d begun %d closed, accounting %d begun %d closed", n["Ro1"], n["Ro3"], n["Rf2"], n["Rf4"])
}

// recorded checks the S-CSCF's records.
func (g *legsRig) recorded(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	for until := time.Now().Add(5 * time.Second); !slices.Equal(g.legs(g.Calls.Recent(20, "")), want); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("the records are\n  %s\nwant\n  %s", strings.Join(g.legs(g.Calls.Recent(20, "")), "\n  "), strings.Join(want, "\n  "))
		}
	}
}

// call has alice call bob, and returns what she gets in the end.
func (g *legsRig) call(ctx context.Context) <-chan *ua.Dialog {
	got := make(chan *ua.Dialog, 1)
	go func() {
		d, _, _ := g.alice.Call(ctx, "tel:+"+bobPhone)
		got <- d
	}()
	return got
}

// check compares what the S-CSCF has of the call while the parties talk, and then
// has alice hang up. through is the carrier's number that answered, or "".
func (g *legsRig) check(t *testing.T, ctx context.Context, d *ua.Dialog, through string, live, records []string, sessions string) {
	t.Helper()
	slices.Sort(live)
	defer func() {
		if t.Failed() && through != "" {
			t.Logf("the carrier has refused %q", g.carrier.look(through).refused)
		}
	}()
	eventuallyApp(t, "the ACK of the carrier's answer", func() bool { return through == "" || g.carrier.look(through).acked })
	for until := time.Now().Add(5 * time.Second); !slices.Equal(g.legs(g.Calls.Live()), live) || g.sessions() != sessions; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("while they talk: %s; the legs are\n  %s\nwant %s and\n  %s", g.sessions(), strings.Join(g.legs(g.Calls.Live()), "\n  "), sessions, strings.Join(live, "\n  "))
		}
	}
	// Another number's leg gives back what it had a moment after it has gone.
	want := min(len(through), 1)
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		relays, taken := len(g.relay.Load().Sessions()), int(g.S.Routing().Trunk("carrier").Active.Load())
		if relays == want && taken == want {
			break
		}
		if time.Now().After(until) {
			t.Errorf("while they talk: %d relay sessions and %d places at the trunk, want %d of each", relays, taken, want)
			break
		}
	}
	if res, err := g.alice.Hangup(ctx, d); statusOf(res) != "200 OK" {
		t.Errorf("the hang-up got %s %v", statusOf(res), err)
	}
	if k := g.carrier.look(through); through != "" && (!k.ended || len(k.refused) > 0) {
		t.Errorf("the carrier: call ended %v, refused %q", k.ended, k.refused)
	}
	eventuallyApp(t, "the call over", func() bool {
		return len(g.Calls.Live()) == 0 && len(g.relay.Load().Sessions()) == 0 && g.S.Routing().Trunk("carrier").Active.Load() == 0
	})
	g.recorded(t, records...)
	eventuallyApp(t, "every session closed", func() bool {
		var a, b, c, d int
		_, err := fmt.Sscanf(g.sessions(), "credit %d begun %d closed, accounting %d begun %d closed", &a, &b, &c, &d)
		return err == nil && a == b && c == d
	})
}

// TestNumberThatRingsTwo: a subscriber's number rings two others, at once or one
// after the other. One comes to nothing in any of the ways that it can, and the
// other answers. The call goes on as any other: with a leg of the number that
// answered, its relay and its place at the trunk, and charged to its end, once. The
// other number has a record of its own.
func TestNumberThatRingsTwo(t *testing.T) {
	const orig = "orig to " + bobPhone + " "
	for _, tc := range []struct {
		name, other string
		code        int // what the carrier says for the other number: 0 for nothing
		record      string
	}{
		{"no trunk takes the other", legsNoTrunk, 0, legsNoTrunk + " failed 503"},
		{"the other is busy", legsOne, 486, legsOne + " failed 486 through carrier"},
		{"the other is out of order", legsOne, 503, legsOne + " failed 503 through carrier"},
		{"the other rings", legsOne, 0, legsOne + " failed 487 through carrier"},
	} {
		for _, who := range []string{legsTwo, carolPhone} {
			for _, turns := range []bool{false, true} {
				if turns && tc.record == legsOne+" failed 487 through carrier" {
					continue // it would ring for its whole turn
				}
				t.Run(fmt.Sprintf("%s, %s answers, in turn %v", tc.name, map[string]string{legsTwo: "a phone at the carrier", carolPhone: "a mobile"}[who], turns), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
					defer cancel()
					g := newLegsRig(t, ctx, nil)
					setServices(t, g.App, bobPhone, func(s *tas.Services) {
						s.Alerting.Members, s.Alerting.Sequential = []string{"+" + tc.other, "+" + who}, turns
					})
					got := g.call(ctx)
					if tc.code != 0 {
						g.carrier.say(t, tc.other, tc.code)
					}
					if !strings.Contains(tc.record, "487") {
						eventuallyApp(t, "the end of the other number's leg", func() bool {
							return slices.ContainsFunc(g.legs(g.Calls.Recent(20, "")), func(s string) bool { return strings.Contains(s, tc.record) })
						})
					} else {
						eventuallyApp(t, "the other number ringing", func() bool { return g.carrier.look(tc.other).inv != nil })
					}
					through, live := "", []string{orig + "answered, charged", "orig to " + who + " answered within orig"}
					if who == legsTwo {
						through, live[1] = who, "orig to "+who+" answered through carrier within orig"
						g.carrier.say(t, who, 200)
					} else {
						live = append(live, "term to "+who+" answered")
						g.answer <- struct{}{}
					}
					d := <-got
					if d == nil {
						t.Fatal("the call was not connected")
					}
					records := []string{"orig to " + tc.record + " within orig"}
					for _, l := range live {
						records = append(records, strings.Replace(l, "answered", "ended", 1))
					}
					g.check(t, ctx, d, through, live, records, "credit 1 begun 0 closed, accounting 1 begun 0 closed")
				})
			}
		}
	}
}

// TestEndOfACallToANumberThatRingsTwo: such a call, or one that is only forwarded,
// ends for both parties, whoever ends it: the phone at the carrier, an operator who
// ends any of its legs, or the credit.
func TestEndOfACallToANumberThatRingsTwo(t *testing.T) {
	for _, tc := range []struct {
		name, scope string
		forwarded   bool
		spent       bool                                                    // two seconds of credit, and no more
		end         func(g *legsRig, ctx context.Context, id string) string // what it got
		want        string
		by          string
	}{
		{name: "the carrier", want: "200 OK", by: "callee"},
		{name: "the carrier, forwarded", forwarded: true, want: "200 OK", by: "callee"},
		{name: "an operator, the caller's leg", want: "200 200 <nil>", by: "operator", end: func(g *legsRig, _ context.Context, id string) string {
			a, b, err := g.EndCall(calls.Key("scscf", id, "orig"), "pat")
			return fmt.Sprint(a, b, err)
		}},
		{name: "an operator, the leg of the number", want: "200 200 <nil>", by: "operator", end: func(g *legsRig, _ context.Context, id string) string {
			for _, c := range g.Calls.LegsOf("scscf", id) {
				if c.Within != "" {
					a, b, err := g.EndCall(c.Key, "pat")
					return fmt.Sprint(a, b, err)
				}
			}
			return "no leg"
		}},
		{name: "an operator, forwarded", forwarded: true, want: "200 200 <nil>", by: "operator", end: func(g *legsRig, _ context.Context, id string) string {
			a, b, err := g.EndCall(calls.Key("scscf", id, "orig"), "pat")
			return fmt.Sprint(a, b, err)
		}},
		{name: "the credit of the call", spent: true, by: "ocs"},
		{name: "the credit of the number", spent: true, by: "ocs", scope: "offnet"},
		{name: "the credit, forwarded", spent: true, by: "ocs", forwarded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			g := newLegsRig(t, ctx, func(c *config.Config) { c.SCSCF.Charging.Scope = cmp.Or(tc.scope, "all") })
			if tc.spent {
				g.hss.grant.Store(0)
			}
			setServices(t, g.App, bobPhone, func(s *tas.Services) {
				if tc.forwarded {
					s.Forwarding.Unconditional = "+" + legsTwo
				} else {
					s.Alerting.Members = []string{"+" + legsOne, "+" + legsTwo}
				}
			})
			got := g.call(ctx)
			if !tc.forwarded {
				eventuallyApp(t, "the other number ringing", func() bool { return g.carrier.look(legsOne).inv != nil })
			}
			g.carrier.say(t, legsTwo, 200)
			d := <-got
			if d == nil {
				t.Fatal("the call was not connected")
			}
			eventuallyApp(t, "the ACK of the carrier's answer", func() bool { return g.carrier.look(legsTwo).acked })
			eventuallyApp(t, "the end of the other number's leg", func() bool { return tc.forwarded || len(g.Calls.Recent(20, "")) > 0 })
			saw := ""
			switch {
			case tc.end != nil:
				saw = tc.end(g, ctx, d.CallID)
			case !tc.spent:
				saw = statusOf(g.carrier.hangUp(ctx, legsTwo))
			}
			if saw != tc.want {
				t.Errorf("the end got %q, want %q", saw, tc.want)
			}
			select {
			case <-d.Ended:
			case <-time.After(8 * time.Second):
				t.Error("the caller was not told")
			}
			if tc.by != "callee" {
				eventuallyApp(t, "the BYE at the carrier", func() bool { return g.carrier.look(legsTwo).ended })
			}
			eventuallyApp(t, "the call over", func() bool {
				return len(g.Calls.Live()) == 0 && len(g.relay.Load().Sessions()) == 0 && g.S.Routing().Trunk("carrier").Active.Load() == 0
			})
			if k := g.carrier.look(legsTwo); len(k.refused) > 0 {
				t.Errorf("the carrier refused %q", k.refused)
			}
			var by []string
			want := map[bool]int{true: 1, false: 2}[tc.forwarded]
			eventuallyApp(t, "the records", func() bool { // each is written once its leg's credit is closed
				by = nil
				for _, c := range g.Calls.Recent(20, d.CallID) {
					if c.State == "ended" && c.Function == "scscf" {
						by = append(by, c.EndedBy)
					}
				}
				return len(by) >= want
			})
			if len(by) != want || !slices.Contains(by, tc.by) {
				t.Errorf("the records of an answered call say that it was ended by %q; want %d records, one of them by the %s", by, want, tc.by)
			}
			eventuallyApp(t, "every session closed", func() bool {
				var a, b, c, d int
				_, err := fmt.Sscanf(g.sessions(), "credit %d begun %d closed, accounting %d begun %d closed", &a, &b, &c, &d)
				return err == nil && a > 0 && a == b && c == 1 && d == 1
			})
		})
	}
}

// TestNumberThatRingsTwoChargedOffNet: only calls that leave the network are
// charged. Each number outside that rings has credit of its own, and only that of
// the one that answers stays.
func TestNumberThatRingsTwoChargedOffNet(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	g := newLegsRig(t, ctx, func(c *config.Config) { c.SCSCF.Charging.Scope = "offnet" })
	setServices(t, g.App, bobPhone, func(s *tas.Services) { s.Alerting.Members = []string{"+" + legsOne, "+" + legsTwo} })
	got := g.call(ctx)
	eventuallyApp(t, "both numbers ringing", func() bool { return g.carrier.look(legsOne).inv != nil && g.carrier.look(legsTwo).inv != nil })
	g.carrier.say(t, legsTwo, 200)
	d := <-got
	if d == nil {
		t.Fatal("the call was not connected")
	}
	const one, two = "orig to " + legsOne + " failed 487 through carrier within orig, charged", "orig to " + legsTwo + " answered through carrier within orig, charged"
	eventuallyApp(t, "the credit for the other number given back", func() bool { return strings.HasPrefix(g.sessions(), "credit 2 begun 1 closed") })
	g.check(t, ctx, d, legsTwo, []string{"orig to " + bobPhone + " answered", two}, []string{"orig to " + bobPhone + " ended", one, strings.Replace(two, "answered", "ended", 1)},
		"credit 2 begun 1 closed, accounting 1 begun 0 closed")
}

// TestForwardedCallKeepsItsLeg: a call that is only sent on is one call, with the
// leg, the record and the sessions that it has always had. Its caller can hang up:
// the carrier gets the BYE with its own number and the identity that it knows,
// although the leg's first entry on the route has seen the BYE before.
func TestForwardedCallKeepsItsLeg(t *testing.T) {
	for _, scope := range []string{"all", "offnet"} {
		t.Run(scope, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			g := newLegsRig(t, ctx, func(c *config.Config) { c.SCSCF.Charging.Scope = scope })
			setServices(t, g.App, bobPhone, func(s *tas.Services) { s.Forwarding.Unconditional = "+" + legsOne })
			const leg = "orig to " + bobPhone + " answered through carrier, charged"
			got := g.call(ctx)
			g.carrier.say(t, legsOne, 200)
			d := <-got
			if d == nil {
				t.Fatal("the call was not connected")
			}
			if _, ok := g.Calls.Get(calls.Key("scscf", d.CallID, "orig")); !ok {
				t.Error("the leg has another key")
			}
			g.check(t, ctx, d, legsOne, []string{leg}, []string{strings.Replace(leg, "answered", "ended", 1)}, "credit 1 begun 0 closed, accounting 1 begun 0 closed")

			setServices(t, g.App, bobPhone, func(s *tas.Services) { s.Forwarding.Unconditional = "+" + legsTwo })
			got = g.call(ctx)
			g.carrier.say(t, legsTwo, 486)
			if d := <-got; d != nil {
				t.Fatal("a busy number was connected")
			}
			g.recorded(t, strings.Replace(leg, "answered", "ended", 1), "orig to "+bobPhone+" failed 486 through carrier, charged")
		})
	}
}

// TestCallThatTheRulesTakeLater: the carrier does not know the number that a call
// is forwarded to. To the S-CSCF the subscriber's own number is unknown then, and
// a routing rule takes such calls. The leg is that of the call which goes out by
// the rule. The one before it has a record of its own.
func TestCallThatTheRulesTakeLater(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	g := newLegsRig(t, ctx, func(c *config.Config) {
		c.Routing.FallbackToRules = true
		c.Routing.Rules = append(c.Routing.Rules, config.Rule{ID: "home", Name: "Home", Enabled: true, Priority: 10, Action: "route", Trunks: []string{"carrier"},
			Match: config.Match{Direction: "originating", Prefixes: []string{bobPhone}}})
	})
	setServices(t, g.App, bobPhone, func(s *tas.Services) { s.Forwarding.Unconditional = "+" + legsOne })
	got := g.call(ctx)
	g.carrier.say(t, legsOne, 404)
	g.carrier.say(t, bobPhone, 200)
	d := <-got
	if d == nil {
		t.Fatal("the call was not connected")
	}
	const leg = "orig to " + bobPhone + " answered through carrier, charged"
	g.check(t, ctx, d, bobPhone, []string{leg}, []string{strings.Replace(leg, "answered", "ended", 1), "orig to " + legsOne + " failed 404 through carrier within orig"},
		"credit 1 begun 0 closed, accounting 1 begun 0 closed")
}

// forkingServer is an application server of another make: a proxy that sends a
// call back for each of several numbers, at once or one after the other, and does
// not say so (core.ParamFork).
type forkingServer struct {
	numbers []string
	turns   bool
	asked   atomic.Pointer[sip.Message] // the last INVITE, as it goes on
	send    func(m *sip.Message)        // to the S-CSCF, beside the proxy
}

// start has the S-CSCF send bob's calls to the server.
func (f *forkingServer) start(t *testing.T) {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	names := proxy.NewResolver()
	names.SetHosts([]proxy.HostEntry{{Host: "scscf." + testDomain, Addresses: []string{"127.0.0.1:26060"}}})
	n := proxy.NewEngine(txn.NewLayer(tm, nil), tm, names, nil).NewNode(f, proxy.NodeConfig{})
	sock, err := tm.Listen(transport.ListenerConfig{Name: "as", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, n.Handler())
	if err != nil {
		t.Fatal(err)
	}
	n.SetListeners([]*transport.Listener{sock})
	extraIFCs.Store(`<InitialFilterCriteria><Priority>5</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>1</Group><SessionCase>1</SessionCase></SPT>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>2</Group><RequestURI>` + bobPhone + `</RequestURI></SPT></TriggerPoint>` +
		`<ApplicationServer><ServerName>sip:` + sock.LocalAddr().String() + `</ServerName><DefaultHandling>1</DefaultHandling></ApplicationServer></InitialFilterCriteria>`)
	t.Cleanup(func() { extraIFCs.Store("") })
	f.send = func(m *sip.Message) {
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", sock.Host(), sock.Port(), sip.NewBranch(), true))
		if _, err := tm.Send(sock, m, transport.Target{Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:26060")}); err != nil {
			t.Error(err)
		}
	}
}

func (f *forkingServer) Name() string       { return "as" }
func (f *forkingServer) OnAck(a *proxy.Ack) { _ = a.Forward(proxy.Target{}) }
func (f *forkingServer) OnRequest(r *proxy.Request) {
	if r.In.Method != sip.MethodInvite || r.IsInDialog() {
		r.ForwardOrFail(proxy.Target{})
		return
	}
	f.asked.Store(r.Out.Clone())
	left := f.numbers
	next := func() bool {
		if len(left) == 0 {
			return false
		}
		_, err := r.Forward(proxy.Target{URI: "tel:+" + left[0], RecordRoute: true})
		left = left[1:]
		return err == nil
	}
	if next(); f.turns {
		r.OnFailure = func(*sip.Message) bool { return next() }
		return
	}
	for next() {
	}
}

// TestServerThatForksUnasked: an application server that does not say that it
// sends a call to several numbers. The first to come back goes on in the leg of the
// call. When it comes to nothing, the leg stays the caller's, without the first
// number's trunk, relay or credit, and is charged and recorded to the end.
func TestServerThatForksUnasked(t *testing.T) {
	for _, tc := range []struct {
		name, scope   string
		numbers       []string
		turns         bool
		answers       string
		live, records []string
		sessions      string
	}{
		{"in turn, then a phone at the carrier", "all", []string{legsOne, legsTwo}, true, legsTwo,
			[]string{"orig to " + bobPhone + " answered through carrier, charged"},
			[]string{"orig to " + bobPhone + " ended through carrier, charged", "orig to " + legsOne + " failed 486 through carrier within orig"},
			"credit 1 begun 0 closed, accounting 1 begun 0 closed"},
		{"in turn, then a mobile", "offnet", []string{legsOne, carolPhone}, true, carolPhone,
			[]string{"orig to " + bobPhone + " answered", "term to " + carolPhone + " answered"},
			[]string{"orig to " + bobPhone + " ended", "term to " + carolPhone + " ended", "orig to " + legsOne + " failed 486 through carrier within orig, charged"},
			"credit 1 begun 1 closed, accounting 1 begun 0 closed"},
		{"at once", "all", []string{legsOne, legsTwo}, false, legsTwo, nil, nil, "credit 1 begun 0 closed, accounting 1 begun 0 closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			(&forkingServer{numbers: tc.numbers, turns: tc.turns}).start(t)
			g := newLegsRig(t, ctx, func(c *config.Config) { c.SCSCF.Charging.Scope, c.SCSCF.ISC.Enabled = tc.scope, true })
			got := g.call(ctx)
			if !tc.turns {
				eventuallyApp(t, "both numbers ringing", func() bool { return g.carrier.look(legsOne).inv != nil && g.carrier.look(legsTwo).inv != nil })
			}
			g.carrier.say(t, legsOne, 486)
			through := ""
			if tc.answers == carolPhone {
				g.answer <- struct{}{}
			} else {
				through = tc.answers
				eventuallyApp(t, "the end of the first number", func() bool {
					return g.S.Routing().Trunk("carrier").Active.Load() == 1 && g.carrier.look(legsTwo).inv != nil
				})
				g.carrier.say(t, tc.answers, 200)
			}
			d := <-got
			if d == nil {
				t.Fatal("the call was not connected")
			}
			if !tc.turns {
				// Which of the two comes back first is chance.
				tc.live = []string{"orig to " + bobPhone + " answered through carrier, charged"}
				if _, two := g.Calls.Get(calls.Key("scscf", d.CallID, "orig")); two && len(g.Calls.LegsOf("scscf", d.CallID)) == 2 {
					tc.live = []string{"orig to " + bobPhone + " answered, charged", "orig to " + legsTwo + " answered through carrier within orig"}
				}
				for _, l := range tc.live {
					tc.records = append(tc.records, strings.Replace(l, "answered", "ended", 1))
				}
				tc.records = append(tc.records, "orig to "+legsOne+" failed 486 through carrier within orig")
			}
			g.check(t, ctx, d, through, tc.live, tc.records, tc.sessions)
		})
	}
}

// TestNumberThatComesLate: such a server gets to one of its numbers when another has
// answered already. It is a number of the same call all the same, which has the
// accounting.
func TestNumberThatComesLate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	as := &forkingServer{numbers: []string{legsOne}}
	as.start(t)
	g := newLegsRig(t, ctx, func(c *config.Config) { c.SCSCF.ISC.Enabled = true })
	got := g.call(ctx)
	g.carrier.say(t, legsOne, 200)
	d := <-got
	if d == nil {
		t.Fatal("the call was not connected")
	}
	late := as.asked.Load().Clone()
	late.RequestURI = "tel:+" + legsTwo
	as.send(late)
	g.carrier.say(t, legsTwo, 200)
	const leg, two = "orig to " + bobPhone + " answered through carrier, charged", "orig to " + legsTwo + " answered through carrier within orig"
	eventuallyApp(t, "both numbers up", func() bool { return slices.Equal(g.legs(g.Calls.Live()), []string{two, leg}) })
	if res, err := g.alice.Hangup(ctx, d); statusOf(res) != "200 OK" {
		t.Errorf("the hang-up got %s %v", statusOf(res), err)
	}
	g.carrier.hangUp(ctx, legsTwo)
	eventuallyApp(t, "both numbers gone", func() bool { return len(g.Calls.Live()) == 0 && len(g.relay.Load().Sessions()) == 0 })
}

// TestCallRecordedWhereItIsAnswered: a call that rings at two outside numbers
// begins to be recorded at the first of them. What is kept is the call with the
// one that answers.
func TestCallRecordedWhereItIsAnswered(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	g := newLegsRig(t, ctx, func(c *config.Config) {
		c.Media.Recording = config.Recording{Enabled: true, All: true, Dir: dir, Rate: 8000}
	})
	phone, far := rtpSocket(t), rtpSocket(t)
	g.alice.MediaSDP, g.alice.MediaPort = pcmaSDP, portOf(phone)
	g.carrier.sdp = func(string) []byte { return pcmaSDP(portOf(far)) }
	setServices(t, g.App, bobPhone, func(s *tas.Services) { s.Alerting.Members = []string{"+" + legsOne, "+" + legsTwo} })
	answered := make(chan *sip.Message, 1)
	got := make(chan *ua.Dialog, 1)
	go func() {
		d, res, _ := g.alice.Call(ctx, "tel:+"+bobPhone)
		answered <- res
		got <- d
	}()
	eventuallyApp(t, "both numbers ringing", func() bool { return g.carrier.look(legsOne).inv != nil && g.carrier.look(legsTwo).inv != nil })
	last := legsOne // whichever was not the first to ring
	if g.Calls.LegsOf("scscf", g.carrier.look(legsOne).inv.CallID())[0].Callee == "tel:+"+legsOne {
		last = legsTwo
	}
	g.carrier.say(t, last, 200)
	res, d := <-answered, <-got
	if d == nil {
		t.Fatal("the call was not connected")
	}
	eventuallyApp(t, "the other number given up", func() bool { return len(g.relay.Load().Sessions()) == 1 })
	var seq uint16
	rtpBetween(t, phone, far, sdpTarget(t, res.Body), sdpTarget(t, g.carrier.look(last).inv.Body), 50, &seq)
	if _, err := g.alice.Hangup(ctx, d); err != nil {
		t.Fatal(err)
	}
	var files []string
	eventuallyApp(t, "a recording", func() bool {
		files, _ = filepath.Glob(filepath.Join(dir, "*", "*.wav"))
		return len(files) > 0 && len(g.Calls.Live()) == 0
	})
	b, err := os.ReadFile(files[0])
	if err != nil || len(files) != 1 {
		t.Fatalf("%d recordings: %v", len(files), err)
	}
	var left, right int
	for i := 44; i+4 <= len(b); i += 4 {
		if binary.LittleEndian.Uint16(b[i:]) != 0 {
			left++
		}
		if binary.LittleEndian.Uint16(b[i+2:]) != 0 {
			right++
		}
	}
	if left < 7500 || right < 7500 {
		t.Errorf("both parties should be heard: caller %d, called %d of %d samples", left, right, len(b)/4)
	}
}
