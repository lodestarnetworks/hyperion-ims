//go:build linux

package app

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Trials of calls that ring, or have just been answered, when a node goes. The
// ground is that of TestSiteLossEdgeReturn, TestSiteLossCarrierControl and
// TestSiteLossCarrierExit.

// dialled is a call that a phone has placed. The trial acknowledges the answer.
type dialled struct {
	id     string
	final  chan *sip.Message // the final answer, nil if none came
	invite *sip.Message
}

func (p *lossMobile) ring(ctx context.Context, number string) *dialled {
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: "tel:+" + number}
	m.Add(sip.HdrMaxForwards, "70")
	m.Add(sip.HdrRoute, "<sip:"+p.Cfg.PCSCF.String()+";lr>")
	for _, r := range p.ServiceRoute {
		m.Add(sip.HdrRoute, r)
	}
	m.Add(sip.HdrFrom, "<"+p.IMPU+">;tag="+sip.NewTag())
	m.Add(sip.HdrTo, "<"+m.RequestURI+">")
	d := &dialled{id: sip.NewCallID(""), final: make(chan *sip.Message, 1)}
	m.Add(sip.HdrCallID, d.id)
	m.Add(sip.HdrCSeq, "1 INVITE")
	m.Add(sip.HdrContact, "<"+p.Contact+">")
	m.SetBody("application/sdp", p.SDP(p.MediaPort))
	d.invite = m.Clone()
	go func() {
		res, _ := p.T.Do(ctx, m, p.Cfg.PCSCF, nil)
		d.final <- res
	}()
	return d
}

// acknowledge sends the ACK of an answer, and returns the call as its caller has
// it then.
func (p *lossMobile) acknowledge(t *testing.T, d *dialled, res *sip.Message) *ua.Dialog {
	t.Helper()
	x := &ua.Dialog{CallID: d.id, LocalTag: d.invite.FromTag(), RemoteTag: res.ToTag(), Local: d.invite.Get(sip.HdrFrom), Remote: res.Get(sip.HdrTo), CSeq: 1,
		RouteSet: res.Values(sip.HdrRecordRoute), Ended: make(chan struct{})}
	slices.Reverse(x.RouteSet)
	a, err := sip.ParseAddr(res.First(sip.HdrContact))
	lossCheck(t, err)
	x.Target = a.URI.String()
	ack := lossBye(x)
	ack.Method = sip.MethodAck
	ack.Set(sip.HdrCSeq, "1 ACK")
	ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", p.T.Local().Addr().String(), int(p.T.Local().Port()), sip.NewBranch(), true))
	lossCheck(t, p.T.Send(ack, p.Cfg.PCSCF))
	return x
}

// TestSiteLossStandbyRings uses the isolated runner documented on
// TestSiteLossProtectedMedia. An edge fails that only stands by for the phones'
// address. A phone that rings behind the edge at the address does not stop
// ringing, and is answered.
func TestSiteLossStandbyRings(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true}
	holder := g.add(t, "edge-a", 200, role)
	standby := g.add(t, "edge-b", 100, role)
	g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		lossCheck(t, p.Register(ctx, 600))
	}
	bob.SetRingDelay(2 * time.Second)
	d := alice.ring(ctx, bob.number)
	groundNext(t, ctx, bob.calls, "INVITE")
	time.Sleep(200 * time.Millisecond)
	standby.kill(t)
	eventuallyApp(t, "the loss of the standby known", func() bool { return len(holder.look(t).Alive) == 2 })
	select {
	case res := <-d.final:
		t.Fatalf("the caller got %s while the phone rang", statusOf(res))
	case <-time.After(300 * time.Millisecond):
	}
	res := groundNext(t, ctx, d.final, "answer")
	if statusOf(res) != "200 OK" {
		t.Fatalf("the caller got %s", statusOf(res))
	}
	if bye, err := alice.T.Do(ctx, lossBye(alice.acknowledge(t, d, res)), alice.Cfg.PCSCF, nil); statusOf(bye) != "200 OK" {
		t.Errorf("hanging up got %s (%v)", statusOf(bye), err)
	}
}

// TestSiteLossEdgeRings uses the isolated runner documented on
// TestSiteLossProtectedMedia. A phone rings, and its edge is stopped on purpose, or
// a preferred edge comes back that is to have the address. That one waits for the
// phone to be answered, and the call goes on there. A call that rings for too long,
// or as its edge stops, is over for everybody: the phone stops ringing, its caller
// hears so, and neither the edges nor the core have anything left of it. The next
// call goes through.
func TestSiteLossEdgeRings(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct {
		name           string
		back, answered bool
	}{{"edge stopped", false, false}, {"address taken back, answered", true, true}, {"address taken back, not answered", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGround(t)
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true}
			if tc.back && !tc.answered {
				role.Patience = 300 * time.Millisecond
			}
			holder, next := g.add(t, "edge-b", 150, role), (*lossNode)(nil)
			if !tc.back {
				next = g.add(t, "edge-c", 100, role)
			}
			core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
			for _, p := range []*lossMobile{alice, bob} {
				lossCheck(t, p.Register(ctx, 600))
			}
			if next != nil {
				eventuallyApp(t, "the phones at the next edge", func() bool { return next.look(t).Kept == 2 })
			}
			bob.SetRingDelay(map[bool]time.Duration{true: 5 * time.Second, false: time.Minute}[tc.answered])
			d := alice.ring(ctx, bob.number)
			offer := groundNext(t, ctx, bob.calls, "INVITE")
			time.Sleep(100 * time.Millisecond) // the caller hears it ring
			at := time.Now()
			if tc.back {
				role.Preempt = true
				next = g.add(t, "edge-a", 200, role)
				eventuallyApp(t, "the preferred edge to ask for the address", func() bool {
					return strings.Contains(holder.nodeEvents(t), "another node waits for a floating address")
				})
			} else {
				holder.killed = true
				go holder.stop()
			}
			res := groundNext(t, ctx, d.final, "answer for the caller")
			t.Logf("SEEN %s: the caller got %s after %v", t.Name(), statusOf(res), time.Since(at).Round(100*time.Millisecond))
			if tc.answered {
				if statusOf(res) != "200 OK" {
					t.Fatalf("the caller got %s", statusOf(res))
				}
				x := alice.acknowledge(t, d, res)
				eventuallyApp(t, "the call at the preferred edge", func() bool { st := next.look(t); return st.Holds && st.answered("pcscf", d.id) == 2 && st.Relays == 2 })
				alice.through(t, res.Body, alice.Cfg.PCSCF.Addr())
				bob.through(t, offer.Body, bob.Cfg.PCSCF.Addr())
				if !hear(t, &alice.lossEnd, &bob.lossEnd) {
					t.Error("the two do not hear each other")
				}
				if bye, err := alice.T.Do(ctx, lossBye(x), alice.Cfg.PCSCF, nil); statusOf(bye) != "200 OK" || !bob.told() {
					t.Errorf("hanging up got %s (%v)", statusOf(bye), err)
				}
			} else {
				if statusOf(res) != "503 Service Unavailable" {
					t.Errorf("the caller got %s", statusOf(res))
				}
				short, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				if id := groundNext(t, short, bob.acks, "ACK for what the phone said when it was to stop ringing"); id != d.id || bob.Dialog(d.id) != nil {
					t.Error("the phone was not told to stop ringing")
				}
			}
			eventuallyApp(t, "the address at the next edge, and nothing left of the call", func() bool {
				st, c := next.look(t), core.look(t)
				left := len(c.Live) + c.Shared + len(st.Live) + st.Legs + st.Relays + st.Copies
				if tc.back {
					o := holder.look(t)
					left += len(o.Live) + o.Relays + o.Copies
				}
				return st.Holds && left == 0
			})
			bob.SetRingDelay(0)
			if got := groundTry(t, ctx, alice, bob); got != "200 OK" {
				t.Errorf("the next call: %s", got)
			}
		})
	}
}

// ringingCarrier asks for credentials and lets a call ring until it is told to
// answer it.
type ringingCarrier struct {
	lossEnd
	tr      *ua.Transport
	mu      sync.Mutex
	got     []*sip.Message // the requests, each once
	invite  *sip.Message   // the call that rings
	ringing chan string    // the Call-ID of each
}

func (g *lossGround) ringingCarrier(t *testing.T) *ringingCarrier {
	t.Helper()
	g.address(t, groundCarrier)
	tr, err := ua.Listen(groundCarrier + ":5060")
	lossCheck(t, err)
	t.Cleanup(tr.Close)
	c := &ringingCarrier{lossEnd: newLossEnd(t, "carrier", groundCarrier, 0xca), tr: tr, ringing: make(chan string, 8)}
	seen := map[string]bool{}
	tr.SetHandler(func(m *sip.Message) {
		c.mu.Lock()
		defer c.mu.Unlock()
		via, _ := m.TopVia()
		id := via.Branch() + m.Method
		if seen[id] {
			return
		}
		seen[id] = true
		c.got = append(c.got, m)
		switch {
		case m.Method == sip.MethodAck:
		case m.Method == sip.MethodInvite && !m.Has(sip.HdrProxyAuthorization):
			tr.Respond(m, 407, "Proxy Authentication Required", "challenge",
				sip.Header{Name: sip.HdrProxyAuthenticate, Value: `Digest realm="carrier.example", nonce="6f1c0a52", algorithm=MD5, qop="auth"`})
		case m.Method == sip.MethodInvite:
			c.invite = m
			tr.Respond(m, 180, "Ringing", "carrier")
			groundNote(c.ringing, m.CallID())
		default:
			tr.Respond(m, 200, "OK", "carrier")
			if m.Method == sip.MethodCancel && c.invite != nil && c.invite.CallID() == m.CallID() {
				tr.Respond(c.invite, 487, "Request Terminated", "carrier")
			}
			if m.Method == sip.MethodBye {
				groundNote(c.byes, m.CallID())
			}
		}
	})
	return c
}

// answer picks the call up that rings.
func (c *ringingCarrier) answer(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	r := sip.NewResponse(c.invite, 200, "OK", "carrier")
	for _, v := range c.invite.GetAll(sip.HdrRecordRoute) {
		r.Add(sip.HdrRecordRoute, v)
	}
	r.Add(sip.HdrContact, "<sip:carrier@"+c.tr.Local().String()+">")
	r.SetBody("application/sdp", fmt.Appendf(nil, "v=0\r\no=- 1 1 IN IP4 %[1]s\r\ns=-\r\nc=IN IP4 %[1]s\r\nt=0 0\r\nm=audio %[2]d RTP/AVP 8\r\na=ptime:20\r\na=sendrecv\r\n",
		groundCarrier, portOf(c.sock)))
	lossCheck(t, c.tr.Send(r, c.invite.Recv.Src))
}

// numbers are the sequence numbers of a method's requests within a call: of the
// INVITEs those with credentials, of the ACKs those of the answer.
func (c *ringingCarrier) numbers(method, callID string) (out []uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.got {
		if m.Method != method || m.CallID() != callID || method == sip.MethodInvite && !m.Has(sip.HdrProxyAuthorization) ||
			method == sip.MethodAck && m.ToTag() != "carrier" {
			continue
		}
		n, _, _ := m.CSeq()
		out = append(out, n)
	}
	return out
}

// setupGround is an edge at a site and cores that share the trunk's address. The
// first one has it. The core at the edge's site serves its calls.
func setupGround(t *testing.T, sites string, edgeAt string) (g *lossGround, edge *lossNode, cores map[string]*lossNode) {
	t.Helper()
	g, cores = newLossGround(t), map[string]*lossNode{}
	edge = g.add(t, "edge", 0, groundRole{Kind: "edge", Site: edgeAt})
	for i, site := range strings.Split(sites, "") {
		cores[site] = g.add(t, "core-"+site, 200-50*i, groundRole{Kind: "core", Site: site, Float: groundTrunkVIP, Trunk: true, Calls: 1})
	}
	g.ready(t, cores[sites[:1]])
	return g, edge, cores
}

// known waits until every core knows a phone.
func known(t *testing.T, cores map[string]*lossNode) {
	t.Helper()
	eventuallyApp(t, "the phone known to all cores", func() bool {
		for _, n := range cores {
			if n.look(t).Served != 1 {
				return false
			}
		}
		return true
	})
}

// TestSiteLossCarrierStop uses the isolated runner documented on
// TestSiteLossProtectedMedia. A core is stopped as planned while the carrier
// rings: the one at the trunk's address, or the one that serves the caller. Both
// parties hear that the call is over, and the next one goes through.
func TestSiteLossCarrierStop(t *testing.T) {
	requireLossNamespace(t)
	for name, site := range map[string]string{"the core at the trunk": "a", "the core that serves the caller": "c"} {
		t.Run(name, func(t *testing.T) {
			g, edge, cores := setupGround(t, "abc", "c")
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, carrier := g.phone(t, 1, edge.IP), g.ringingCarrier(t)
			lossCheck(t, alice.Register(ctx, 600))
			known(t, cores)
			d := alice.ring(ctx, groundPSTN)
			groundNext(t, ctx, carrier.ringing, "call")
			time.Sleep(50 * time.Millisecond) // it rings at the phone too
			gone, at := cores[site], time.Now()
			gone.killed = true
			go gone.stop()
			eventuallyApp(t, "a CANCEL at the carrier", func() bool { return len(carrier.numbers(sip.MethodCancel, d.id)) > 0 })
			t.Logf("the carrier heard of it after %v", time.Since(at).Round(time.Millisecond))
			res := groundNext(t, ctx, d.final, "answer for the phone")
			t.Logf("the phone got %s after %v", statusOf(res), time.Since(at).Round(time.Millisecond))
			if res == nil || res.StatusCode < 400 || time.Since(at) > 5*time.Second {
				t.Errorf("the phone got %s after %v", statusOf(res), time.Since(at))
			}
			eventuallyApp(t, "the address at a core that is left", func() bool {
				return len(edge.look(t).Alive) == 3 && (site != "a" && cores["a"].look(t).Holds || cores["b"].look(t).Holds)
			})
			eventuallyApp(t, "the next call ringing", func() bool {
				d = alice.ring(ctx, groundPSTN)
				for {
					select {
					case id := <-carrier.ringing:
						if id == d.id {
							return true
						}
					case res := <-d.final:
						if statusOf(res) != "503 Service Unavailable" {
							t.Fatalf("the next call got %s", statusOf(res))
						}
						return false // the core that serves the caller has not heard yet who has the address
					}
				}
			})
			carrier.answer(t)
			if res := groundNext(t, ctx, d.final, "answer of the next call"); statusOf(res) != "200 OK" {
				t.Errorf("the next call got %s", statusOf(res))
			} else if bye, err := alice.T.Do(ctx, lossBye(alice.acknowledge(t, d, res)), alice.Cfg.PCSCF, nil); statusOf(bye) != "200 OK" {
				t.Errorf("hanging up got %s (%v)", statusOf(bye), err)
			}
		})
	}
}

// TestSiteLossCarrierAck uses the isolated runner documented on
// TestSiteLossProtectedMedia. The core that serves the caller goes in the moment
// between the carrier's answer and the phone's ACK, which goes to it. The carrier
// must get the ACK all the same, with the number that its INVITE had, or it gives
// the call up after 32 s.
func TestSiteLossCarrierAck(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct {
		name, sites, edge string
		legs              int
	}{{"another core places the call", "abc", "c", 2}, {"it places the call itself", "ab", "a", 1}} {
		for _, how := range []string{"killed", "stopped"} {
			t.Run(tc.name+", "+how, func(t *testing.T) {
				g, edge, cores := setupGround(t, tc.sites, tc.edge)
				ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
				defer cancel()
				alice, carrier := g.phone(t, 1, edge.IP), g.ringingCarrier(t)
				lossCheck(t, alice.Register(ctx, 600))
				known(t, cores)
				d := alice.ring(ctx, groundPSTN)
				groundNext(t, ctx, carrier.ringing, "call")
				carrier.answer(t)
				res := groundNext(t, ctx, d.final, "answer")
				if statusOf(res) != "200 OK" {
					t.Fatalf("the call got %s", statusOf(res))
				}
				// The phone takes a moment. The other cores hear of the call meanwhile.
				eventuallyApp(t, "the call's legs at every core", func() bool {
					for _, n := range cores {
						if n.look(t).Shared != tc.legs {
							return false
						}
					}
					return true
				})
				serving := cores[tc.edge]
				if how == "killed" {
					serving.kill(t)
				} else {
					serving.killed = true
					go serving.stop()
				}
				x := alice.acknowledge(t, d, res)
				eventuallyApp(t, "the ACK at the carrier", func() bool { return len(carrier.numbers(sip.MethodAck, d.id)) > 0 })
				time.Sleep(300 * time.Millisecond)
				want := carrier.numbers(sip.MethodInvite, d.id)[0]
				for _, n := range carrier.numbers(sip.MethodAck, d.id) {
					if n != want {
						t.Errorf("the ACKs are numbered %d, the INVITE %d", carrier.numbers(sip.MethodAck, d.id), want)
						break
					}
				}
				if bye, err := alice.T.Do(ctx, lossBye(x), alice.Cfg.PCSCF, nil); statusOf(bye) != "200 OK" || !carrier.told() {
					t.Errorf("hanging up got %s (%v)", statusOf(bye), err)
				}
			})
		}
	}
}

// TestSiteLossCarrierPreferred uses the isolated runner documented on
// TestSiteLossProtectedMedia. The core that is preferred for the trunk's address
// starts while the carrier rings. Nothing has failed: the address stays until the
// call is answered, and goes to that core then. The call goes on through it.
func TestSiteLossCarrierPreferred(t *testing.T) {
	requireLossNamespace(t)
	for _, edgeAt := range []string{"b", "c"} {
		t.Run(map[string]string{"b": "the core at the trunk serves the caller", "c": "another core does"}[edgeAt], func(t *testing.T) {
			for try := range 4 {
				says := false
				t.Run(strconv.Itoa(try), func(t *testing.T) { says = runCarrierPreferred(t, edgeAt) })
				if says || t.Failed() {
					return
				}
			}
			t.Error("no trial said anything about the cores")
		})
	}
}

// runCarrierPreferred returns false if the host held up the core that has the
// address: then the address moves, rightly.
func runCarrierPreferred(t *testing.T, edgeAt string) (says bool) {
	g, edge, cores := setupGround(t, "bc", edgeAt)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, carrier := g.phone(t, 1, edge.IP), g.ringingCarrier(t)
	lossCheck(t, alice.Register(ctx, 600))
	known(t, cores)
	d := alice.ring(ctx, groundPSTN)
	groundNext(t, ctx, carrier.ringing, "call")
	first := cores["b"]
	second := g.add(t, "core-a", 250, groundRole{Kind: "core", Site: "a", Float: groundTrunkVIP, Trunk: true, Calls: 1, Preempt: true})
	g.settled(t)
	eventuallyApp(t, "the preferred core linked", func() bool { return len(first.look(t).Alive) == 4 && len(edge.look(t).Alive) == 4 })
	time.Sleep(lossDeadAfter()) // it would have the address by now
	if !first.look(t).Holds || second.look(t).Holds {
		if stoodStill(t, first) {
			t.Log("the address moved while the carrier rang, but the core had stood still")
			return false
		}
		t.Fatal("the address moved while the carrier rang")
	}
	carrier.answer(t)
	res := groundNext(t, ctx, d.final, "answer")
	if statusOf(res) != "200 OK" {
		t.Fatalf("the call got %s", statusOf(res))
	}
	x := alice.acknowledge(t, d, res)
	eventuallyApp(t, "the ACK at the carrier", func() bool { return len(carrier.numbers(sip.MethodAck, d.id)) > 0 })
	eventuallyApp(t, "the address at the preferred core", func() bool { return second.look(t).Holds && !first.look(t).Holds })
	alice.through(t, res.Body, alice.Cfg.PCSCF.Addr())
	carrier.through(t, carrier.invite.Body, carrier.invite.Recv.Src.Addr())
	talk := startLossTalk(&alice.lossEnd, &carrier.lossEnd)
	talk.lose() // it has moved already
	if !talk.end(t, 2*time.Second) {
		t.Error("no audio after the address has moved")
	}
	if bye, err := alice.T.Do(ctx, lossBye(x), alice.Cfg.PCSCF, nil); statusOf(bye) != "200 OK" || !carrier.told() {
		t.Errorf("hanging up got %s (%v)", statusOf(bye), err)
	}
	return true
}
