package app

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestStopEndsCallsBeingSetUp: a server is stopped as planned while one call
// goes on through a carrier and another one rings there. The carrier hears that
// the second is over, its caller gets an answer, and its credit goes back. The
// first is left as it is. A carrier that says nothing any more does not hold the
// server up.
func TestStopEndsCallsBeingSetUp(t *testing.T) {
	for name, silent := range map[string]bool{"the carrier confirms": false, "the carrier is silent": true} {
		t.Run(name, func(t *testing.T) {
			carrier, err := ua.Listen("127.0.0.2:0")
			if err != nil {
				t.Skipf("cannot bind 127.0.0.2: %v", err)
			}
			t.Cleanup(carrier.Close)
			var mu sync.Mutex
			var got []string
			var ringing *sip.Message
			carrier.SetHandler(func(m *sip.Message) {
				if m.StatusCode != 0 {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				rings := strings.Contains(m.RequestURI, "442079460001")
				got = append(got, m.Method+map[bool]string{true: " of the second", false: " of the first"}[rings])
				switch {
				case m.Method == sip.MethodInvite && rings:
					ringing = m
					carrier.Respond(m, 180, "Ringing", "b")
				case m.Method == sip.MethodInvite:
					r := sip.NewResponse(m, 200, "OK", "a")
					for _, v := range m.GetAll(sip.HdrRecordRoute) {
						r.Add(sip.HdrRecordRoute, v)
					}
					r.Add(sip.HdrContact, "<sip:c@"+carrier.Local().String()+">")
					r.SetBody("application/sdp", pcmaSDP(40010))
					_ = carrier.Send(r, m.Recv.Src)
				case m.Method == sip.MethodCancel && !silent:
					carrier.Respond(m, 200, "OK", "b")
					carrier.Respond(ringing, 487, "Request Terminated", "b")
				}
			})
			hss := &fakeHSS{}
			hss.grant.Store(600)
			hss.start(t)
			a, phone := startIMS(t, hss, func(c *config.Config) {
				chargedCore(c)
				c.Cluster.RecoverCharging, c.SCSCF.Charging.Interim, c.SCSCF.Charging.Offline.Enabled = false, config.D(time.Minute), false
				c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.Local().String(), Transport: "udp"}}
				c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"carrier"},
					Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}}}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			alice, bob := phone("001010000000001"), phone("001010000000002")
			for _, p := range []*ua.UA{alice, bob} {
				if err := p.Register(ctx, 600); err != nil {
					t.Fatal(err)
				}
			}
			if _, res, err := alice.Call(ctx, "tel:+442079460000"); err != nil {
				t.Fatalf("the first call: %v %s", err, statusOf(res))
			}
			second := make(chan string, 1)
			go func() {
				_, res, _ := bob.Call(ctx, "tel:+442079460001")
				second <- statusOf(res)
			}()
			eventuallyApp(t, "the second call ringing at both ends", func() bool {
				for _, c := range a.Calls.Live() {
					if c.Function == "pcscf" && c.State == "early" {
						return true
					}
				}
				return false
			})
			begun := time.Now()
			a.Close()
			took := time.Since(begun)
			select {
			case res := <-second:
				if res != "503 Service Unavailable" {
					t.Errorf("the second caller got %s", res)
				}
			case <-time.After(time.Second):
				t.Error("the second caller got no answer")
			}
			mu.Lock()
			told := strings.Join(got, ", ")
			mu.Unlock()
			if !strings.Contains(told, "CANCEL of the second") || strings.Contains(told, "BYE") {
				t.Errorf("the carrier got %s", told)
			}
			open := map[string]bool{}
			for _, c := range hss.chargesOf("Ro") {
				open[c.Session] = c.Type != 3
			}
			left := 0
			for _, still := range open {
				if still {
					left++
				}
			}
			if len(open) != 2 || left != 1 {
				t.Errorf("%d credit sessions, %d of them open: %+v", len(open), left, hss.chargesOf("Ro"))
			}
			t.Logf("the stop took %v", took.Round(time.Millisecond))
			if took > 2*time.Second {
				t.Errorf("the stop took %v", took)
			}
		})
	}
}

// TestStopWaitsForCreditToGoBack: what is left of calls that were being set up is
// ended as well, and their charging sessions are closed before the connection to
// the charging server goes. A server that does not answer is not waited for. An
// answered call and an emergency call are not touched.
func TestStopWaitsForCreditToGoBack(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	a := &App{Log: log, Calls: calls.NewTable(10, t.TempDir())}
	a.Env = core.NewEnv(config.Default(), log, nil, events.NewBus(10), a.Calls)
	t.Cleanup(a.Calls.Close)
	closed := make(chan string, 8)
	leg := func(id, name string, takes time.Duration) string {
		key := calls.Key("scscf", id, name)
		a.Calls.Start(&calls.Call{Key: key, CallID: id, Function: "scscf", Leg: name})
		a.Calls.OnCleanup(key, func(*calls.Call) { time.Sleep(takes); closed <- id })
		return key
	}
	leg("setup", "orig", 50*time.Millisecond)
	a.Calls.Answer(leg("answered", "orig", 0), "t")
	leg("answered", "term", 0)
	a.Calls.Update(leg("999", "orig", 0), func(c *calls.Call) { c.Emergency = true })
	a.closeSetupLegs()
	select {
	case id := <-closed:
		if id != "setup" || len(closed) > 0 {
			t.Errorf("the leg of %s was ended, and %d others", id, len(closed))
		}
	default:
		t.Error("the leg's credit had not gone back when the stop went on")
	}
	if n := a.Calls.LiveCount(); n != 3 {
		t.Errorf("%d legs left, want those of the answered call and of the emergency call", n)
	}
	leg("stalled", "orig", 3*time.Second)
	begun := time.Now()
	a.closeSetupLegs()
	if took := time.Since(begun); took < legsEnd || took > legsEnd+time.Second {
		t.Errorf("waited for %v", took)
	}
}

// slowEnd rings for every INVITE. A CANCEL ends the call, but the request takes a
// while after its answer to let go of what it had.
type slowEnd struct {
	rings chan struct{}
	ended atomic.Bool
}

func (h *slowEnd) HandleRequest(st *txn.ServerTx) {
	over := make(chan struct{})
	st.OnCancel(func(*sip.Message) { close(over) })
	h.rings <- struct{}{}
	<-over
	_ = st.Respond(sip.NewResponse(st.Req, 487, "", st.ToTag()))
	time.Sleep(legsLetGo / 3)
	h.ended.Store(true)
}

func (*slowEnd) HandleAck(*sip.Message) {}

// TestStopWaitsForTheLegsToEnd: the addresses go when the calls that were being set
// up have let go of the relay, and not when they have been answered.
func TestStopWaitsForTheLegsToEnd(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	a := &App{Log: log, TM: transport.NewManager(log)}
	t.Cleanup(a.TM.Close)
	a.TL = txn.NewLayer(a.TM, log)
	h := &slowEnd{rings: make(chan struct{}, 1)}
	l, err := a.TM.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(m *sip.Message) { a.TL.Receive(h, m) })
	if err != nil {
		t.Fatal(err)
	}
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(phone.Close)
	answer := make(chan string, 1)
	go func() {
		res, _ := phone.Do(t.Context(), &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:b@x", Headers: []sip.Header{{Name: sip.HdrFrom, Value: "<sip:a@x>;tag=1"},
			{Name: sip.HdrTo, Value: "<sip:b@x>"}, {Name: sip.HdrCallID, Value: "slow"}, {Name: sip.HdrCSeq, Value: "1 INVITE"}}}, l.LocalAddr(), nil)
		answer <- statusOf(res)
	}()
	<-h.rings
	a.endSetups()
	if !h.ended.Load() {
		t.Error("the stop went on before the call had let go of all it had")
	}
	if got := <-answer; got != "503 Service Unavailable" {
		t.Errorf("the caller got %s", got)
	}
}

// TestStoppingCoreTakesNothingMore: a core that is about to say goodbye leaves the
// requests of the others to the next core, those for its application server too. The
// sender of one that it still passed on would send it past this server as well.
func TestStoppingCoreTakesNothingMore(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	york := clusterNode(t, hss, "york-1", "york", "full", 24450, nil)
	bristol := clusterNode(t, hss, "bristol-1", "bristol", "full", 24460, york)
	for _, a := range []*App{york, bristol} {
		eventuallyApp(t, a.Cluster.Name()+" sees both", func() bool { return a.Cluster.Alive("york-1") && a.Cluster.Alive("bristol-1") })
	}
	peer, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	answers := func(n *proxy.Node) bool {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		at := n.Listeners()[0].LocalAddr()
		res, _ := peer.Do(ctx, &sip.Message{Method: sip.MethodOptions, RequestURI: "sip:" + at.String(), Headers: []sip.Header{{Name: sip.HdrFrom, Value: "<sip:a@x>;tag=1"},
			{Name: sip.HdrTo, Value: "<sip:b@x>"}, {Name: sip.HdrCallID, Value: sip.NewCallID("")}, {Name: sip.HdrCSeq, Value: "1 OPTIONS"}, {Name: sip.HdrMaxForwards, Value: "70"}}}, at, nil)
		return res != nil
	}
	for what, n := range map[string]*proxy.Node{"S-CSCF": york.S.Node, "application server": york.T.Node} {
		if !answers(n) {
			t.Fatalf("the %s does not answer before the stop: the trial shows nothing", what)
		}
	}
	york.leaveCalls()
	for what, n := range map[string]*proxy.Node{"S-CSCF": york.S.Node, "application server": york.T.Node} {
		if answers(n) {
			t.Errorf("the %s still answers", what)
		}
	}
}
