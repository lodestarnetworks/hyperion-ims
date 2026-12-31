package app

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A call that no trunk takes is over at once: its leg is closed, with a record,
// and the credit reserved for it goes back.
func TestRefusedByTrunksEndsTheCall(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(tr *config.Trunk)
		want string
	}{
		{"trunk switched off", func(tr *config.Trunk) { tr.Enabled = false }, "503 Service Unavailable (no trunk available)"},
		{"no codec the trunk allows", func(tr *config.Trunk) { tr.Codecs = []string{"G729"} }, "488 Not Acceptable Here (no codec allowed on Carrier)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hss := &fakeHSS{}
			hss.grant.Store(600)
			hss.start(t)
			a, phone := startIMS(t, hss, func(c *config.Config) {
				chargedCore(c)
				c.Cluster.RecoverCharging = false
				tr := config.Trunk{ID: "carrier", Name: "Carrier", Enabled: true, Address: "127.0.0.2:5999", Transport: "udp"}
				tc.set(&tr)
				c.Routing.Trunks = []config.Trunk{tr}
				c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"carrier"},
					Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}}}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			alice := phone("001010000000001")
			if err := alice.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			_, res, _ := alice.Call(ctx, "tel:+442079460000")
			if got := statusOf(res); got != tc.want {
				t.Fatalf("the call got %s, want %s", got, tc.want)
			}
			eventuallyApp(t, "the call closed and its credit given back", func() bool {
				ro := hss.chargesOf("Ro")
				return len(a.Calls.Live()) == 0 && len(ro) == 2 && ro[0].Type == 1 && ro[1].Type == 3
			})
			for _, c := range a.Calls.Recent(8, "") {
				if c.Function == "scscf" && c.Code/100 == 2 {
					t.Errorf("recorded as answered: %+v", c)
				}
			}
		})
	}
}

// twoTrunks routes the numbers of a country through one trunk, and through the
// other when the first cannot take a call.
func twoTrunks(c *config.Config, first, second config.Trunk) {
	first.ID, first.Name, first.Enabled = "first", "First", true
	second.ID, second.Name, second.Enabled, second.Transport = "second", "Second", true, "udp"
	c.Routing.Trunks = []config.Trunk{first, second}
	c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"first", "second"},
		Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}}}
}

// What a carrier says to the credentials it has asked for is its answer: the
// caller hears of that, not of the challenge, and the next trunk is tried when
// this one cannot take the call. A carrier that asks again has refused them.
func TestRefusedAfterCredentials(t *testing.T) {
	for _, tc := range []struct {
		name         string
		asks, reject int
		want         string
		next         int // calls that the second carrier gets
	}{
		{"busy", 1, 486, "486 Busy Here", 0},
		{"out of order", 1, 503, "200 OK", 1},
		{"asks again", 2, 486, "407 Proxy Authentication Required", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hss := &fakeHSS{}
			hss.start(t)
			first, second := newCarrier(t), newCarrier(t)
			first.mu.Lock()
			first.asks, first.reject = tc.asks, tc.reject
			first.mu.Unlock()
			_, phone := startIMS(t, hss, func(c *config.Config) {
				twoTrunks(c, config.Trunk{Address: first.tr.Local().String(), Transport: "udp", Username: "u", Password: "p"}, config.Trunk{Address: second.tr.Local().String()})
			})
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			alice := phone("001010000000001")
			if err := alice.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			_, res, _ := alice.Call(ctx, "tel:+442079460000")
			if statusOf(res) != tc.want || second.inviteCount() != tc.next {
				t.Errorf("the call got %s, and the second carrier %d calls; want %s and %d", statusOf(res), second.inviteCount(), tc.want, tc.next)
			}
			if tc.asks == 2 && len(res.GetAll(sip.HdrProxyAuthenticate)) != 1 {
				t.Errorf("the caller is asked %q", res.GetAll(sip.HdrProxyAuthenticate))
			}
		})
	}
}

// A carrier can ask for credentials and for fewer calls in one answer (RFC 7339).
// The credentials do not go out then: the trunk cannot be reached, whatever it has
// said before. The next one is tried, and the caller is not asked for credentials.
func TestCredentialsThatCannotBeSent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		trunks []string
		off    bool // the second trunk
		want   string
	}{
		{"the next trunk takes the call", []string{"first", "second"}, false, "200 OK"},
		{"the next trunk is switched off", []string{"first", "second"}, true, "503 Service Unavailable (no trunk available)"},
		{"the rule has no other trunk", []string{"first"}, false, "503 Service Unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hss := &fakeHSS{}
			hss.start(t)
			first, second := newOCCarrier(t), newOCCarrier(t)
			first.asks.Store(true)
			first.overload.Store(true)
			a, phone := startIMS(t, hss, func(c *config.Config) {
				c.Overload = config.Overload{Control: true}
				twoTrunks(c, config.Trunk{Address: first.tr.Local().String(), Transport: "udp", Username: "u", Password: "p"}, config.Trunk{Address: second.tr.Local().String()})
				c.Routing.Trunks[1].Enabled, c.Routing.Rules[0].Trunks = !tc.off, tc.trunks
			})
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			alice := phone("001010000000001")
			if err := alice.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			d, res, _ := alice.Call(ctx, "tel:+442079460000")
			if statusOf(res) != tc.want || first.invites.Load() != 1 || (second.invites.Load() == 1) != (d != nil) {
				t.Errorf("the call got %s, the first carrier %d calls and the second %d; want %s", statusOf(res), first.invites.Load(), second.invites.Load(), tc.want)
			}
			if d != nil {
				if bye, err := alice.Hangup(ctx, d); statusOf(bye) != "200 OK" {
					t.Errorf("the hang-up got %s %v", statusOf(bye), err)
				}
			}
			eventuallyApp(t, "both trunks free", func() bool {
				return len(a.Calls.Live()) == 0 && a.S.Routing().Trunk("first").Active.Load() == 0 && a.S.Routing().Trunk("second").Active.Load() == 0
			})
		})
	}
}

// A trunk that cannot be reached at all is passed over without a word to the
// caller, and the call is the next trunk's. Without another one, the caller gets
// the refusal, and no phone rings for a call that has been refused.
func TestUnreachableTrunkIsPassedOver(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()
	name, port := config.Trunk{Address: "no-such-carrier.invalid:5060", Transport: "udp"}, config.Trunk{Address: closed, Transport: "tcp"}
	for _, tc := range []struct {
		name  string
		first config.Trunk
		next  func(tr *config.Trunk)
		want  string
	}{
		{"its name does not resolve", name, func(*config.Trunk) {}, "200 OK"},
		{"its port is closed", port, func(*config.Trunk) {}, "200 OK"},
		{"nor can the next one", port, func(tr *config.Trunk) { tr.Address = name.Address }, "503 Service Unavailable"},
		{"the next one is switched off", port, func(tr *config.Trunk) { tr.Transport = "off" }, "503 Service Unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hss := &fakeHSS{}
			hss.grant.Store(600)
			hss.start(t)
			second := newCarrier(t)
			a, phone := startIMS(t, hss, func(c *config.Config) {
				chargedCore(c)
				c.Cluster.RecoverCharging = false
				c.Listeners = append(c.Listeners, config.Listener{Name: "tcp", Proto: "tcp", Address: "127.0.0.1:26060"})
				c.SCSCF.Listeners = append(c.SCSCF.Listeners, "tcp")
				next := config.Trunk{Address: second.tr.Local().String()}
				tc.next(&next)
				off := next.Transport == "off"
				twoTrunks(c, tc.first, next)
				c.Routing.Trunks[1].Enabled = !off
			})
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			alice := phone("001010000000001")
			if err := alice.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			d, res, _ := alice.Call(ctx, "tel:+442079460000")
			if statusOf(res) != tc.want {
				t.Errorf("the call got %s, want %s", statusOf(res), tc.want)
			}
			calls := 0
			if d != nil {
				calls = 1
				if live := a.Calls.LegsOf("scscf", d.CallID); len(live) != 1 || live[0].Trunk != "second" {
					t.Errorf("the call's legs are %+v", live)
				}
				if _, err := alice.Hangup(ctx, d); err != nil {
					t.Error(err)
				}
			}
			eventuallyApp(t, "the call over and its credit session closed", func() bool {
				ro := hss.chargesOf("Ro")
				return len(a.Calls.Live()) == 0 && a.S.Node.Active.Load() == 0 && len(ro) > 1 && ro[0].Type == 1 && ro[len(ro)-1].Type == 3
			})
			if second.inviteCount() != calls || len(second.byes) != calls {
				t.Errorf("the second carrier got %d calls and %d hang-ups, want %d of each", second.inviteCount(), len(second.byes), calls)
			}
		})
	}
}

// A caller can give up while the first trunk is still being connected to. The
// next one is not tried then: a phone would ring for nobody.
func TestGivenUpBeforeATrunkFails(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	conns := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	dir := t.TempDir()
	writeCert(t, dir, 1)
	hss := &fakeHSS{}
	hss.start(t)
	second := newCarrier(t)
	a, phone := startIMS(t, hss, func(c *config.Config) {
		c.Trace.Enabled = true
		c.Listeners = append(c.Listeners, config.Listener{Name: "tls", Proto: "tls", Address: "127.0.0.1:26061", TLSCert: filepath.Join(dir, "cert.pem"), TLSKey: filepath.Join(dir, "key.pem")})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "tls")
		twoTrunks(c, config.Trunk{Address: silent.Addr().String(), Transport: "tls"}, config.Trunk{Address: second.tr.Local().String()})
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	alice := phone("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	// A request of the phone's, along its route to the S-CSCF.
	request := func(method string) *sip.Message {
		m := proxy.NewRequest(method, "tel:+442079460000", "<"+alice.IMPU+">;tag=a", "<tel:+442079460000>", "given-up", 1)
		m.Add(sip.HdrRoute, "<sip:"+alice.Cfg.PCSCF.String()+";lr>")
		for _, rr := range alice.ServiceRoute {
			m.Add(sip.HdrRoute, rr)
		}
		return m
	}
	inv := request(sip.MethodInvite)
	inv.Add(sip.HdrContact, "<"+alice.Contact+">")
	inv.SetBody("application/sdp", pcmaSDP(41000))
	trying, done := make(chan string, 8), make(chan *sip.Message, 1)
	go func() {
		res, _ := alice.T.Do(ctx, inv, alice.Cfg.PCSCF, func(m *sip.Message) { trying <- m.First(sip.HdrVia) })
		done <- res
	}()
	var conn net.Conn
	select {
	case conn = <-conns:
	case <-ctx.Done():
		t.Fatal("the first trunk was not connected to")
	}
	stop := request(sip.MethodCancel)
	stop.Prepend(sip.HdrVia, <-trying)
	if err := alice.T.Send(stop, alice.Cfg.PCSCF); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "the CANCEL at the S-CSCF", func() bool {
		return slices.ContainsFunc(a.Trace.Recent(trace.Filter{CallID: "given-up"}), func(e trace.Entry) bool {
			return !e.Out && strings.HasSuffix(e.Local, ":26060") && strings.HasPrefix(e.Summary, "CANCEL")
		})
	})
	conn.Close()
	if res := <-done; statusOf(res) != "487 Request Terminated" {
		t.Errorf("the call got %s", statusOf(res))
	}
	eventuallyApp(t, "the call over", func() bool { return len(a.Calls.Live()) == 0 && a.S.Node.Active.Load() == 0 })
	if n := second.inviteCount(); n != 0 {
		t.Errorf("the second carrier got %d calls", n)
	}
}

// Two calls at the same moment do not both get the last place of a trunk, and
// one of them does. Every place comes back.
func TestLastPlaceOfATrunk(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier := newOCCarrier(t)
	a, phone := startIMS(t, hss, func(c *config.Config) {
		twoTrunks(c, config.Trunk{Address: carrier.tr.Local().String(), Transport: "udp", MaxCalls: 1}, config.Trunk{Address: "127.0.0.2:5999"})
		c.Routing.Trunks[1].Enabled = false
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	phones := []*ua.UA{phone("001010000000001"), phone("001010000000002")}
	for _, u := range phones {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	active := &a.S.Routing().Trunk("first").Active
	for i := range 100 {
		var wg sync.WaitGroup
		var got [2]*ua.Dialog
		for i, u := range phones {
			wg.Go(func() { got[i], _, _ = u.Call(ctx, "tel:+442079460000") })
		}
		wg.Wait()
		if (got[0] == nil) == (got[1] == nil) {
			t.Fatalf("pair %d: calls connected: %v and %v, want one of the two", i, got[0] != nil, got[1] != nil)
		}
		for i, d := range got {
			if d != nil {
				_, _ = phones[i].Hangup(ctx, d)
			}
		}
		eventuallyApp(t, "the place given back", func() bool { return active.Load() == 0 })
	}
}

// A call that this core took over from one that has failed takes one of its
// trunk's places here, and gives it back when it ends.
func TestTakenOverCallTakesAPlace(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, phone := startIMS(t, hss, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: "127.0.0.2:5999", Transport: "udp", MaxCalls: 1}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"carrier"},
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}}}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	alice := phone("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	active := func() int64 { return a.S.Routing().Trunk("carrier").Active.Load() }
	key := calls.Key("scscf", "elsewhere", "orig")
	a.S.CarryOn(scscf.SharedLeg{Trunk: &scscf.TrunkLeg{Trunk: "carrier", FromTag: "f"}, Call: calls.Call{Key: key, CallID: "elsewhere", Function: "scscf", Leg: "orig",
		State: "answered", FromTag: "f", ToTag: "t", Answered: time.Now(), Created: time.Now()}}, false)
	if n := active(); n != 1 {
		t.Fatalf("%d calls count at the trunk, want the one taken over", n)
	}
	if _, res, _ := alice.Call(ctx, "tel:+442079460000"); statusOf(res) != "503 Service Unavailable (no trunk available)" {
		t.Errorf("a call beyond the limit got %s", statusOf(res))
	}
	a.Calls.End(key, 200, "BYE", "caller")
	if n := active(); n != 0 {
		t.Errorf("%d calls count at the trunk after its end", n)
	}
	// One that is only carried along for its living owner counts there.
	guest := calls.Call{Key: key, CallID: "elsewhere", Function: "scscf", Leg: "orig", State: "answered", FromTag: "f", ToTag: "t", Answered: time.Now(), Created: time.Now(), Guest: "core-b"}
	a.S.CarryOn(scscf.SharedLeg{Trunk: &scscf.TrunkLeg{Trunk: "carrier", FromTag: "f"}, Call: guest}, false)
	if n := active(); n != 0 {
		t.Errorf("%d calls count at the trunk for a guest", n)
	}
}

// All calls to a carrier leave from the core that has the trunk's address, and it
// counts them for the trunk's limit. When the address moves, the core that takes it
// counts those that go on, whoever they belong to, each until it ends. One whose core
// has gone does not count when no phone or service is known to be in it any more.
func TestPlacedCallsCountWhereTheAddressIs(t *testing.T) {
	saved := floatActions
	floatActions.acquire = func(failover.Address) error { return nil }
	floatActions.release = func(failover.Address) error { return nil }
	floatActions.refresh = func(failover.Address) error { return nil }
	floatActions.present = func(failover.Address) (bool, error) { return false, nil }
	defer func() { floatActions = saved; failover.SetFloating(nil) }()
	vip := netip.MustParseAddr("127.0.0.9")
	hss := &fakeHSS{}
	hss.start(t)
	node := func(prio int) func(*config.Config) {
		return func(c *config.Config) {
			c.Cluster.Floating = []config.FloatingAddress{{Address: vip.String() + "/8", Interface: "lo", Priority: prio, Preempt: true}}
			c.Listeners = append(c.Listeners, config.Listener{Name: "out", Proto: "udp", Address: vip.String() + ":24889"})
			c.SCSCF.Listeners = append(c.SCSCF.Listeners, "out")
			c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: "127.0.0.2:5999", Transport: "udp", Listener: "out", MaxCalls: 3}}
		}
	}
	active := func(a *App) int64 { return a.S.Routing().Trunk("carrier").Active.Load() }
	counts := func(what string, a *App, want int64) {
		t.Helper()
		defer func() {
			if t.Failed() {
				t.Logf("%s: %d calls count at the trunk, want %d", what, active(a), want)
			}
		}()
		eventuallyApp(t, what, func() bool { return active(a) == want })
	}
	second := clusterNode(t, hss, "pc-2", "leeds", "core", 24891, nil, node(100))
	eventuallyApp(t, "the address at the only core", func() bool { return second.float.holds(vip) })
	var keys []string
	for _, id := range []string{"one", "two", "three", "four"} {
		key := calls.Key("scscf", id, "orig")
		second.S.CarryOn(scscf.SharedLeg{Trunk: &scscf.TrunkLeg{Trunk: "carrier", FromTag: "f"}, Call: calls.Call{Key: key, CallID: id, Function: "scscf", Leg: "orig",
			State: "answered", FromTag: "f", ToTag: "t", Answered: time.Now(), Created: time.Now()}}, false)
		keys = append(keys, key)
	}
	counts("its four calls", second, 4)

	first := clusterNode(t, hss, "pc-1", "leeds", "core", 24881, second, node(200))
	eventuallyApp(t, "the address at the preferred core", func() bool { return first.float.holds(vip) && !second.float.holds(vip) })
	counts("the other core's calls", first, 4)
	second.Calls.End(keys[0], 200, "BYE", "caller")
	counts("those left after one has ended there", first, 3)
	leg, ok := first.legs.replica(keys[1])
	if !ok || leg.Call.Guest != "pc-2" {
		t.Fatalf("the other core's leg: %v %q", ok, leg.Call.Guest)
	}
	first.S.CarryOn(leg, false)
	counts("those of the other core, one of them carried along", first, 3)

	first.TL.SetCallDrain(true)
	eventuallyApp(t, "the address back", func() bool { return second.float.holds(vip) && !first.float.holds(vip) })
	counts("the other core's calls without the address", first, 0)
	counts("its own calls", second, 3)
	first.TL.SetCallDrain(false)
	eventuallyApp(t, "the address at the preferred core again", func() bool { return first.float.holds(vip) && !second.float.holds(vip) })
	counts("the other core's calls again", first, 3)

	for _, id := range []string{"two", "three"} { // a phone is in them
		first.Calls.Start(&calls.Call{Key: calls.Key("pcscf", id, "orig"), CallID: id, Function: "pcscf", Leg: "orig", State: "answered", FromTag: "f", ToTag: "t", Answered: time.Now(), Created: time.Now()})
	}
	second.Close()
	eventuallyApp(t, "the leg taken over", func() bool { c, ok := first.Calls.Snapshot(keys[1]); return ok && c.Guest == "" })
	counts("one of its own and one of the core that has gone", first, 2)
	first.Calls.End(keys[1], 200, "BYE", "caller")
	counts("the one of the core that has gone", first, 1)
	it, _ := first.Cluster.Get(NSDlg, keys[2])
	rec, ok := readLeg(it)
	if !ok {
		t.Fatal("the last call's record is gone")
	}
	first.legs.record(rec, legEnding{Code: 408, Reason: lostText, By: "system", At: time.Now()})
	counts("none, as the last was closed", first, 0)
}
