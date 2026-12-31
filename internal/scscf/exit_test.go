package scscf

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// A core ends a call that it has placed, when the trunk's address has moved to
// another core. The carrier knows no other address: it is told through that core,
// which knows the call by the route entry.
func TestEndedThroughHolder(t *testing.T) {
	const vip = "127.0.0.2"
	failover.SetFloating([]netip.Addr{netip.MustParseAddr(vip)})
	t.Cleanup(func() { failover.SetFloating(nil) })
	carrier, phone, holder := newPassEnd(t, "127.0.0.5"), newPassEnd(t, "127.0.0.1"), newPassEnd(t, "127.0.0.4")
	tr := passTrunk("carrier", "127.0.0.5")
	tr.Address = carrier.LocalAddr().String()
	s := newPassCore(t, netip.MustParseAddrPort(vip+":0"), tr)
	for _, tc := range []struct {
		id        string
		moved     bool
		restored  bool // by a core that has taken the call over
		emergency bool
		to        passEnd
	}{
		{"stays", false, false, false, carrier},
		{"moves", true, false, false, holder},
		{"moves-restored", true, true, false, holder},
		{"moves-emergency", true, false, true, passEnd{}}, // sent from an address that is elsewhere: it is lost on a network
	} {
		s.Node.E.TM.SetAway(nil)
		res, key := phone.call(t, s, tc.id)
		if passStatus(res) != 200 || carrier.next(tc.id, time.Second) == nil {
			t.Fatalf("%s: the call was answered %d", tc.id, passStatus(res))
		}
		if tc.moved {
			s.holder(holder.at())
		}
		if tc.restored {
			leg, _ := Share(s.Calls, key, false)
			s.Calls.Update(key, func(c *calls.Call) { c.Data["dialog"] = s.Node.RestoreDialog(tc.id, leg.Dialog) })
		}
		s.Calls.Update(key, func(c *calls.Call) { c.Emergency = tc.emergency })
		go s.EndCall(key, core.Release{Reason: "SIP;cause=200", Text: "Ended", By: "operator"}, time.Second)
		if m := phone.next(tc.id, 3*time.Second); m == nil || m.Method != sip.MethodBye {
			t.Errorf("%s: the phone was not told", tc.id)
		}
		if tc.to.UDPConn == nil {
			if m := holder.next(tc.id, 50*time.Millisecond); m != nil {
				t.Errorf("%s: the other core got %s", tc.id, m.Method)
			}
			continue
		}
		m := tc.to.next(tc.id, 3*time.Second)
		if m == nil || m.Method != sip.MethodBye {
			t.Errorf("%s: the BYE for the carrier did not arrive", tc.id)
			continue
		}
		var want []string
		if tc.moved {
			want = []string{"<" + s.outer.URI("", true) + ";trunk=carrier>"}
		}
		if routes := m.Values(sip.HdrRoute); !slices.Equal(routes, want) || m.FromTag() != "a" || m.ToTag() != "b" || m.RequestURI != "sip:b@"+tr.Address {
			t.Errorf("%s: %s from %s to %s by %q, want %q", tc.id, m.RequestURI, m.FromTag(), m.ToTag(), routes, want)
		}
	}
}

// refuse has a party refuse every call.
func refuse(code int) func(passEnd, *sip.Message) *sip.Message {
	return func(e passEnd, m *sip.Message) *sip.Message { return sip.NewResponse(m, code, "", "x") }
}

// ownTrunk is a trunk at the core's own address, to a carrier.
func ownTrunk(id string, to passEnd, anchored bool) config.Trunk {
	tr := passTrunk(id, "127.0.0.5")
	tr.Address, tr.Listener, tr.AnchorMedia = to.LocalAddr().String(), "scscf", anchored
	return tr
}

// The first trunk of a rule refuses a call that this core's relay was to carry.
// The call goes on where the relay has no part in it: through the core that holds
// the address of the next trunk, or through a trunk without a relay. The relay
// lets go of it. Its watchdog would end the call for want of audio.
func TestNextTrunkWithoutThisRelay(t *testing.T) {
	first, second, phone := newPassEndWith(t, "127.0.0.5", refuse(503)), newPassEnd(t, "127.0.0.6"), newPassEnd(t, "127.0.0.1")
	exit := passTrunk("carrier", "127.0.0.6")
	exit.AnchorMedia = true
	for id, next := range map[string]config.Trunk{"through another core": exit, "without a relay": ownTrunk("bare", second, false), "with the relay": ownTrunk("anchored", second, true)} {
		s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), ownTrunk("first", first, true), next)
		relay := s.relayAt(t, "127.0.0.1", 38200)
		s.holder(second.at())
		res, key := phone.call(t, s, strings.ReplaceAll(id, " ", "-"))
		if passStatus(res) != 200 || first.next(res.CallID(), time.Second) == nil {
			t.Fatalf("%s: answered %d", id, passStatus(res))
		}
		c, ok := s.Calls.Snapshot(key)
		if anchored := id == "with the relay"; !ok || relay.Carries(key) != anchored || (s.MediaLegOf(key) != nil) != anchored || (c.Media != "") != anchored {
			t.Errorf("%s: the leg is here %v, the relay has it %v, the leg says %q", id, ok, relay.Carries(key), c.Media)
		}
		if id == "with the relay" {
			// A text of the same Call-ID, by either way, is none of its business.
			for what, tr := range map[string]config.Trunk{"another core": exit, "a trunk without a relay": ownTrunk("bare", second, false)} {
				cfg := *s.Cfg()
				cfg.Routing.Trunks = []config.Trunk{tr}
				s.SetConfig(&cfg)
				phone.send(t, s.inner.LocalAddr(), "MESSAGE", "tel:+447000000000", res.CallID(), [2]string{"a", ""})
				if r := phone.next(res.CallID(), 3*time.Second); passStatus(r) != 200 || r.CSeqMethod() != "MESSAGE" || !relay.Carries(key) {
					t.Errorf("a text through %s was answered %d, and the relay has the call: %v", what, passStatus(r), relay.Carries(key))
				}
			}
		}
		s.Calls.End(key, 200, "", "caller")
		if n, free, all, _ := relay.Capacity(); n != 0 || free != all {
			t.Errorf("%s: after the call the relay has %d sessions and %d of %d ports", id, n, free, all)
		}
	}
}

// The relay is at an address that another core holds, and the trunk at this core's
// own. A call through both would be answered, and neither side would hear anything.
// The rule's next trunk gets it, or nobody. An emergency call goes where it went.
func TestTrunkWhoseRelayIsElsewhere(t *testing.T) {
	silent, bare, phone := newPassEnd(t, "127.0.0.5"), newPassEnd(t, "127.0.0.6"), newPassEnd(t, "127.0.0.1")
	both := []config.Trunk{ownTrunk("anchored", silent, true), ownTrunk("bare", bare, false)}
	for _, tc := range []struct {
		id       string
		trunks   []config.Trunk
		here     bool // the relay's address
		want     int
		where    passEnd
		whereNot passEnd
	}{
		{"relay-here", both, true, 200, silent, bare},
		{"next-trunk", both, false, 200, bare, silent},
		{"no-other-trunk", both[:1], false, 503, passEnd{}, silent},
		{"sos-relay-elsewhere", both, false, 200, silent, bare},
	} {
		s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), tc.trunks...)
		s.relayAt(t, "127.0.0.2", 38240)
		if !tc.here {
			s.Node.E.TM.SetAway([]netip.Addr{netip.MustParseAddr("127.0.0.2")})
		}
		res, _ := phone.call(t, s, tc.id)
		if passStatus(res) != tc.want {
			t.Errorf("%s: answered %d, want %d", tc.id, passStatus(res), tc.want)
		}
		if tc.where.UDPConn != nil && tc.where.next(tc.id, time.Second) == nil {
			t.Errorf("%s: the call did not go through the right trunk", tc.id)
		}
		if tc.whereNot.next(tc.id, 20*time.Millisecond) != nil {
			t.Errorf("%s: the call went through the wrong trunk", tc.id)
		}
	}
}

// A carrier's call to such a core is refused, so that the carrier can try the one
// that has the relay. An emergency service that calls back gets through as before.
func TestInboundWhoseRelayIsElsewhere(t *testing.T) {
	carrier := newPassEnd(t, "127.0.0.5")
	s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), ownTrunk("anchored", carrier, true))
	s.relayAt(t, "127.0.0.2", 38260)
	const refused = "Carrier media relay unavailable"
	for _, tc := range []struct {
		id       string
		here     bool
		callback bool
		refused  bool
	}{{"relay-here", true, false, false}, {"relay-elsewhere", false, false, true}, {"called-back", false, true, false}} {
		if s.Node.E.TM.SetAway(nil); !tc.here {
			s.Node.E.TM.SetAway([]netip.Addr{netip.MustParseAddr("127.0.0.2")})
		}
		if tc.callback {
			s.NoteEmergency("447000000000") // the number that every call here is for
		}
		// Nobody is registered here: what is not refused at once goes on to a
		// home network that does not answer.
		res, key := carrier.call(t, s, tc.id)
		if res == nil || res.StatusCode != 503 || (res.Reason == refused) != tc.refused {
			t.Errorf("%s: answered %d %s", tc.id, passStatus(res), res.Reason)
		}
		if _, live := s.Calls.Get(key); live {
			t.Errorf("%s: its leg is still here", tc.id)
		}
	}
}

// The core that places calls to a trunk asks this one for fewer requests (RFC
// 7339). A call held back from it goes to the rule's next trunk, or is refused if
// there is none. It must not be refused and placed as well.
func TestExitHeldBack(t *testing.T) {
	holder := newPassEndWith(t, "127.0.0.4", func(e passEnd, m *sip.Message) *sip.Message {
		r := sip.NewResponse(m, 486, "Busy Here", "x")
		r.ReplaceFirst(sip.HdrVia, strings.Replace(r.First(sip.HdrVia), `;oc;oc-algo="loss"`, `;oc=100;oc-algo="loss";oc-validity=60000;oc-seq=1.1`, 1))
		return r
	})
	second, phone := newPassEnd(t, "127.0.0.6"), newPassEnd(t, "127.0.0.1")
	for _, tc := range []struct {
		name string
		next []config.Trunk
		want int
	}{{"next", []config.Trunk{ownTrunk("bare", second, false)}, 200}, {"none", nil, 503}} {
		s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), append([]config.Trunk{passTrunk("carrier", "127.0.0.5")}, tc.next...)...)
		s.Node.E.Overload.Store(&proxy.Overload{Peer: func(netip.Addr) bool { return true }})
		s.holder(holder.at())
		if res, _ := phone.call(t, s, tc.name+"-first"); passStatus(res) != 486 || holder.next(tc.name+"-first", time.Second) == nil {
			t.Fatalf("%s: the first call was answered %d", tc.name, passStatus(res))
		}
		id := tc.name + "-second"
		res, key := phone.call(t, s, id)
		if passStatus(res) != tc.want {
			t.Errorf("%s: a call held back was answered %d, want %d", tc.name, passStatus(res), tc.want)
		}
		if placed := second.next(id, 50*time.Millisecond) != nil; placed != (tc.want == 200) || holder.next(id, time.Millisecond) != nil {
			t.Errorf("%s: a call held back was placed through the next trunk: %v", tc.name, placed)
		}
		if _, live := s.Calls.Get(key); live != (tc.want == 200) {
			t.Errorf("%s: its leg is here: %v", tc.name, live)
		}
	}
}

// twoCores are a core that stands by for a trunk's address and the one that holds
// it, which places calls to a carrier for the first. The first has more trunks.
func twoCores(t *testing.T, carrier passEnd, more ...config.Trunk) (first, holder *passCore) {
	t.Helper()
	tr := passTrunk("carrier", "127.0.0.5")
	tr.Address = carrier.LocalAddr().String()
	first = newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), append([]config.Trunk{tr}, more...)...)
	holder = newPassCore(t, first.outer.LocalAddr(), tr)
	first.holder(holder.inner.LocalAddr())
	carrier.back.Store(new(holder.inner.LocalAddr()))
	return first, holder
}

// A core places no calls for one that does not know the cluster's secret. The
// other one goes on as if the trunk had failed: the caller is not to blame.
func TestExitWithAnotherSecret(t *testing.T) {
	carrier, second, phone := newPassEnd(t, "127.0.0.5"), newPassEnd(t, "127.0.0.6"), newPassEnd(t, "127.0.0.1")
	for _, tc := range []struct {
		id     string
		secret string // of the core at the trunk's address, if another
		next   []config.Trunk
		want   int
		where  passEnd
	}{
		{"same", "", []config.Trunk{ownTrunk("bare", second, false)}, 200, carrier},
		{"another", "another secret", []config.Trunk{ownTrunk("bare", second, false)}, 200, second},
		{"another-no-more-trunks", "another secret", nil, 503, passEnd{}},
	} {
		first, holder := twoCores(t, carrier, tc.next...)
		if tc.secret != "" {
			holder.SetSecret([]byte(tc.secret))
		}
		if res, _ := phone.call(t, first, tc.id); passStatus(res) != tc.want {
			t.Errorf("%s: answered %d, want %d", tc.id, passStatus(res), tc.want)
		}
		for _, e := range []passEnd{carrier, second} {
			if got := e.next(tc.id, 50*time.Millisecond) != nil; got != (e.UDPConn == tc.where.UDPConn) {
				t.Errorf("%s: %s got the call: %v", tc.id, e.LocalAddr(), got)
			}
		}
	}
}

// The core that placed a call has failed before the others heard of its leg. This
// one served the caller, and has the trunk's address now. The phone's requests
// still reach the carrier, and its hang-up ends the call here. The carrier may have
// asked for credentials, and count one request more than the phone.
func TestExitLostWithItsCore(t *testing.T) {
	carrier, phone := newPassEnd(t, "127.0.0.5"), newPassEnd(t, "127.0.0.1")
	tr := passTrunk("carrier", "127.0.0.5")
	tr.Address = carrier.LocalAddr().String()
	s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), tr)
	exit := "<" + s.outer.URI("", true) + ";trunk=carrier;exit>"
	holder := newPassEndWith(t, "127.0.0.4", func(e passEnd, m *sip.Message) *sip.Message {
		r := e.accept(m)
		r.Prepend(sip.HdrRecordRoute, exit)
		r.Set(sip.HdrContact, "<sip:b@"+tr.Address+">")
		return r
	})
	s.holder(holder.at())
	res, key := phone.call(t, s, "lost")
	if passStatus(res) != 200 {
		t.Fatalf("answered %d", passStatus(res))
	}
	s.next.Store(nil)
	s.Node.E.TM.SetAway(nil) // it has the address now
	routes := res.Values(sip.HdrRecordRoute)
	slices.Reverse(routes)
	for _, tc := range []struct{ method, cseq string }{{"ACK", "7 ACK"}, {"INFO", "7 INFO"}, {"BYE", "8 BYE"}} {
		phone.send(t, s.inner.LocalAddr(), tc.method, "sip:b@"+tr.Address, "lost", [2]string{"a", "b"}, routes...)
		if m := carrier.next("lost", 3*time.Second); m == nil || m.Get(sip.HdrCSeq) != tc.cseq {
			t.Errorf("the %s: the carrier got %v", tc.method, m)
		}
		if tc.method == "ACK" {
			continue
		}
		if r := phone.next("lost", 3*time.Second); passStatus(r) != 200 || r.Get(sip.HdrCSeq) != "7 "+tc.method {
			t.Errorf("the %s was answered %v", tc.method, r)
		}
	}
	if _, live := s.Calls.Get(key); live {
		t.Error("the phone has hung up, and the leg is still here")
	}
	// Another core serves the caller, and passes the hang-up on. The carrier's own
	// keeps its number.
	for _, tc := range []struct {
		from, to passEnd
		cseq     string
	}{{phone, carrier, "8 BYE"}, {carrier, phone, "7 BYE"}} {
		id := "never-heard-of-" + tc.cseq[:1]
		tc.from.send(t, s.outer.LocalAddr(), "BYE", "sip:b@"+tc.to.LocalAddr().String(), id, [2]string{"a", "b"}, exit)
		if m := tc.to.next(id, 3*time.Second); m == nil || m.Get(sip.HdrCSeq) != tc.cseq {
			t.Errorf("a hang-up of a call served elsewhere arrived as %v, want number %s", m, tc.cseq)
		}
	}
}

// A core that is drained gives a trunk's address to another one if that can go on
// with all that is there: the trunk and the audio of its calls together, and nothing
// that emergency calls need. Those are not handed over, and this core still takes
// them.
func TestTrunkAddressOfADrainedCore(t *testing.T) {
	const vip, own, apart, sos = "127.0.0.2", "127.0.0.1", "a trunk has its listener or its audio at another address", "emergency calls need it"
	at := func(id, listener string, anchored bool) config.Trunk {
		tr := passTrunk(id, "127.0.0.5")
		tr.Listener, tr.AnchorMedia = listener, anchored
		return tr
	}
	carrier, bare := at("carrier", "trunk", true), at("other", "scscf", false)
	rule := func(m config.Match) func(*config.Config) {
		return func(c *config.Config) {
			c.Routing.Rules = []config.Rule{{ID: "r", Enabled: true, Action: "route", Trunks: []string{"carrier"}, Match: m}}
		}
	}
	no := false
	for _, tc := range []struct {
		what   string
		trunks []config.Trunk
		relay  string
		set    func(*config.Config)
		why    string
	}{
		{"the trunk and its audio", []config.Trunk{carrier, bare}, vip, nil, ""},
		{"a trunk without a relay", []config.Trunk{at("carrier", "trunk", false)}, own, nil, ""},
		{"the audio stays behind", []config.Trunk{carrier}, own, nil, apart},
		{"the audio of another trunk", []config.Trunk{carrier, at("other", "scscf", true)}, vip, nil, apart},
		{"no trunk", []config.Trunk{bare}, vip, nil, "it is not for carriers"},
		{"an emergency trunk", []config.Trunk{carrier, bare}, vip, func(c *config.Config) { c.Emergency.Trunks = []string{"other", "carrier"} }, sos},
		{"an emergency trunk that may use any listener", []config.Trunk{carrier, at("other", "", false)}, vip, func(c *config.Config) { c.Emergency.Trunks = []string{"other"} }, sos},
		{"an emergency trunk at this core's own address", []config.Trunk{carrier, bare}, vip, func(c *config.Config) { c.Emergency.Trunks = []string{"other"} }, ""},
		{"a rule for ordinary numbers", []config.Trunk{carrier}, vip, rule(config.Match{Prefixes: []string{"44"}}), ""},
		{"a rule for all numbers", []config.Trunk{carrier}, vip, rule(config.Match{Direction: "originating"}), sos},
		{"a rule for some callers' emergency calls at night", []config.Trunk{carrier}, vip, rule(config.Match{Number: "^999$", From: "441632", Source: []string{"192.0.2.0/24"}, Hours: "00:00-00:01"}), sos},
		{"a rule for all but emergency calls", []config.Trunk{carrier}, vip, rule(config.Match{Emergency: &no}), ""},
	} {
		s := newPassCore(t, netip.MustParseAddrPort(vip+":0"), tc.trunks...)
		s.relayAt(t, tc.relay, 38280)
		cfg := *s.Cfg()
		if tc.set != nil {
			tc.set(&cfg)
		}
		s.SetConfig(&cfg)
		if why := s.StaysFor(netip.MustParseAddr(vip)); why != tc.why {
			t.Errorf("%s: stays for %q, want %q", tc.what, why, tc.why)
		}
		// The emergency service may call back now.
		if s.NoteEmergency("441632960000"); tc.why == "" && s.StaysFor(netip.MustParseAddr(vip)) != sos {
			t.Errorf("%s: it goes while a call back is due", tc.what)
		}
	}
}

// The trunk's address goes from one core to the next while a call comes. The call
// waits for the core that has it then, and nobody is refused. It does not wait when
// the rule has another trunk, or for the emergency services.
func TestCallWhileTheAddressMoves(t *testing.T) {
	away := func(s *passCore) { s.Node.E.TM.SetAway([]netip.Addr{s.outer.LocalAddr().Addr()}) }
	const soon = 100 * time.Millisecond
	for _, tc := range []struct {
		id     string
		other  bool                          // the rule has another trunk
		before func(s *passCore)             // the call comes
		after  func(s *passCore, to passEnd) // and soon after
		to     string                        // who gets the call
		waits  bool
	}{
		{"nobody-has-it", false, away, func(s *passCore, to passEnd) { s.holder(to.at()) }, "next", true},
		{"it-is-about-to-go", false, func(s *passCore) { s.Node.E.TL.TakeNoCalls(s.outer.LocalAddr().Addr()) }, func(s *passCore, to passEnd) { s.holder(to.at()) }, "next", true},
		{"it-stays-after-all", false, func(s *passCore) { s.Node.E.TL.TakeNoCalls(s.outer.LocalAddr().Addr()) }, func(s *passCore, _ passEnd) { s.Node.E.TL.TakeCalls(s.outer.LocalAddr().Addr()) }, "carrier", true},
		{"it-comes-here", false, away, func(s *passCore, _ passEnd) { s.Node.E.TM.SetAway(nil) }, "carrier", true},
		{"another-trunk", true, away, nil, "other", false},
		{"sos-nobody-has-it", false, away, nil, "", false},
	} {
		carrier, next, other, phone := newPassEnd(t, "127.0.0.5"), newPassEnd(t, "127.0.0.4"), newPassEnd(t, "127.0.0.6"), newPassEnd(t, "127.0.0.1")
		tr := passTrunk("carrier", "127.0.0.5")
		tr.Address = carrier.LocalAddr().String()
		trunks := []config.Trunk{tr}
		if tc.other {
			trunks = append(trunks, ownTrunk("other", other, false))
		}
		s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), trunks...)
		tc.before(s)
		if tc.after != nil {
			time.AfterFunc(soon, func() { tc.after(s, next) })
		}
		came := time.Now()
		res, _ := phone.call(t, s, tc.id)
		if took := time.Since(came); tc.waits != (took >= soon) || took > time.Second {
			t.Errorf("%s: answered after %v", tc.id, took)
		}
		if to, ok := map[string]passEnd{"next": next, "carrier": carrier, "other": other}[tc.to]; ok && (passStatus(res) != 200 || to.next(tc.id, time.Second) == nil) {
			t.Errorf("%s: answered %d, and the %s did not get the call", tc.id, passStatus(res), tc.to)
		}
	}
}

// A core hands a call to the one that has the trunk's address, which has just given
// it up. The call goes to the next one then, however late this core hears of it. One
// that finds nobody goes on to the rule's next trunk.
func TestCallThatMissesTheAddress(t *testing.T) {
	gone := func(_ passEnd, m *sip.Message) *sip.Message { return sip.NewResponse(m, 503, notHere, "x") }
	for _, late := range []time.Duration{0, 30 * time.Millisecond} {
		first, next, phone := newPassEndWith(t, "127.0.0.4", gone), newPassEnd(t, "127.0.0.4"), newPassEnd(t, "127.0.0.1")
		s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), passTrunk("carrier", "127.0.0.5"))
		s.holder(first.at())
		id := "missed-" + late.String()
		go func() {
			for first.next(id, 3*time.Second) == nil {
			}
			time.Sleep(late)
			s.holder(next.at())
		}()
		if res, _ := phone.call(t, s, id); passStatus(res) != 200 || next.next(id, time.Second) == nil {
			t.Errorf("%s: answered %d", id, passStatus(res))
		}
	}
	// One that stops has not answered at all. A phone that rings already is left alone.
	for _, rang := range []bool{false, true} {
		first := newPassEndWith(t, "127.0.0.4", func(e passEnd, m *sip.Message) *sip.Message {
			if rang {
				return sip.NewResponse(m, 180, "Ringing", "x")
			}
			return nil
		})
		next, phone := newPassEnd(t, "127.0.0.4"), newPassEnd(t, "127.0.0.1")
		s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), passTrunk("carrier", "127.0.0.5"))
		s.holder(first.at())
		id := fmt.Sprintf("stopped-%v", rang)
		go func() {
			first.next(id, 3*time.Second)
			time.Sleep(20 * time.Millisecond)
			s.holder(next.at())
			s.Node.E.TL.SetGone(map[netip.AddrPort]bool{first.at(): true})
			s.Node.E.TL.PeerGone(func(ap netip.AddrPort) (txn.Fate, time.Time) {
				if ap == first.at() {
					return txn.Gone, time.Time{}
				}
				return txn.Stands, time.Time{}
			})
		}()
		res, _ := phone.call(t, s, id)
		if again := next.next(id, 50*time.Millisecond) != nil; again == rang || again && passStatus(res) != 200 || rang && passStatus(res) != 408 {
			t.Errorf("%s: answered %d, placed again %v", id, passStatus(res), again)
		}
	}
	first, other, phone := newPassEndWith(t, "127.0.0.4", gone), newPassEnd(t, "127.0.0.6"), newPassEnd(t, "127.0.0.1")
	s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), passTrunk("carrier", "127.0.0.5"), ownTrunk("other", other, false))
	s.holder(first.at())
	if res, _ := phone.call(t, s, "never"); passStatus(res) != 200 || other.next("never", time.Second) == nil {
		t.Errorf("the next trunk did not get the call that found nobody: %d", passStatus(res))
	}
	n := 0
	for m := first.next("never", 50*time.Millisecond); m != nil; m = first.next("never", 50*time.Millisecond) {
		if m.Method == sip.MethodInvite {
			n++
		}
	}
	if n < 2 || n > maxPlaced {
		t.Errorf("the call was sent there %d times", n)
	}
}

// A core to which a call is handed is about to give the trunk's address up. It says
// so when the address has gone, and places the call when it keeps the address. It may
// begin to give it up only when the call is on its way out.
func TestHandedCallWhileTheAddressMoves(t *testing.T) {
	for _, id := range []string{"moves", "stays", "moves-in-the-last-moment"} {
		carrier, phone := newPassEnd(t, "127.0.0.5"), newPassEnd(t, "127.0.0.1")
		tr := passTrunk("carrier", "127.0.0.5")
		tr.Address = "carrier.example"
		second := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), tr)
		first := newPassCore(t, second.outer.LocalAddr(), tr)
		carrier.back.Store(new(second.inner.LocalAddr()))
		first.holder(second.inner.LocalAddr())
		at := second.outer.LocalAddr().Addr()
		parts := sync.OnceFunc(func() {
			second.Node.E.TL.TakeNoCalls(at)
			time.AfterFunc(100*time.Millisecond, func() {
				if id == "stays" {
					second.Node.E.TL.TakeCalls(at)
					return
				}
				second.holder(first.inner.LocalAddr())
				first.Node.E.TM.SetAway(nil)
				carrier.back.Store(new(first.inner.LocalAddr()))
			})
		})
		if id != "moves-in-the-last-moment" {
			parts()
		}
		for _, s := range []*passCore{first, second} {
			s.Node.E.Res.SetPools(func(host string, _ int, _, _ string) ([]transport.Target, bool) {
				if host != "carrier.example" {
					return nil, false
				}
				parts() // the call has passed every check but the last
				return []transport.Target{{Proto: "UDP", Addr: carrier.at()}}, true
			})
		}
		res, _ := phone.call(t, first, id)
		if passStatus(res) != 200 || carrier.next(id, time.Second) == nil {
			t.Errorf("%s: answered %d", id, passStatus(res))
		}
		if m := carrier.next(id, 50*time.Millisecond); m != nil && m.Method == sip.MethodInvite {
			t.Errorf("%s: the carrier got the call twice", id)
		}
	}
}
