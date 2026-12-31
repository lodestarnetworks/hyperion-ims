package scscf

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// passPool is the name that the cores of these tests share.
const passPool = "scscf.ims.example:6060"

// passCore is a core with a listener at an address of its own and one for
// carriers at an address that it takes over from others. It places the calls that
// come to it through its trunks in their order. It knows of the calls that begin
// with "known-" from another core, by their caller's tag, a.
type passCore struct {
	*SCSCF
	inner, outer *transport.Listener
	next         atomic.Pointer[netip.AddrPort] // the core that holds the address, if another does
}

// newPassCore makes one with the address at. Cores of one process share its
// port, and what comes there reaches any of them: nothing may (passEnd.back).
func newPassCore(t *testing.T, at netip.AddrPort, trunks ...config.Trunk) *passCore {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("127.0.0.2/32")})
	cfg := config.Default()
	cfg.Routing.Trunks, cfg.SCSCF.Media = trunks, "builtin"
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	c := &passCore{SCSCF: &SCSCF{Env: core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, events.NewBus(16), table)}}
	c.trunks, c.Reg = newTrunkManager(c.SCSCF), registrar.New()
	c.SetSecret([]byte("the secret of these cores"))
	c.hostAddrs.setLookup(loopbackOnly)
	c.ReplicaDialog = func(key string) (SharedLeg, bool) {
		return SharedLeg{Call: calls.Call{FromTag: "a"}}, strings.HasPrefix(key, "scscf|known-") && legName(key) == "orig"
	}
	eng.Holder = func(*transport.Listener) (transport.Target, bool) {
		if at := c.next.Load(); at != nil {
			return transport.Target{Proto: "UDP", Addr: *at}, true
		}
		return transport.Target{}, false
	}
	c.ExitsAt = func(netip.AddrPort) bool { return c.next.Load() != nil }
	c.Held = func(netip.Addr) bool { return c.next.Load() != nil }
	c.Node = eng.NewNode(c, proxy.NodeConfig{NoResponse: 2 * time.Second, Aliases: []string{passPool}})
	listen := func(name string, at netip.AddrPort) *transport.Listener {
		if at.Port() == 0 { // left to itself, a listener now and then gets the port of another one
			free := newPassEnd(t, at.Addr().String())
			at = free.at()
			free.Close()
		}
		l, err := tm.Listen(transport.ListenerConfig{Name: name, Proto: "UDP", Addr: at, Workers: 1}, c.Node.Handler())
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	c.inner, c.outer = listen("scscf", netip.MustParseAddrPort("127.0.0.1:0")), listen("trunk", at)
	c.Node.SetListeners([]*transport.Listener{c.inner, c.outer})
	return c
}

// OnRequest places a new call, one whose Call-ID begins with "sos-" as an emergency
// call, and sends a text. Everything else, a carrier's call too, is the S-CSCF's to
// deal with.
func (c *passCore) OnRequest(r *proxy.Request) {
	if r.In.Method != sip.MethodInvite && r.In.Method != sip.MethodMessage || r.IsInDialog() || r.In.Has(core.HdrExit) || c.inboundTrunk(r) != nil {
		c.SCSCF.OnRequest(r)
		return
	}
	const served = "tel:+441632960000"
	d := routing.Decision{Action: "route", Number: "447000000000", Emergency: strings.HasPrefix(r.In.CallID(), "sos-")}
	for _, t := range c.Cfg().Routing.Trunks {
		d.Trunks = append(d.Trunks, t.ID)
	}
	c.toTrunks(r, d, served, c.trackLeg(r, "orig", served, r.Out.RequestURI), 0)
}

// holder tells the core that another one holds the address, with one of its own.
func (c *passCore) holder(own netip.AddrPort) {
	c.next.Store(&own)
	c.Node.E.TM.SetAway([]netip.Addr{c.outer.LocalAddr().Addr()})
}

// relayAt gives the core a relay for the trunks that anchor their calls.
func (c *passCore) relayAt(t *testing.T, ip string, port int) *media.Relay {
	t.Helper()
	r, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr(ip)}}, port, port+19, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.SetAnchors(map[string]media.Anchor{"builtin": r})
	return r
}

// passEnd is a party of these tests. It takes every call and answers every other
// request with 200, to where it came from or, if that is set, to back.
type passEnd struct {
	*net.UDPConn
	got  chan *sip.Message
	back *atomic.Pointer[netip.AddrPort]
}

func newPassEnd(t *testing.T, ip string) passEnd { return newPassEndWith(t, ip, nil) }

// newPassEndWith makes one that answers a request as it is told to, if at all.
func newPassEndWith(t *testing.T, ip string, answer func(e passEnd, m *sip.Message) *sip.Message) passEnd {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	e := passEnd{UDPConn: c, got: make(chan *sip.Message, 64), back: new(atomic.Pointer[netip.AddrPort])}
	if answer == nil {
		answer = passEnd.accept
	}
	go func() {
		buf := make([]byte, 8192)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			m, err := sip.Parse(slices.Clone(buf[:n]))
			if err != nil || !m.IsRequest() && m.StatusCode < 200 {
				continue
			}
			if b := e.back.Load(); b != nil {
				from = *b
			}
			if m.IsRequest() && m.Method != sip.MethodAck {
				if r := answer(e, m); r != nil {
					_, _ = c.WriteToUDPAddrPort(r.Bytes(), from)
				}
			}
			e.got <- m
		}
	}()
	return e
}

// accept answers a request with 200, and a call as a carrier takes it.
func (e passEnd) accept(m *sip.Message) *sip.Message {
	r := sip.NewResponse(m, 200, "OK", "b")
	if m.Method == sip.MethodInvite && m.ToTag() == "" {
		for _, v := range m.Values(sip.HdrRecordRoute) {
			r.Add(sip.HdrRecordRoute, v)
		}
		r.Add(sip.HdrContact, "<sip:b@"+e.LocalAddr().String()+">")
		r.SetBody("application/sdp", []byte(relayOffer))
	}
	return r
}

func (e passEnd) at() netip.AddrPort { return e.LocalAddr().(*net.UDPAddr).AddrPort() }

// next is the next message for a call, or nil if none comes in time.
func (e passEnd) next(callID string, wait time.Duration) *sip.Message {
	after := time.After(wait)
	for {
		select {
		case m := <-e.got:
			if m.CallID() == callID {
				return m
			}
		case <-after:
			return nil
		}
	}
}

// call places a call through a core, and returns the answer and the leg.
func (e passEnd) call(t *testing.T, c *passCore, callID string) (*sip.Message, string) {
	t.Helper()
	msg := fmt.Sprintf("INVITE tel:+447000000000 SIP/2.0\r\nVia: SIP/2.0/UDP %[1]s;branch=%[2]s;rport\r\nFrom: <tel:+441632960000>;tag=a\r\nTo: <tel:+447000000000>\r\nCall-ID: %[3]s\r\nCSeq: 6 INVITE\r\n"+
		"Max-Forwards: 70\r\nContact: <sip:a@%[1]s>\r\nContent-Type: application/sdp\r\nContent-Length: %[4]d\r\n\r\n%[5]s", e.LocalAddr(), sip.NewBranch(), callID, len(relayOffer), relayOffer)
	if _, err := e.WriteToUDPAddrPort([]byte(msg), c.inner.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	return e.next(callID, 5*time.Second), calls.Key("scscf", callID, "orig")
}

// passStatus is the status of an answer, 0 for none.
func passStatus(m *sip.Message) int {
	if m == nil {
		return 0
	}
	return m.StatusCode
}

// send sends a request inside a call, with the tags given and with a header that
// only the core may write.
func (e passEnd) send(t *testing.T, to netip.AddrPort, method, ruri, callID string, tags [2]string, routes ...string) {
	t.Helper()
	msg := fmt.Sprintf("%s %s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:a@ims.example>;tag=%s\r\nTo: <sip:b@ims.example>;tag=%s\r\nCall-ID: %s\r\nCSeq: 7 %s\r\nMax-Forwards: 70\r\n%s: x\r\n",
		method, ruri, e.LocalAddr(), sip.NewBranch(), tags[0], tags[1], callID, method, core.HdrAccount)
	for _, r := range routes {
		msg += "Route: " + r + "\r\n"
	}
	if _, err := e.WriteToUDPAddrPort([]byte(msg+"Content-Length: 0\r\n\r\n"), to); err != nil {
		t.Fatal(err)
	}
}

func passTrunk(id, ip string) config.Trunk {
	return config.Trunk{ID: id, Name: id, Enabled: true, Address: ip + ":5060", Listener: "trunk", InboundIPs: []string{ip + "/32"}}
}

// A core that stands by for a trunk's address passes a request on to the core
// that holds it only for a sender from which that core would take it: it is a
// request of the core's there. Its route entries go along at the address of the
// trunk, where the other core knows them.
func TestPassedToHolder(t *testing.T) {
	s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), passTrunk("carrier", "127.0.0.5"), passTrunk("other", "127.0.0.6"))
	phone, carrier, other, outside, holder := newPassEnd(t, "127.0.0.1"), newPassEnd(t, "127.0.0.5"), newPassEnd(t, "127.0.0.6"), newPassEnd(t, "127.0.0.3"), newPassEnd(t, "127.0.0.4")
	s.holder(holder.at())
	at := s.outer.Host() + ":" + fmt.Sprint(s.outer.Port())
	pool, own, trunk := "<sip:"+passPool+";lr;trunk=carrier>", "<"+s.inner.URI("", true)+";trunk=carrier>", "<sip:"+at+";lr;trunk=carrier>"
	const inside = "<sip:10.0.0.2:5060;lr>" // a host of the core's network that is no core
	for i, tc := range []struct {
		what   string
		from   passEnd
		method string
		known  bool // another core has set the call up
		tags   [2]string
		routes []string
		want   int
	}{
		{"a phone's request, by the edge", phone, "INVITE", false, [2]string{"a", "b"}, []string{pool, trunk}, 200},
		{"a phone's hang-up, by the edge", phone, "BYE", false, [2]string{"a", "b"}, []string{pool, trunk}, 200},
		{"a phone's request to a core of no pool", phone, "INFO", false, [2]string{"a", "b"}, []string{own, trunk}, 200},
		{"a phone's request in a call that goes on beyond the trunk", phone, "INFO", false, [2]string{"a", "b"}, []string{pool, trunk, inside}, 200},
		{"the carrier's request", carrier, "INFO", false, [2]string{"b", "a"}, []string{own, trunk}, 200},
		{"the carrier's request, on to a host inside", carrier, "INFO", false, [2]string{"b", "a"}, []string{own, trunk, inside}, 403},
		{"another carrier's request", other, "INFO", false, [2]string{"b", "a"}, []string{own, trunk}, 481},
		{"another carrier's request in a known call", other, "INFO", true, [2]string{"b", "a"}, []string{own, trunk}, 200},
		{"another carrier's hang-up", other, "BYE", false, [2]string{"b", "a"}, []string{own, trunk}, 200},
		{"an outsider's INVITE", outside, "INVITE", false, [2]string{"a", "b"}, []string{pool, trunk}, 481},
		{"an outsider's MESSAGE", outside, "MESSAGE", false, [2]string{"a", "b"}, []string{pool, trunk}, 481},
		{"an outsider's BYE", outside, "BYE", false, [2]string{"a", "b"}, []string{pool, trunk}, 481},
		{"an outsider's INFO, on to a host inside", outside, "INFO", false, [2]string{"a", "b"}, []string{own, trunk, inside}, 481},
		{"an outsider's INFO in a known call, with other tags", outside, "INFO", true, [2]string{"x", "y"}, []string{pool, trunk}, 481},
		{"an outsider's INFO in a known call", outside, "INFO", true, [2]string{"a", "b"}, []string{pool, trunk}, 200},
		{"an outsider's INFO in a known call, on to a host inside", outside, "INFO", true, [2]string{"a", "b"}, []string{pool, trunk, inside}, 403},
	} {
		id := fmt.Sprintf("%s-%d", map[bool]string{true: "known", false: "unknown"}[tc.known], i)
		tc.from.send(t, s.inner.LocalAddr(), tc.method, "sip:x@127.0.0.5:5060", id, tc.tags, tc.routes...)
		if r := passStatus(tc.from.next(id, 3*time.Second)); r != tc.want {
			t.Errorf("%s: answered %d, want %d", tc.what, r, tc.want)
		}
		m := holder.next(id, 50*time.Millisecond)
		if tc.want != 200 {
			if m != nil {
				t.Errorf("%s was passed on", tc.what)
			}
			continue
		}
		if m == nil {
			t.Errorf("%s was not passed on", tc.what)
			continue
		}
		if want := append([]string{trunk, trunk}, tc.routes[2:]...); !slices.Equal(m.Values(sip.HdrRoute), want) || m.RequestURI != "sip:x@127.0.0.5:5060" {
			t.Errorf("%s was passed on to %s by %q, want %q", tc.what, m.RequestURI, m.Values(sip.HdrRoute), want)
		}
		if m.Has(core.HdrAccount) {
			t.Errorf("%s was passed on with what only the core may say", tc.what)
		}
		if again := holder.next(id, 10*time.Millisecond); again != nil {
			t.Errorf("%s was passed on twice", tc.what)
		}
	}
	// An ACK gets no answer. It goes on like its INVITE, for the same senders.
	for i, tc := range []struct {
		what   string
		from   passEnd
		known  bool
		passed bool
	}{{"a phone's", phone, false, true}, {"the carrier's", carrier, false, true}, {"another carrier's", other, false, false},
		{"an outsider's", outside, false, false}, {"an outsider's in a known call", outside, true, true}} {
		id := fmt.Sprintf("%s-ack-%d", map[bool]string{true: "known", false: "unknown"}[tc.known], i)
		tc.from.send(t, s.inner.LocalAddr(), "ACK", "sip:x@127.0.0.5:5060", id, [2]string{"a", "b"}, own, trunk)
		m := holder.next(id, map[bool]time.Duration{true: 3 * time.Second, false: 100 * time.Millisecond}[tc.passed])
		if (m != nil) != tc.passed {
			t.Errorf("%s ACK was passed on: %v, want %v", tc.what, m != nil, tc.passed)
		} else if m != nil && !slices.Equal(m.Values(sip.HdrRoute), []string{trunk, trunk}) {
			t.Errorf("%s ACK was passed on by %q", tc.what, m.Values(sip.HdrRoute))
		}
	}
	// A call that came in by one trunk and goes out by another keeps what the
	// entry says of both, and the address of the next one.
	id := "unknown-transit"
	phone.send(t, s.inner.LocalAddr(), "INFO", "sip:x@127.0.0.5:5060", id, [2]string{"a", "b"}, "<sip:"+passPool+";transport=tcp;lr;trunk=carrier;ingress=other;th=xyz>", trunk)
	if m := holder.next(id, 3*time.Second); m == nil || m.First(sip.HdrRoute) != "<sip:"+at+";lr;trunk=carrier;ingress=other>" {
		t.Errorf("an entry of two trunks was passed on as %v", m)
	}
}

// The core that holds the trunk's address translates a request for the carrier
// and has its audio. A core that has the call too passes the request on as it came,
// or it would be translated twice, and learns from it. Only what the other core
// cannot do is done here. A hang-up gets a number that the carrier takes: the other
// core may not know the call yet, and nothing comes after it.
func TestPassedToHolderWithTheCall(t *testing.T) {
	s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), passTrunk("carrier", "127.0.0.5"))
	phone, holder := newPassEnd(t, "127.0.0.1"), newPassEnd(t, "127.0.0.4")
	s.holder(holder.at())
	pool, trunk := "<sip:"+passPool+";lr;trunk=carrier>", "<"+s.outer.URI("", true)+";trunk=carrier>"
	for _, tc := range []struct {
		what   string
		leg    calls.Call
		media  *core.MediaLeg
		passed bool // as it came
		ends   bool // the leg, with the hang-up
	}{
		{"carried along for another core", calls.Call{State: "answered", Guest: "core-b"}, nil, true, false},
		{"its own, with the audio elsewhere", calls.Call{State: "answered"}, nil, true, true},
		{"its own, with the audio in a relay of its own", calls.Call{State: "answered"}, new(core.MediaLeg), false, true},
		{"its own, not yet answered", calls.Call{State: "early"}, nil, false, true},
		{"its own, to the emergency services", calls.Call{State: "answered", Emergency: true}, nil, false, true},
	} {
		id := fmt.Sprintf("its-call-%s%s-%v-%v", tc.leg.State, tc.leg.Guest, tc.media != nil, tc.leg.Emergency)
		key := calls.Key("scscf", id, "orig")
		tc.leg.Key, tc.leg.CallID, tc.leg.Function, tc.leg.Leg, tc.leg.FromTag = key, id, "scscf", "orig", "a"
		tc.leg.Data = map[string]any{"trunk": &trunkLeg{Trunk: "carrier", FromTag: "a", TrunkFrom: "<sip:441632960000@carrier.example>;tag=a", CSeqOffset: 1}}
		if tc.media != nil {
			tc.leg.Data["media"] = tc.media
		}
		s.Calls.Start(&tc.leg)
		cseq, routes := "7", []string{trunk, trunk}
		if !tc.passed {
			cseq, routes = "8", []string{trunk}
		}
		for _, method := range []string{"INFO", "ACK", "BYE"} {
			phone.send(t, s.inner.LocalAddr(), method, "sip:x@127.0.0.5:5060", id, [2]string{"a", "b"}, pool, trunk)
			m := holder.next(id, 3*time.Second)
			if m == nil {
				t.Errorf("a call %s: the %s went nowhere", tc.what, method)
				continue
			}
			if method == "BYE" {
				cseq = "8"
			}
			if m.Get(sip.HdrCSeq) != cseq+" "+method || !slices.Equal(m.Values(sip.HdrRoute), routes) {
				t.Errorf("a call %s: %s passed on by %q, want number %s by %q", tc.what, m.Get(sip.HdrCSeq), m.Values(sip.HdrRoute), cseq, routes)
			}
			if method != "ACK" {
				if r := phone.next(id, 3*time.Second); passStatus(r) != 200 || r.Get(sip.HdrCSeq) != "7 "+method {
					t.Errorf("a call %s: the %s was answered %v", tc.what, method, r)
				}
			}
		}
		until := time.Now().Add(map[bool]time.Duration{true: time.Second, false: 50 * time.Millisecond}[tc.ends])
		_, live := s.Calls.Get(key)
		for ; live && time.Now().Before(until); _, live = s.Calls.Get(key) {
			time.Sleep(time.Millisecond)
		}
		if live == tc.ends {
			t.Errorf("a call %s: after the hang-up it is here: %v", tc.what, live)
		}
	}
}

// Two phones at the carrier have answered a call, and the caller hangs up one of
// them. That goes on to the core with the trunk's address, and the leg here goes on
// until the other phone is hung up too.
func TestPassedToHolderWithTwoAnswers(t *testing.T) {
	s := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), passTrunk("carrier", "127.0.0.5"))
	phone, holder := newPassEnd(t, "127.0.0.1"), newPassEnd(t, "127.0.0.4")
	s.holder(holder.at())
	pool, trunk := "<sip:"+passPool+";lr;trunk=carrier>", "<"+s.outer.URI("", true)+";trunk=carrier>"
	for _, order := range [][2]string{{"b", "c"}, {"c", "b"}} {
		id := "two-answers-" + order[0]
		key := calls.Key("scscf", id, "orig")
		s.Calls.Start(&calls.Call{Key: key, CallID: id, Function: "scscf", Leg: "orig", FromTag: "a", ToTag: "b", State: "answered", Data: map[string]any{
			"trunk": &trunkLeg{Trunk: "carrier", FromTag: "a"}, core.DataAnswers: core.AnswersOf([]string{"b", "c"})}})
		send := func(method, to string) {
			phone.send(t, s.inner.LocalAddr(), method, "sip:x@127.0.0.5:5060", id, [2]string{"a", to}, pool, trunk)
			if m := holder.next(id, 3*time.Second); m == nil || m.Method != method || m.ToTag() != to {
				t.Fatalf("%s: the %s for %s did not arrive", id, method, to)
			}
			if method != "ACK" {
				phone.next(id, 3*time.Second)
			}
		}
		live := func() bool { _, ok := s.Calls.Get(key); return ok }
		send("ACK", "b")
		send("ACK", "c")
		send("BYE", order[0])
		time.Sleep(50 * time.Millisecond)
		if c, _ := s.Calls.Snapshot(key); !live() || c.ToTag != order[1] {
			t.Errorf("%s hung up: the leg is here %v, with the answer of %q, want that of %q", order[0], live(), c.ToTag, order[1])
		}
		send("BYE", order[1])
		for until := time.Now().Add(time.Second); live() && time.Now().Before(until); {
			time.Sleep(time.Millisecond)
		}
		if live() {
			t.Errorf("both phones hung up, and the leg is still here")
		}
	}
}

// Two cores pass a request on once, whatever its route calls the first one, and
// on to a third if the address has moved there meanwhile.
func TestPassedOnOnce(t *testing.T) {
	carrier := newPassEnd(t, "127.0.0.5")
	tr := passTrunk("carrier", "127.0.0.5")
	tr.Address = carrier.LocalAddr().String()
	first := newPassCore(t, netip.MustParseAddrPort("127.0.0.2:0"), tr)
	second := newPassCore(t, first.outer.LocalAddr(), tr)
	phone, third := newPassEnd(t, "127.0.0.1"), newPassEnd(t, "127.0.0.1")
	first.holder(second.inner.LocalAddr())
	carrier.back.Store(new(second.inner.LocalAddr()))
	trunk := "<" + first.outer.URI("", true) + ";trunk=carrier>"
	for _, moved := range []bool{false, true} {
		to := carrier
		if moved {
			second.holder(third.at())
			to = third
		}
		for _, entry := range []string{passPool, strings.TrimPrefix(first.inner.URI("", false), "sip:")} {
			for _, method := range []string{"INFO", "BYE", "INVITE"} {
				id := fmt.Sprintf("%s-%s-%v", method, entry, moved)
				phone.send(t, first.inner.LocalAddr(), method, "sip:x@"+tr.Address, id, [2]string{"a", "b"}, "<sip:"+entry+";lr;trunk=carrier>", trunk)
				m := to.next(id, 3*time.Second)
				if r := phone.next(id, 3*time.Second); m == nil || passStatus(r) != 200 {
					t.Errorf("%s: arrived %v, answered %d", id, m != nil, passStatus(r))
					continue
				}
				back := func(r string) bool { return strings.Contains(r, first.inner.LocalAddr().String()) }
				if hops, routes := 70-m.MaxForwards(), m.Values(sip.HdrRoute); hops != 2 || slices.ContainsFunc(routes, back) || moved != (len(routes) > 0) {
					t.Errorf("%s: arrived after %d hops with the route %q", id, hops, routes)
				}
			}
		}
	}
}
