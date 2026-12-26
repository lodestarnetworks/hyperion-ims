package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// hostWith gives the engine's host these interface addresses, each with
// its network (CIDR notation), in place of the real ones.
func hostWith(t *testing.T, e *Engine, cidrs ...string) {
	t.Helper()
	var addrs []net.Addr
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	e.host.SetLookup(func() ([]net.Addr, error) { return addrs, nil })
}

// listener is a listener as configured, not opened: what the egress guard
// reads of one.
func listener(proto, addr, advertise string) *transport.Listener {
	return &transport.Listener{Cfg: transport.ListenerConfig{Proto: proto, Addr: netip.MustParseAddrPort(addr), Advertise: advertise}}
}

func egressEngine(t *testing.T, ls ...*transport.Listener) *Engine {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	e := NewEngine(txn.NewLayer(tm, nil), tm, NewResolver(), nil)
	n := e.NewNode(forwardAs{}, NodeConfig{})
	n.SetListeners(ls)
	return e
}

func udpTo(addr string) transport.Target {
	return transport.Target{Proto: "UDP", Addr: netip.MustParseAddrPort(addr)}
}

// The egress guard's rules (R7-EGRESS): no request goes where no SIP
// server is, even a vetted one; outside a lab none goes to loopback but
// to a server the function vetted; none the engine resolved goes to this
// node's own addresses but at its SIP listeners, over their transport.
func TestEgressRules(t *testing.T) {
	e := egressEngine(t,
		listener("UDP", "192.0.2.10:5060", ""),
		listener("TCP", "192.0.2.10:5060", ""),
		listener("UDP", "192.0.2.11:6060", "203.0.113.50"),
		listener("UDP", "0.0.0.0:7070", ""))
	hostWith(t, e, "192.0.2.10/24", "192.0.2.11/24", "198.51.100.7/24", "127.0.0.1/8", "::1/128", "2001:db8::10/64")
	const (
		resolved = 1 << iota
		pinned
		vetted
		all = resolved | pinned | vetted
	)
	for _, tc := range []struct {
		proto, dst string
		how        int // the ways of reaching it the rule is checked for
		want       string
	}{
		// This node's SIP listeners, over their transport.
		{"UDP", "192.0.2.10:5060", all, ""},
		{"TCP", "192.0.2.10:5060", all, ""},
		{"UDP", "203.0.113.50:6060", all, ""},
		{"UDP", "198.51.100.7:7070", all, ""}, // bound to every address
		// This node's addresses elsewhere: refused when the engine resolved them.
		{"TLS", "192.0.2.10:5060", resolved, RefusedOwnAddress},
		{"UDP", "192.0.2.10:5432", resolved, RefusedOwnAddress},
		{"UDP", "192.0.2.10:5432", pinned | vetted, ""},
		{"UDP", "192.0.2.11:5060", resolved, RefusedOwnAddress},
		{"UDP", "203.0.113.50:5060", resolved, RefusedOwnAddress},
		{"TCP", "198.51.100.7:22", resolved, RefusedOwnAddress},
		{"TCP", "198.51.100.7:22", pinned | vetted, ""},
		{"UDP", "[2001:db8::10]:5060", resolved, RefusedOwnAddress},
		{"UDP", "[::ffff:192.0.2.10]:5432", resolved, RefusedOwnAddress},
		{"UDP", "[64:ff9b::c000:20a]:5432", resolved, RefusedOwnAddress}, // 192.0.2.10 through NAT64
		// Loopback, outside a lab.
		{"UDP", "127.0.0.1:5432", resolved | pinned, RefusedLoopback},
		{"UDP", "127.0.0.1:5432", vetted, ""},
		{"UDP", "127.0.0.53:53", resolved | pinned, RefusedLoopback},
		{"UDP", "[::1]:5060", resolved | pinned, RefusedLoopback},
		{"UDP", "[::ffff:127.0.0.1]:5060", resolved | pinned, RefusedLoopback},
		// No SIP server's address, however it is reached.
		{"UDP", "0.0.0.0:5060", all, RefusedNoServer},
		{"UDP", "[::]:5060", all, RefusedNoServer},
		{"UDP", "0.1.2.3:5060", all, RefusedNoServer},
		{"UDP", "240.0.0.1:5060", all, RefusedNoServer},
		{"UDP", "255.255.255.255:5060", all, RefusedNoServer},
		{"UDP", "192.0.2.255:5060", all, RefusedNoServer}, // this host's broadcast address
		{"UDP", "192.0.2.0:5060", all, RefusedNoServer},
		{"UDP", "198.51.100.255:5060", all, RefusedNoServer},
		{"UDP", "127.255.255.255:5060", all, RefusedNoServer},
		{"UDP", "224.0.0.1:5060", all, RefusedNoServer},
		{"UDP", "[ff02::1]:5060", all, RefusedNoServer},
		{"UDP", "169.254.10.1:5060", all, RefusedNoServer},
		{"UDP", "[fe80::1]:5060", all, RefusedNoServer},
		{"UDP", "[fe80::1%eth0]:5060", all, RefusedNoServer},
		{"UDP", "[2001:db8::1%eth0]:5060", all, RefusedNoServer},
		{"UDP", "[::ffff:127.0.0.1%eth0]:5060", all, RefusedNoServer},
		{"UDP", "[::127.0.0.1]:5060", all, RefusedNoServer},             // IPv4-compatible
		{"UDP", "[::ffff:0:7f00:1]:5060", all, RefusedNoServer},         // IPv4-translated (SIIT)
		{"UDP", "[64:ff9b:1::7f00:1]:5060", all, RefusedNoServer},       // NAT64, local use
		{"UDP", "[64:ff9b::7f00:1]:5060", all, RefusedNoServer},         // NAT64 of loopback
		{"UDP", "[64:ff9b::a00:1]:5060", all, RefusedNoServer},          // NAT64 of a private address
		{"UDP", "[64:ff9b::6440:1]:5060", all, RefusedNoServer},         // NAT64 of shared address space
		{"UDP", "[64:ff9b::c000:2ff]:5060", all, RefusedNoServer},       // NAT64 of a broadcast address
		{"UDP", "[2002:7f00:1::1]:5060", all, RefusedNoServer},          // 6to4 of loopback
		{"UDP", "[2002:a9fe:101::1]:5060", all, RefusedNoServer},        // 6to4 of link-local
		{"UDP", "[2002:cb00:7101::1]:5060", resolved | pinned, ""},      // 6to4 of 203.0.113.1, nobody's here
		{"UDP", "[64:ff9b::cb00:7101]:5060", resolved | pinned, ""},     // NAT64 of 203.0.113.1
		{"UDP", "[64:ff9b::c000:20a]:5060", resolved | pinned, ""},      // NAT64 of this node's SIP listener
		{"UDP", "[64:ff9b::c000:20a]:5432", pinned | vetted, ""},        // pinned or vetted: not checked as own
		{"UDP", "[2002:c000:20a::1]:5432", resolved, RefusedOwnAddress}, // 6to4 of this node's address
		// Anyone else's.
		{"UDP", "192.0.2.99:5060", all, ""},
		{"UDP", "10.1.2.3:5060", all, ""},
		{"TCP", "198.51.100.8:5061", all, ""},
		{"UDP", "[2001:db8::99]:5060", all, ""},
	} {
		d := transport.Target{Proto: tc.proto, Addr: netip.MustParseAddrPort(tc.dst)}
		for _, w := range []struct {
			how              int
			resolved, vetted bool
		}{{resolved, true, false}, {pinned, false, false}, {vetted, true, true}} {
			if tc.how&w.how == 0 {
				continue
			}
			if got := e.egress(d, w.resolved, w.vetted); got != tc.want {
				t.Errorf("%s %s (resolved %v, vetted %v): %q, want %q", tc.proto, tc.dst, w.resolved, w.vetted, got, tc.want)
			}
		}
	}

	// A lab: every listener on loopback, advertising nothing else.
	lab := egressEngine(t, listener("UDP", "127.0.0.1:5060", ""), listener("TCP", "127.0.0.2:5060", "127.0.0.2"))
	hostWith(t, lab, "127.0.0.1/8", "192.0.2.10/24")
	for dst, want := range map[string]string{
		"127.0.0.1:5432":        "",
		"127.0.0.65:9":          "",
		"[::1]:5060":            "",
		"0.0.0.0:5060":          RefusedNoServer,
		"127.255.255.255:5060":  RefusedNoServer,
		"192.0.2.10:5060":       RefusedOwnAddress,
		"[64:ff9b::7f00:1]:506": RefusedNoServer,
	} {
		if got := lab.egress(udpTo(dst), true, false); got != want {
			t.Errorf("lab, %s: %q, want %q", dst, got, want)
		}
	}
	// Not a lab: a listener advertising another address, or a name, or
	// one bound to every address; and a node without listeners.
	for _, ls := range [][]*transport.Listener{
		{listener("UDP", "127.0.0.1:5060", ""), listener("UDP", "127.0.0.1:6060", "203.0.113.5")},
		{listener("UDP", "127.0.0.1:5060", "ims.example.test")},
		{listener("UDP", "127.0.0.1:5060", ""), listener("UDP", "0.0.0.0:6060", "")},
		nil,
	} {
		e := egressEngine(t, ls...)
		hostWith(t, e, "127.0.0.1/8")
		if got := e.egress(udpTo("127.0.0.1:5432"), true, false); got != RefusedLoopback {
			t.Errorf("listeners %v: loopback %q, want %q", ls, got, RefusedLoopback)
		}
	}
}

// egressLab is a node whose function forwards every request, and every
// ACK, as fwd says, with a listener on loopback; advertise, when set,
// makes it no lab. It counts refused destinations by reason.
type egressLab struct {
	node    *Node
	sock    *transport.Listener
	caller  *net.UDPConn
	mu      sync.Mutex
	refused map[string]int
}

func startEgressLab(t *testing.T, advertise string, fwd Target, configure func(e *Engine)) *egressLab {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	tl := txn.NewLayer(tm, nil)
	tl.SetTimers(txn.Timers{T1: 50 * time.Millisecond})
	e := NewEngine(tl, tm, NewResolver(), nil)
	l := &egressLab{refused: map[string]int{}}
	e.Refused = func(_ *Node, why string) {
		l.mu.Lock()
		l.refused[why]++
		l.mu.Unlock()
	}
	if configure != nil {
		configure(e)
	}
	l.node = e.NewNode(forwardAs{t: fwd}, NodeConfig{NoResponse: 2 * time.Second})
	sock, err := tm.Listen(transport.ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:0"), Proto: "UDP", Advertise: advertise}, l.node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	l.sock = sock
	l.node.SetListeners([]*transport.Listener{sock})
	l.caller = sinkUDP(t)
	return l
}

// sinkUDP is a UDP socket on loopback that takes what is sent to it.
func sinkUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func portOf(c *net.UDPConn) string { return strconv.Itoa(c.LocalAddr().(*net.UDPAddr).Port) }

// send has the caller send a request to the node, through the route
// given, if any.
func (l *egressLab) send(t *testing.T, method, ruri string, routes ...string) *sip.Message {
	t.Helper()
	m := &sip.Message{Method: method, RequestURI: ruri}
	m.Set(sip.HdrVia, "SIP/2.0/UDP "+l.caller.LocalAddr().String()+";branch="+sip.NewBranch()+";rport")
	m.Set(sip.HdrMaxForwards, "70")
	for _, r := range routes {
		m.Add(sip.HdrRoute, r)
	}
	m.Set(sip.HdrFrom, "<sip:caller@example.invalid>;tag=from")
	m.Set(sip.HdrTo, "<sip:peer@example.invalid>;tag=to")
	m.Set(sip.HdrCallID, sip.NewCallID("test"))
	m.Set(sip.HdrCSeq, "1 "+method)
	if _, err := l.caller.WriteToUDPAddrPort(m.Bytes(), l.sock.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	return m
}

func (l *egressLab) count(why string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refused[why]
}

// A destination no SIP server has is never sent a request, whether the
// Request-URI, a Route or the function's next hop names it or the
// function pinned it, an ACK included; the caller is told 503 as for an
// unreachable next hop. The address used is 0.0.0.0, which Linux sends to
// the sender's own address: here a socket on loopback, in a lab.
func TestEgressNoServer(t *testing.T) {
	sink := sinkUDP(t)
	at := "0.0.0.0:" + portOf(sink)
	pin := udpTo(at)
	for _, tc := range []struct {
		what   string
		fwd    Target
		ruri   string
		routes []string
	}{
		{"by Request-URI", Target{}, "sip:probe@" + at, nil},
		{"by Route", Target{}, "sip:probe@192.0.2.1", []string{"<sip:" + at + ";lr>"}},
		{"by next hop", Target{NextHop: "sip:" + at}, "sip:probe@192.0.2.1", nil},
		{"by a vetted next hop", Target{NextHop: "sip:" + at, Vetted: true}, "sip:probe@192.0.2.1", nil},
		{"pinned", Target{Dst: &pin}, "sip:probe@192.0.2.1", nil},
	} {
		l := startEgressLab(t, "", tc.fwd, nil)
		l.send(t, sip.MethodMessage, tc.ruri, tc.routes...)
		expect(t, l.caller, sip.MethodMessage, 503)
		nothingReaches(t, sink, "MESSAGE "+tc.what)
		l.send(t, sip.MethodAck, tc.ruri, tc.routes...)
		nothingReaches(t, sink, "ACK "+tc.what)
		if n := l.count(RefusedNoServer); n != 2 {
			t.Errorf("%s: %d refusals counted, want 2", tc.what, n)
		}
	}
}

// Outside a lab, loopback is no place for a request, but where the
// function vetted the server; this node's own listeners take requests in
// process all the same.
func TestEgressLoopbackOutsideLab(t *testing.T) {
	sink := sinkUDP(t)
	at := "127.0.0.1:" + portOf(sink)
	pin := udpTo(at)
	for _, tc := range []struct {
		what   string
		fwd    Target
		routes []string
		sent   bool
	}{
		{"by Request-URI", Target{}, nil, false},
		{"by Route", Target{}, []string{"<sip:" + at + ";lr>"}, false},
		{"by next hop", Target{NextHop: "sip:" + at}, nil, false},
		{"pinned", Target{Dst: &pin}, nil, false},
		{"by a vetted Route", Target{Routes: []string{"<sip:" + at + ";lr>"}, Vetted: true}, nil, true},
		{"by a vetted next hop", Target{NextHop: "sip:" + at, Vetted: true}, nil, true},
		{"pinned and vetted", Target{Dst: &pin, Vetted: true}, nil, true},
	} {
		l := startEgressLab(t, "192.0.2.10", tc.fwd, nil)
		l.send(t, sip.MethodMessage, "sip:probe@"+at, tc.routes...)
		if !tc.sent {
			expect(t, l.caller, sip.MethodMessage, 503)
			nothingReaches(t, sink, "MESSAGE "+tc.what)
			if n := l.count(RefusedLoopback); n != 1 {
				t.Errorf("%s: %d refusals counted, want 1", tc.what, n)
			}
			continue
		}
		got := expect(t, sink, sip.MethodMessage, 0)
		if _, err := sink.WriteToUDPAddrPort(sip.NewResponse(got, 200, "OK", "").Bytes(), l.sock.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		expect(t, l.caller, sip.MethodMessage, 200)
	}

	// Another function of this node, on loopback: delivered in process.
	l := startEgressLab(t, "192.0.2.10", Target{}, nil)
	other := l.node.E.NewNode(answering{}, NodeConfig{})
	sock, err := l.node.E.TM.Listen(transport.ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:0"), Proto: "UDP"}, other.Handler())
	if err != nil {
		t.Fatal(err)
	}
	other.SetListeners([]*transport.Listener{sock})
	l.send(t, sip.MethodMessage, "sip:probe@"+sock.LocalAddr().String())
	expect(t, l.caller, sip.MethodMessage, 200)
	if n := l.count(RefusedLoopback); n != 0 {
		t.Errorf("in-process delivery refused %d times", n)
	}
	// The same address over a transport it has no listener for is
	// loopback like any other.
	l.send(t, sip.MethodMessage, "sip:probe@"+sock.LocalAddr().String()+";transport=tcp")
	expect(t, l.caller, sip.MethodMessage, 503)
}

// answering answers every request 200.
type answering struct{}

func (answering) Name() string         { return "answering" }
func (answering) OnAck(*Ack)           {}
func (answering) OnRequest(r *Request) { r.Reply(200, "OK", nil) }

// A request goes on past a destination the guard refuses to the next
// address it has: the next one pinned, or the next one of the name.
func TestEgressFailover(t *testing.T) {
	sink := sinkUDP(t)
	refused := udpTo("0.0.0.0:" + portOf(sink))
	good := udpTo("127.0.0.1:" + portOf(sink))
	for _, tc := range []struct {
		what      string
		fwd       Target
		configure func(e *Engine)
	}{
		{"pinned", Target{Dst: &refused, DstAlts: []transport.Target{good}}, nil},
		{"by name", Target{NextHop: "sip:pair.example.test"}, func(e *Engine) {
			e.Res.SetHosts([]HostEntry{{Host: "pair.example.test", Addresses: []string{refused.Addr.String(), good.Addr.String()}}})
		}},
	} {
		l := startEgressLab(t, "", tc.fwd, tc.configure)
		l.send(t, sip.MethodMessage, "sip:probe@192.0.2.1")
		got := expect(t, sink, sip.MethodMessage, 0)
		if _, err := sink.WriteToUDPAddrPort(sip.NewResponse(got, 200, "OK", "").Bytes(), l.sock.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		expect(t, l.caller, sip.MethodMessage, 200)
		if n := l.count(RefusedNoServer); n != 1 {
			t.Errorf("%s: %d refusals counted, want 1", tc.what, n)
		}
	}
}

// A request the node originates goes nowhere the guard refuses either:
// NextHop refuses it, and NextHopTo lets a vetted server be on loopback.
func TestEgressNextHop(t *testing.T) {
	l := startEgressLab(t, "192.0.2.10", Target{}, nil)
	ctx := context.Background()
	for ruri, want := range map[string]error{
		"sip:x@0.0.0.0:5060":    ErrRefused,
		"sip:x@127.0.0.1:5432":  ErrRefused,
		"sip:x@192.0.2.99:5060": nil,
	} {
		if _, err := l.node.NextHop(ctx, &sip.Message{RequestURI: ruri}); !errors.Is(err, want) {
			t.Errorf("NextHop %s: %v, want %v", ruri, err, want)
		}
	}
	if d, err := l.node.NextHopTo(ctx, &sip.Message{RequestURI: "sip:x@127.0.0.1:5432"}, Target{Vetted: true}); err != nil || d.Addr.String() != "127.0.0.1:5432" {
		t.Errorf("NextHopTo a vetted server on loopback: %v %v", d, err)
	}
	if _, err := l.node.NextHopTo(ctx, &sip.Message{RequestURI: "sip:x@0.0.0.0:5060"}, Target{Vetted: true}); !errors.Is(err, ErrRefused) {
		t.Errorf("NextHopTo a vetted server at 0.0.0.0: %v", err)
	}
}
