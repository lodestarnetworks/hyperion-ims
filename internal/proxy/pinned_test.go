package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/enum"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// pinnedRelay forwards every request to the destination it was given and
// then to the alternatives, as a function that checked them does.
type pinnedRelay struct {
	dst  transport.Target
	alts []transport.Target
}

func (pinnedRelay) Name() string { return "test" }
func (pinnedRelay) OnAck(*Ack)   {}
func (f pinnedRelay) OnRequest(r *Request) {
	dst := f.dst
	r.ForwardOrFail(Target{Dst: &dst, DstAlts: f.alts})
}

// A request pinned to a destination the function checked moves on to the
// other addresses it was given when that one does not answer, after the
// failover time, as a request to a name moves on to the name's other
// addresses (RFC 3263 §4.3; R6-AS-PIN).
func TestPinnedAlternatives(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	udp := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	at := func(c *net.UDPConn) transport.Target {
		return transport.Target{Proto: "UDP", Addr: c.LocalAddr().(*net.UDPAddr).AddrPort()}
	}
	silent, answering, caller := udp(), udp(), udp()
	layer := txn.NewLayer(tm, nil)
	timers := txn.DefaultTimers()
	timers.T1 = 40 * time.Millisecond // a next hop confirms a MESSAGE within 7*T1 (RFC 4320)
	layer.SetTimers(timers)
	eng := NewEngine(layer, tm, NewResolver(), nil)
	eng.FailoverTimeout.Store(int64(200 * time.Millisecond))
	n := eng.NewNode(pinnedRelay{dst: at(silent), alts: []transport.Target{at(answering)}}, NodeConfig{NoResponse: 3 * time.Second})
	sock, err := tm.Listen(transport.ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:0"), Proto: "UDP"}, n.Handler())
	if err != nil {
		t.Fatal(err)
	}
	n.SetListeners([]*transport.Listener{sock})

	m := &sip.Message{Method: "MESSAGE", RequestURI: "sip:peer@example.invalid"}
	m.Set(sip.HdrVia, "SIP/2.0/UDP "+caller.LocalAddr().String()+";branch="+sip.NewBranch()+";rport")
	m.Set(sip.HdrMaxForwards, "70")
	m.Set(sip.HdrFrom, "<sip:caller@example.invalid>;tag=from")
	m.Set(sip.HdrTo, "<sip:peer@example.invalid>")
	m.Set(sip.HdrCallID, sip.NewCallID("test"))
	m.Set(sip.HdrCSeq, "1 MESSAGE")
	if _, err := caller.WriteToUDPAddrPort(m.Bytes(), sock.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expect(t, silent, "MESSAGE", 0)
	req := expect(t, answering, "MESSAGE", 0)
	if _, err := answering.WriteToUDPAddrPort(sip.NewResponse(req, 200, "OK", "to").Bytes(), sock.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expect(t, caller, "MESSAGE", 200)
}

// The static table and the pools know a name written with a trailing dot,
// which only says that it is fully qualified, as that name, so that a name
// a function checks as DNS compares names leads where it is forwarded to
// (R6-CARRIER-EXITS).
func TestFullyQualifiedNames(t *testing.T) {
	r := NewResolver()
	r.lookupNAPTR = func(context.Context, string) ([]enum.Record, error) { return nil, errors.New("no DNS") }
	r.lookupSRV = func(context.Context, string, string, string) (string, []*net.SRV, error) {
		return "", nil, errors.New("no DNS")
	}
	r.lookupIP = func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("no DNS") }
	r.SetHosts([]HostEntry{
		{Host: "SBC.Carrier.Example", Addresses: []string{"192.0.2.5"}},
		{Host: "edge.example.", Addresses: []string{"tcp:192.0.2.6:5070"}},
	})
	r.SetPools(func(host string, port int, proto, key string) ([]transport.Target, bool) {
		switch host {
		case "pool.example":
			return []transport.Target{{Proto: proto, Addr: netip.MustParseAddrPort("192.0.2.7:6060")}}, true
		case "dotted.example.": // a pool configured with the dot
			return []transport.Target{{Proto: proto, Addr: netip.MustParseAddrPort("192.0.2.8:6060")}}, true
		}
		return nil, false
	})
	for uri, want := range map[string]string{
		"sip:x@sbc.carrier.example":  "UDP 192.0.2.5:5060",
		"sip:x@sbc.carrier.example.": "UDP 192.0.2.5:5060",
		"sip:x@SBC.CARRIER.EXAMPLE.": "UDP 192.0.2.5:5060",
		"sip:x@edge.example":         "TCP 192.0.2.6:5070",
		"sip:x@edge.example.":        "TCP 192.0.2.6:5070",
		"sip:x@pool.example":         "UDP 192.0.2.7:6060",
		"sip:x@Pool.Example.":        "UDP 192.0.2.7:6060",
		"sip:x@Dotted.Example.":      "UDP 192.0.2.8:6060",
	} {
		u := sip.MustURI(uri)
		ts, err := r.Resolve(context.Background(), &u, "UDP")
		if err != nil || len(ts) != 1 || ts[0].Proto+" "+ts[0].Addr.String() != want {
			t.Errorf("%s: %v %v, want %s", uri, ts, err, want)
		}
	}
	// Only one dot says a name is fully qualified.
	u := sip.MustURI("sip:x@sbc.carrier.example..")
	if ts, err := r.Resolve(context.Background(), &u, "UDP"); err == nil {
		t.Errorf("a name with two trailing dots: %v", ts)
	}
}
