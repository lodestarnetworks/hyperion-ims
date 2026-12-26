package scscf

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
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
)

// The first matching UDP/IPv4 listener is deliberately the wrong one.
// Verify both the UDP peer address and the advertised Via after the
// transactional and stateless paths consume the two local Routes.
func TestTrunkDialogSourceOnWire(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	txnLayer := txn.NewLayer(tm, nil)
	eng := proxy.NewEngine(txnLayer, tm, proxy.NewResolver(), nil)
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{NoResponse: time.Second})
	listen := func(name string, ip string) *transport.Listener {
		l, err := tm.Listen(transport.ListenerConfig{Name: name, Proto: "UDP", Addr: netip.MustParseAddrPort(ip + ":0"), Workers: 1}, s.Node.Handler())
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	inner, outer := listen("inner", "127.0.0.1"), listen("outer", "127.0.0.2")
	endpoint := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	for _, tc := range []struct {
		name    string
		in, out *transport.Listener
		marker  string
	}{
		{"towards carrier", inner, outer, ";trunk=carrier"},
		{"towards core", outer, inner, ";trunk=carrier"},
		{"carrier-originated call towards carrier", inner, outer, ";term;ingress"},
		{"carrier-originated call towards core", outer, inner, ";term;ingress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, dst := endpoint(), endpoint()
			s.Node.SetListeners([]*transport.Listener{tc.in, tc.out})
			for n, method := range []string{sip.MethodAck, sip.MethodUpdate, sip.MethodBye} {
				cid := sip.NewCallID("test")
				// The dialog is one this node set up (an in-dialog request
				// for no tracked leg is not relayed from outside the core).
				s.Calls.Start(&calls.Call{Key: calls.Key("scscf", cid, "inbound"), CallID: cid, Function: "scscf", Leg: "inbound", FromTag: "a"})
				rr := func(l *transport.Listener) string { return "<" + l.URI("", true) + tc.marker + ">" }
				msg := fmt.Sprintf("%s sip:peer@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:source@test>;tag=a\r\nTo: <sip:dest@test>;tag=b\r\nCall-ID: %s\r\nCSeq: %d %s\r\nMax-Forwards: 70\r\nRoute: %s\r\nRoute: %s\r\nContent-Length: 0\r\n\r\n", method, dst.LocalAddr(), src.LocalAddr(), sip.NewBranch(), cid, n+1, method, rr(tc.in), rr(tc.out))
				if _, err := src.WriteToUDPAddrPort([]byte(msg), tc.in.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				dst.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				size, peer, err := dst.ReadFromUDPAddrPort(buf)
				if err != nil {
					t.Fatalf("%s: %v", method, err)
				}
				packet, err := sip.Parse(buf[:size])
				if err != nil {
					t.Fatal(err)
				}
				via, ok := packet.TopVia()
				if peer != tc.out.LocalAddr() || !ok || !sip.EqualHost(via.Host, tc.out.Host()) || via.PortOrDefault() != tc.out.Port() || packet.Has(sip.HdrRoute) {
					t.Fatalf("%s left from %s with Via %s and Route %s; want %s", method, peer, packet.First(sip.HdrVia), packet.First(sip.HdrRoute), tc.out.LocalAddr())
				}
				if method != sip.MethodAck {
					response := sip.NewResponse(packet, 200, "OK", "b")
					if _, err := dst.WriteToUDPAddrPort(response.Bytes(), peer); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestIngressKeepsTerminatingLeg(t *testing.T) {
	addr, err := sip.ParseAddr("<sip:127.0.0.1:6060;lr;term;ingress>")
	if err != nil {
		t.Fatal(err)
	}
	legs := legsOf([]sip.Addr{addr})
	if !slices.Contains(legs, "inbound") || !slices.Contains(legs, "term") {
		t.Fatalf("combined Record-Route lost a leg: %v", legs)
	}
}
