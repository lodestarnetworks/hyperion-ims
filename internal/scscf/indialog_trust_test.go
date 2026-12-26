package scscf

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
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

// A subsequent request is relayed for a dialog this node set up (a
// tracked call leg with the same Call-ID and tags); otherwise only a BYE
// from the core or a carrier, or a request from the core, or from the
// carrier of the trunk the dialog crosses (DLG-1). Anything else, from
// outside the core above all, is answered 481 and goes nowhere (SCSCF-06).
func TestInDialogNeedsKnownDialog(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	txnLayer := txn.NewLayer(tm, nil)
	eng := proxy.NewEngine(txnLayer, tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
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
	s.Node.SetListeners([]*transport.Listener{inner, outer})
	endpoint := func(ip string) *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			t.Skipf("cannot bind %s: %v", ip, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	inside, outside, dst := endpoint("127.0.0.1"), endpoint("127.0.0.3"), endpoint("127.0.0.1")
	// read returns the next message of the call within wait (earlier
	// calls' retransmissions skipped), and the peer it came from.
	read := func(c *net.UDPConn, callID string, final bool, wait time.Duration) (*sip.Message, netip.AddrPort) {
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(wait))
		for {
			size, peer, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return nil, peer
			}
			m, err := sip.Parse(buf[:size])
			if err != nil || m.CallID() != callID || final && (m.IsRequest() || m.StatusCode < 200) {
				continue
			}
			return m, peer
		}
	}
	trunk := func(l *transport.Listener) string { return "<" + l.URI("", true) + ";trunk=carrier>" }
	orig := "<" + inner.URI("", true) + ";orig>"
	for _, tc := range []struct {
		name    string
		src     *net.UDPConn
		method  string
		routes  []string
		tracked bool
		tags    [2]string // From and To tags
		relayed bool
	}{
		{"tracked call towards a carrier", outside, sip.MethodUpdate, []string{trunk(inner), trunk(outer)}, true, [2]string{"a", "b"}, true},
		{"tracked call, the called side", outside, sip.MethodUpdate, []string{trunk(inner), trunk(outer)}, true, [2]string{"b", "a"}, true},
		{"unknown dialog from outside towards a carrier", outside, sip.MethodUpdate, []string{trunk(inner), trunk(outer)}, false, [2]string{"a", "b"}, false},
		{"unknown dialog from outside", outside, sip.MethodInvite, []string{orig}, false, [2]string{"a", "b"}, false},
		{"BYE from outside for an unknown dialog", outside, sip.MethodBye, []string{orig}, false, [2]string{"a", "b"}, false},
		{"another dialog's Call-ID", outside, sip.MethodInvite, []string{trunk(inner), trunk(outer)}, true, [2]string{"x", "y"}, false},
		{"core request in an untracked dialog", inside, sip.MethodNotify, []string{orig}, false, [2]string{"a", "b"}, true},
		{"core request towards a carrier, unknown dialog", inside, sip.MethodInvite, []string{trunk(inner), trunk(outer)}, false, [2]string{"a", "b"}, true},
		{"core BYE for a dialog no longer tracked", inside, sip.MethodBye, []string{trunk(inner), trunk(outer)}, false, [2]string{"a", "b"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cid := sip.NewCallID("test")
			if tc.tracked {
				s.Calls.Start(&calls.Call{Key: calls.Key("scscf", cid, "orig"), CallID: cid, Function: "scscf", Leg: "orig", FromTag: "a"})
				t.Cleanup(func() { s.Calls.End(calls.Key("scscf", cid, "orig"), 200, "", "caller") })
			}
			msg := fmt.Sprintf("%s sip:peer@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:source@test>;tag=%s\r\nTo: <sip:dest@test>;tag=%s\r\nCall-ID: %s\r\nCSeq: 2 %s\r\nMax-Forwards: 70\r\n",
				tc.method, dst.LocalAddr(), tc.src.LocalAddr(), sip.NewBranch(), tc.tags[0], tc.tags[1], cid, tc.method)
			for _, r := range tc.routes {
				msg += "Route: " + r + "\r\n"
			}
			msg += "Content-Length: 0\r\n\r\n"
			if _, err := tc.src.WriteToUDPAddrPort([]byte(msg), inner.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if tc.relayed {
				packet, peer := read(dst, cid, false, 2*time.Second)
				if packet == nil {
					t.Fatalf("%s was not relayed", tc.method)
				}
				if _, err := dst.WriteToUDPAddrPort(sip.NewResponse(packet, 200, "OK", "b").Bytes(), peer); err != nil {
					t.Fatal(err)
				}
				if resp, _ := read(tc.src, cid, true, 2*time.Second); resp == nil || resp.StatusCode != 200 {
					t.Fatalf("the answer to %s was not relayed back: %v", tc.method, resp)
				}
				return
			}
			resp, _ := read(tc.src, cid, true, 2*time.Second)
			if resp == nil {
				t.Fatalf("no answer to %s", tc.method)
			}
			if resp.StatusCode != 481 {
				t.Fatalf("%s answered %d %s, want 481", tc.method, resp.StatusCode, resp.Reason)
			}
			if m, _ := read(dst, cid, false, 200*time.Millisecond); m != nil {
				t.Fatalf("%s was relayed for a dialog this node does not know", tc.method)
			}
		})
	}
}
