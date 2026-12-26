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

// TestInDialogAccountHeader (R11-SCSCF-STRIP-INDIALOG): a subsequent
// request a carrier sends in a call reaches the next hop without the
// network's account header (an account assertion or transfer proof) it
// carried, and so does one the core sends to a carrier, an ACK included;
// one between the network's own nodes keeps it, so that a proof reaches
// the TAS.
func TestInDialogAccountHeader(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.New(slog.DiscardHandler), eng, events.NewBus(16), table)}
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
	// read returns the next request of the call that reaches c within wait.
	read := func(c *net.UDPConn, callID string, wait time.Duration) (*sip.Message, netip.AddrPort) {
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(wait))
		for {
			size, peer, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return nil, peer
			}
			m, err := sip.Parse(buf[:size])
			if err != nil || m.CallID() != callID || !m.IsRequest() {
				continue
			}
			return m, peer
		}
	}
	const proof = "441632960771;transfer=00112233445566778899aabbccddeeff"
	trunk := func(l *transport.Listener) string { return "<" + l.URI("", true) + ";trunk=carrier>" }
	orig := "<" + inner.URI("", true) + ";orig>"
	for _, tc := range []struct {
		name    string
		src     *net.UDPConn
		method  string
		routes  []string
		tracked bool
		tags    [2]string // From and To tags
		kept    bool      // whether the header reaches the next hop
	}{
		{"a carrier's REFER in a call", outside, sip.MethodRefer, []string{trunk(inner), trunk(outer)}, true, [2]string{"b", "a"}, false},
		{"a carrier's REFER with the caller's tag", outside, sip.MethodRefer, []string{trunk(inner), trunk(outer)}, true, [2]string{"a", "b"}, false},
		{"a core node's REFER towards the TAS", inside, sip.MethodRefer, []string{orig}, false, [2]string{"a", "b"}, true},
		{"a core node's REFER in a tracked call", inside, sip.MethodRefer, []string{orig}, true, [2]string{"a", "b"}, true},
		{"the core's REFER towards a carrier", inside, sip.MethodRefer, []string{trunk(inner), trunk(outer)}, false, [2]string{"a", "b"}, false},
		{"the core's ACK towards a carrier", inside, sip.MethodAck, []string{trunk(inner), trunk(outer)}, false, [2]string{"a", "b"}, false},
		{"a core node's ACK", inside, sip.MethodAck, []string{orig}, false, [2]string{"a", "b"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cid := sip.NewCallID("test")
			if tc.tracked {
				s.Calls.Start(&calls.Call{Key: calls.Key("scscf", cid, "orig"), CallID: cid, Function: "scscf", Leg: "orig", FromTag: "a"})
				t.Cleanup(func() { s.Calls.End(calls.Key("scscf", cid, "orig"), 200, "", "caller") })
			}
			cseq := 2
			if tc.method == sip.MethodAck {
				cseq = 1
			}
			msg := fmt.Sprintf("%s sip:peer@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:source@test>;tag=%s\r\nTo: <sip:dest@test>;tag=%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nMax-Forwards: 70\r\n",
				tc.method, dst.LocalAddr(), tc.src.LocalAddr(), sip.NewBranch(), tc.tags[0], tc.tags[1], cid, cseq, tc.method)
			for _, r := range tc.routes {
				msg += "Route: " + r + "\r\n"
			}
			if tc.method == sip.MethodRefer {
				msg += "Refer-To: <sip:+441632960905@carrier.example;user=phone>\r\n"
			}
			msg += core.HdrAccount + ": " + proof + "\r\nContent-Length: 0\r\n\r\n"
			if _, err := tc.src.WriteToUDPAddrPort([]byte(msg), inner.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			packet, peer := read(dst, cid, 2*time.Second)
			if packet == nil {
				t.Fatalf("%s was not relayed", tc.method)
			}
			if tc.method != sip.MethodAck {
				if _, err := dst.WriteToUDPAddrPort(sip.NewResponse(packet, 200, "OK", "").Bytes(), peer); err != nil {
					t.Fatal(err)
				}
			}
			got := packet.Get(core.HdrAccount)
			switch {
			case tc.kept && got != proof:
				t.Fatalf("%s reached the next hop with %s %q, want %q", tc.method, core.HdrAccount, got, proof)
			case !tc.kept && got != "":
				t.Fatalf("%s reached the next hop with %s %q", tc.method, core.HdrAccount, got)
			}
		})
	}
}
