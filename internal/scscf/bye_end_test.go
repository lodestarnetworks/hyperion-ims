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

// A BYE ends the call legs it belongs to whether or not its next hop takes
// it, as when the next hop does not answer: one refused for where its
// Request-URI leads (the remote target a party gave, or where a carrier's
// own request goes), or for a name that does not resolve, still ends them,
// so that the call's record, media and charging do not outlive it. A BYE
// refused as not the dialog's (its Request-URI not the remote target of
// the party its tags name) ends nothing (R7-BYE-END).
func TestRefusedByeEndsLegs(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{NoResponse: time.Second})
	s.hostAddrs.setLookup(loopbackOnly)
	inner, err := tm.Listen(transport.ListenerConfig{Name: "inner", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, s.Node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	s.Node.SetListeners([]*transport.Listener{inner})
	eng.Res.SetPools(func(host string, port int, proto, key string) ([]transport.Target, bool) {
		return nil, host == "gone.example" // a pool with no member alive
	})
	endpoint := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// pcscf stands for a handset's side, carrier for trunk a's carrier (on
	// a host it shares, at its own port), party for a server reached by
	// its Contact.
	pcscf, carrier, party := endpoint(), endpoint(), endpoint()
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "a", Enabled: true, Address: carrier.LocalAddr().String(),
		InboundIPs: []string{carrier.LocalAddr().String()}}}
	s.SetConfig(cfg)
	ours := func(params string) string { return "<" + inner.URI("", true) + params + ">" }
	uri := func(c *net.UDPConn) string { return "sip:party@" + c.LocalAddr().String() }

	// leg starts an answered call leg whose caller tagged From with a: a
	// handset behind its P-CSCF, or on an inbound leg the carrier, and
	// whose callee answered with tag b from target.
	leg := func(callID, name, trunk, target string) string {
		key := calls.Key("scscf", callID, name)
		s.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "scscf", Leg: name, FromTag: "a", Trunk: trunk})
		s.Calls.Answer(key, "b")
		if name == "inbound" {
			s.notePeer(key, peerCaller, true, false, "sip:+441@"+carrier.LocalAddr().String())
		} else {
			s.notePeer(key, peerCaller, true, true, "sip:ue@"+pcscf.LocalAddr().String())
		}
		s.notePeer(key, peerCallee+"b", true, false, target)
		return key
	}
	bye := func(from *net.UDPConn, callID, ruri, fromTag, toTag, route string) {
		t.Helper()
		msg := fmt.Sprintf("BYE %s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:a@test>;tag=%s\r\nTo: <sip:b@test>;tag=%s\r\n"+
			"Call-ID: %s\r\nCSeq: 9 BYE\r\nMax-Forwards: 70\r\nRoute: %s\r\nContent-Length: 0\r\n\r\n",
			ruri, from.LocalAddr(), sip.NewBranch(), fromTag, toTag, callID, route)
		if _, err := from.WriteToUDPAddrPort([]byte(msg), inner.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *net.UDPConn, callID string, request bool) (*sip.Message, netip.AddrPort) {
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			size, peer, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return nil, peer
			}
			m, err := sip.Parse(buf[:size])
			if err != nil || m.CallID() != callID || m.IsRequest() != request || !request && m.StatusCode < 200 {
				continue
			}
			return m, peer
		}
	}
	// ended waits for a leg to end, up to wait, and gives why. Its record is there a
	// moment after it has gone.
	ended := func(key, callID string, wait time.Duration) (why string, gone bool) {
		for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if _, live := s.Calls.Get(key); live {
				continue
			}
			gone = true
			for _, c := range s.Calls.Recent(16, callID) {
				if c.Key == key {
					return c.Reason + " by " + c.EndedBy, true
				}
			}
		}
		return "", gone
	}

	for _, tc := range []struct {
		name, callID, legName, trunk, target string
		from                                 *net.UDPConn
		ruri, fromTag, toTag, route          string
		code                                 int
		end                                  string // why the leg ends, "" for not at all
	}{
		{"to a party's target at a broadcast address", "bye-bcast", "orig", "", "sip:party@127.255.255.255:5060",
			pcscf, "sip:party@127.255.255.255:5060", "a", "b", ours(";orig"), 403, "BYE (next hop refused) by caller"},
		{"to a party's target that does not resolve", "bye-gone", "orig", "", "sip:party@gone.example:5060",
			pcscf, "sip:party@gone.example:5060", "a", "b", ours(";orig"), 503, "BYE (next hop unreachable) by caller"},
		{"the carrier's own, to a broadcast address", "bye-carrier", "inbound", "a", "sip:as-dlg@" + pcscf.LocalAddr().String(),
			carrier, "sip:x@127.255.255.255:5060", "a", "b", ours(";term;ingress=a"), 403, "BYE (next hop refused) by caller"},
		{"to a target no party gave", "bye-other", "orig", "", "sip:party@127.255.255.255:5060",
			pcscf, "sip:party@127.0.0.1:9", "a", "b", ours(";orig"), 403, ""},
		{"with the tags swapped", "bye-swapped", "orig", "", "sip:party@127.255.255.255:5060",
			pcscf, "sip:party@127.255.255.255:5060", "b", "a", ours(";orig"), 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := leg(tc.callID, tc.legName, tc.trunk, tc.target)
			bye(tc.from, tc.callID, tc.ruri, tc.fromTag, tc.toTag, tc.route)
			if r, _ := read(tc.from, tc.callID, false); r == nil || r.StatusCode != tc.code {
				t.Fatalf("BYE answered %v, want %d", r, tc.code)
			}
			// A leg that ends does so as the BYE is answered: one still up a
			// moment later stays up.
			wait := 2 * time.Second
			if tc.end == "" {
				wait = 300 * time.Millisecond
			}
			why, gone := ended(key, tc.callID, wait)
			switch {
			case tc.end == "" && gone:
				t.Fatalf("the leg ended: %s", why)
			case tc.end != "" && !gone:
				t.Fatal("the leg is still up")
			case tc.end != "" && why != tc.end:
				t.Fatalf("the leg ended with %q, want %q", why, tc.end)
			}
		})
	}

	// A leg carried on from another node knows no party: its BYE goes where
	// one in a dialog this node does not track may, and one refused still
	// ends it.
	adopted := calls.Key("scscf", "bye-adopted", "orig")
	s.Calls.Start(&calls.Call{Key: adopted, CallID: "bye-adopted", Function: "scscf", Leg: "orig", FromTag: "a"})
	s.Calls.Answer(adopted, "b")
	bye(pcscf, "bye-adopted", "sip:x@127.255.255.255:5060", "a", "b", ours(";orig"))
	if r, _ := read(pcscf, "bye-adopted", false); r == nil || r.StatusCode != 403 {
		t.Fatalf("adopted leg: BYE answered %v, want 403", r)
	}
	if why, gone := ended(adopted, "bye-adopted", 2*time.Second); !gone || why != "BYE (next hop refused) by caller" {
		t.Fatalf("adopted leg: ended %v with %q", gone, why)
	}

	// And one relayed ends the leg as its sender says.
	key := leg("bye-relayed", "orig", "", uri(party))
	bye(pcscf, "bye-relayed", uri(party), "a", "b", ours(";orig"))
	m, peer := read(party, "bye-relayed", true)
	if m == nil {
		t.Fatal("BYE to the callee's target not relayed")
	}
	if _, err := party.WriteToUDPAddrPort(sip.NewResponse(m, 200, "OK", "").Bytes(), peer); err != nil {
		t.Fatal(err)
	}
	if why, gone := ended(key, "bye-relayed", 2*time.Second); !gone || why != "BYE by caller" {
		t.Fatalf("relayed BYE: ended %v with %q", gone, why)
	}
}
