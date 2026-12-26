package tas

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// takeoverRouteLog is a log the TAS's handlers write while a test reads it.
type takeoverRouteLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *takeoverRouteLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *takeoverRouteLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestTakeoverPartyTagsOtherSide (round 11b, P-A): a request or ACK at the
// TAS's entry in a call it took over by a transfer, with the tags of the
// party left in the call but not the party's route past that entry
// (fromParty), is handled as the transferor's late request, as before (a
// BYE answered 200 there, an ACK not taken by the TAS's dialog), and is
// now counted (ims_sessions_total{function="tas",leg="transfer",
// result="party_tags_other_side"}) and logged at a limited rate, with the
// call and the entry only. A carrier that writes the call's route set
// back in another form than it was shown it (lr=on for lr) has its
// transferee's requests taken so, which before went unseen. The
// transferor's late request with its own tags is not counted.
func TestTakeoverPartyTagsOtherSide(t *testing.T) {
	const host = "127.0.0.217" // this test's own loopback address
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), slog.New(slog.DiscardHandler))
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix(host + "/32")})
	cfg := config.Default()
	logs := &takeoverRouteLog{}
	s := &TAS{Env: core.NewEnv(cfg, slog.New(slog.NewTextHandler(logs, nil)), eng, nil, nil)}
	s.Node = eng.NewNode(s, NodeConfig(cfg))
	l, err := tm.Listen(transport.ListenerConfig{Name: "t", Proto: "UDP", Addr: netip.MustParseAddrPort(host + ":0"), Workers: 1}, s.Node.Handler())
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	s.Node.SetListeners([]*transport.Listener{l})
	scscf, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(host)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", host, err)
	}
	t.Cleanup(func() { scscf.Close() })

	// The call, taken over at the TAS's originating entry: the TAS's
	// dialog with the transferee (tag b1), in the transferor's name (a1).
	// Past the TAS's entry, the transferee's requests go on towards the
	// transferor by onward, the transferor's towards the transferee by
	// back.
	const callID = "party-route@ims.example.test"
	onward := []string{"<sip:192.0.2.31:5060;lr>", "<sip:192.0.2.32:5062;lr;ue=a1>"}
	back := []string{"<sip:192.0.2.31:6062;lr>", "<sip:192.0.2.33:5062;lr;ue=b1>"}
	rewritten := []string{"<sip:192.0.2.31:5060;lr=on>", "<sip:192.0.2.32:5062;lr=on;ue=a1>"}
	d := s.newDialog("leg")
	d.callID, d.local, d.remote, d.routes = callID, "<sip:+447700900101@ims.example.test>;tag=a1", "<sip:+447700900102@ims.example.test>;tag=b1", back
	tk := newTakeover(d, "o", onward)
	tk.state.Store(takeoverReady)
	pc := &proxiedCall{}
	pc.held.Store(tk)
	pc.taken.Store(true)
	s.proxied.put(callID+"|o", pc)

	cseq := 10
	send := func(t *testing.T, method, from, to string, routes []string) {
		t.Helper()
		cseq++
		var b strings.Builder
		fmt.Fprintf(&b, "%s sip:+447700900101@192.0.2.32:5062 SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\n", method, scscf.LocalAddr(), sip.NewBranch())
		fmt.Fprintf(&b, "Route: <sip:%s;lr;tas=o>\r\n", l.LocalAddr())
		for _, r := range routes {
			fmt.Fprintf(&b, "Route: %s\r\n", r)
		}
		fmt.Fprintf(&b, "From: <sip:+447700900102@ims.example.test>;tag=%s\r\nTo: <sip:+447700900101@ims.example.test>;tag=%s\r\n", from, to)
		fmt.Fprintf(&b, "Call-ID: %s\r\nCSeq: %d %s\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", callID, cseq, method)
		if _, err := scscf.WriteToUDPAddrPort([]byte(b.String()), l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	final := func(t *testing.T) *sip.Message {
		t.Helper()
		buf := make([]byte, 8192)
		_ = scscf.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, _, err := scscf.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("no final response to the request (CSeq %d)", cseq)
			}
			m, err := sip.Parse(buf[:n])
			if err != nil || m.IsRequest() || m.StatusCode < 200 {
				continue
			}
			if seq, _, _ := m.CSeq(); int(seq) == cseq {
				return m
			}
		}
	}
	counted := s.M.Sessions.With("tas", "transfer", "party_tags_other_side")
	warned := func() int {
		return strings.Count(logs.String(), "it came by another route than the party's")
	}

	t.Run("the transferor's late BYE", func(t *testing.T) {
		send(t, sip.MethodBye, "a1", "b1", back)
		if got := final(t); got.StatusCode != 200 {
			t.Fatalf("the transferor's late BYE got %d, want 200", got.StatusCode)
		}
		if n := counted.Value(); n != 0 {
			t.Fatalf("the transferor's late BYE, with its own tags, counted %d times", n)
		}
	})

	t.Run("a BYE with the party's tags by another route", func(t *testing.T) {
		send(t, sip.MethodBye, "b1", "a1", rewritten)
		if got := final(t); got.StatusCode != 200 {
			t.Fatalf("the BYE got %d, want 200 as the transferor's late BYE gets", got.StatusCode)
		}
		if tk.state.Load() != takeoverReady || d.done() {
			t.Fatal("the BYE by another route was taken as the party's")
		}
		if n := counted.Value(); n != 1 {
			t.Fatalf("counted %d times, want once", n)
		}
		logged := logs.String()
		if warned() != 1 || !strings.Contains(logged, "call_id="+callID) || !strings.Contains(logged, "hop=o") {
			t.Fatalf("the request is not logged with its call and entry:\n%s", logged)
		}
		if strings.Contains(logged, "192.0.2.") || strings.Contains(logged, "lr=on") {
			t.Fatalf("the log line tells the route:\n%s", logged)
		}
	})

	t.Run("an ACK with the party's tags by another route", func(t *testing.T) {
		send(t, sip.MethodAck, "b1", "a1", rewritten)
		for deadline := time.Now().Add(3 * time.Second); counted.Value() != 2; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the ACK by another route counted %d times in all, want 2", counted.Value())
			}
		}
		if warned() != 1 {
			t.Fatalf("logged %d times in ten seconds, want once:\n%s", warned(), logs.String())
		}
	})
}
