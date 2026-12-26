package tas

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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

// The crossed answer tests run on their own loopback address: the TAS's
// listener and media, and the stand-in S-CSCF.
const crossedAddr = "127.0.0.214"

const (
	crossedNumber = "+447700900123"
	// crossedCallee is the callee's Contact in its 2xx: the BYE's
	// Request-URI. The BYE itself goes by the route set the 2xx gave.
	crossedCallee = "sip:callee@192.0.2.10:5060"
)

var crossedSDP = []byte("v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n")

// crossedSCSCF stands in for the S-CSCF and the callee beyond it. It rings
// every new INVITE (180). A CANCEL it answers 200, and then answers the
// INVITE the CANCEL is for 200 OK as well, after delay (none: at once,
// the 2xx crossing the CANCEL), as a callee does that answers just as the
// caller gives up; it repeats that 2xx once, 200 ms later, as a callee
// does until the ACK comes. Its 2xx record-routes the call through
// itself, so the TAS's ACK and BYE come back to it. It answers every other
// request 200 and keeps every request.
type crossedSCSCF struct {
	conn    *net.UDPConn
	delay   time.Duration
	rung    chan string // each new INVITE's Call-ID, once rung
	mu      sync.Mutex
	got     []*sip.Message
	invites map[string]crossedInvite
}

type crossedInvite struct {
	m    *sip.Message
	from netip.AddrPort
}

func newCrossedSCSCF(t *testing.T, delay time.Duration) *crossedSCSCF {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(crossedAddr)})
	if err != nil {
		t.Fatal(err)
	}
	s := &crossedSCSCF{conn: c, delay: delay, rung: make(chan string, 16), invites: map[string]crossedInvite{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if m, err := sip.Parse(append([]byte(nil), buf[:n]...)); err == nil && m.StatusCode == 0 {
				s.handle(m, from)
			}
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	return s
}

func (s *crossedSCSCF) uri() string { return "sip:" + s.conn.LocalAddr().String() }

func (s *crossedSCSCF) send(m *sip.Message, to netip.AddrPort) {
	_, _ = s.conn.WriteToUDPAddrPort(m.Bytes(), to)
}

func (s *crossedSCSCF) handle(m *sip.Message, from netip.AddrPort) {
	s.mu.Lock()
	s.got = append(s.got, m)
	s.mu.Unlock()
	switch m.Method {
	case sip.MethodAck:
	case sip.MethodInvite:
		if m.ToTag() != "" {
			s.send(sip.NewResponse(m, 200, "", ""), from)
			return
		}
		s.mu.Lock()
		_, again := s.invites[m.CallID()]
		if !again {
			s.invites[m.CallID()] = crossedInvite{m, from}
		}
		s.mu.Unlock()
		s.send(sip.NewResponse(m, 180, "", "callee"), from)
		if !again {
			s.rung <- m.CallID()
		}
	case sip.MethodCancel:
		s.send(sip.NewResponse(m, 200, "", ""), from)
		s.mu.Lock()
		inv, ok := s.invites[m.CallID()]
		s.mu.Unlock()
		if !ok {
			return
		}
		ok200 := sip.NewResponse(inv.m, 200, "", "callee")
		ok200.Add(sip.HdrRecordRoute, "<"+s.uri()+";lr>")
		ok200.Add(sip.HdrContact, "<"+crossedCallee+">")
		ok200.SetBody("application/sdp", crossedSDP)
		answer := func() {
			s.send(ok200, inv.from)
			time.AfterFunc(200*time.Millisecond, func() { s.send(ok200, inv.from) })
		}
		if s.delay == 0 {
			answer()
		} else {
			time.AfterFunc(s.delay, answer)
		}
	default:
		s.send(sip.NewResponse(m, 200, "", ""), from)
	}
}

// ringing waits for a new INVITE to be rung and returns its Call-ID.
func (s *crossedSCSCF) ringing(t *testing.T) string {
	t.Helper()
	select {
	case id := <-s.rung:
		return id
	case <-time.After(10 * time.Second):
		t.Fatal("no INVITE reached the S-CSCF")
		return ""
	}
}

// requests are the requests of a method in a call, once each: a
// retransmission (the same Via) is not another.
func (s *crossedSCSCF) requests(callID, method string) []*sip.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []*sip.Message
	for _, m := range s.got {
		if m.CallID() == callID && m.Method == method && !seen[m.First(sip.HdrVia)] {
			seen[m.First(sip.HdrVia)] = true
			out = append(out, m)
		}
	}
	return out
}

// hungUp checks that the call answered as it was cancelled was
// acknowledged and hung up: one BYE, to the callee's Contact by the route
// set its 2xx gave, in the dialog the 2xx made, even with the 2xx
// repeated.
func (s *crossedSCSCF) hungUp(t *testing.T, callID string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); len(s.requests(callID, sip.MethodBye)) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no BYE for the call answered as it was cancelled (%d ACKs)", len(s.requests(callID, sip.MethodAck)))
		}
	}
	time.Sleep(500 * time.Millisecond) // the repeated 2xx, and any second BYE
	if n := len(s.requests(callID, sip.MethodAck)); n == 0 {
		t.Error("the 2xx was not acknowledged")
	}
	byes := s.requests(callID, sip.MethodBye)
	if len(byes) != 1 {
		t.Fatalf("%d BYEs, want 1", len(byes))
	}
	s.mu.Lock()
	inv := s.invites[callID].m
	s.mu.Unlock()
	bye := byes[0]
	n, method, _ := bye.CSeq()
	if bye.RequestURI != crossedCallee || len(bye.Values(sip.HdrRoute)) != 1 || bye.First(sip.HdrRoute) != "<"+s.uri()+";lr>" ||
		method != sip.MethodBye || n < 2 || bye.FromTag() != inv.FromTag() || bye.ToTag() != "callee" {
		t.Fatalf("the BYE: %s, Route %q, CSeq %d %s, tags %q %q", bye.RequestURI, bye.Values(sip.HdrRoute), n, method, bye.FromTag(), bye.ToTag())
	}
}

// crossedTAS is a TAS with a SIP listener and media on crossedAddr, whose
// S-CSCF is s.
func crossedTAS(t *testing.T, s *crossedSCSCF) *TAS {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	cfg := config.Default()
	cfg.TAS.BuiltinVoice = new(bool)
	cfg.Data.Dir = t.TempDir()
	cfg.TAS.Media = config.TASMedia{Address: crossedAddr, PortMin: 47140, PortMax: 47179, Codecs: []string{"PCMA"}}
	cfg.ApplyDefaults()
	cfg.TAS.SCSCF = s.uri()
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	as, err := New(core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, events.NewBus(16), table))
	if err != nil {
		t.Fatal(err)
	}
	as.Node = eng.NewNode(as, NodeConfig(cfg))
	l, err := tm.Listen(transport.ListenerConfig{Name: "t", Proto: "UDP", Addr: netip.MustParseAddrPort(crossedAddr + ":0"), Workers: 1}, as.Node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	as.Node.SetListeners([]*transport.Listener{l})
	if err := as.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(as.Close)
	if as.Media() == nil {
		t.Fatal("no TAS media")
	}
	return as
}

// crossedReleased waits for the TAS's dialogs, sessions and media to be
// released.
func crossedReleased(t *testing.T, as *TAS) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); as.Dialogs() != 0 || as.Sessions().Now != 0 || as.Media().Active() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("left: %d dialogs, %d sessions, %d media endpoints", as.Dialogs(), as.Sessions().Now, as.Media().Active())
		}
	}
}

// TestCrossedAnswerHungUp (B16-1, V16-1): when a call the TAS makes is
// answered just as the TAS cancels it, the 2xx crossing the CANCEL (RFC
// 3261 §9.1), the call is reported cancelled and hung up: the 2xx is
// acknowledged and the callee sent one BYE, by the route set the 2xx
// gave. The dialog has ended by the time invite returns, so that ending
// it, as every caller then does, sends nothing and runs no end hook
// again; the TAS's dialogs, sessions and media are released as after any
// hang-up. Before the fix invite left the BYE to a goroutine that the
// caller's end of the dialog, a moment later, usually stopped. A 2xx that
// comes after invite has given up waiting for the final response is hung
// up the same way.
func TestCrossedAnswerHungUp(t *testing.T) {
	place := func(t *testing.T, s *crossedSCSCF, as *TAS, rounds int) {
		t.Helper()
		ran := make(chan struct{}, rounds)
		for round := range rounds {
			ctx, cancel := context.WithCancel(context.Background())
			out := make(chan string, 1)
			go func() {
				out <- as.CallOut(ctx, callOut{Number: crossedNumber, CallerID: "130", App: "crossed", Run: func(*Call) { ran <- struct{}{} }})
			}()
			callID := s.ringing(t)
			cancel()
			select {
			case got := <-out:
				if got != "no-answer" {
					t.Fatalf("round %d: %q, want no-answer", round, got)
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("round %d: the call out did not return", round)
			}
			s.hungUp(t, callID)
			crossedReleased(t, as)
		}
		select {
		case <-ran:
			t.Fatal("the application ran on a call it was told was cancelled")
		default:
		}
	}
	t.Run("call out", func(t *testing.T) {
		s := newCrossedSCSCF(t, 0)
		place(t, s, crossedTAS(t, s), 5)
	})
	t.Run("invite", func(t *testing.T) {
		s := newCrossedSCSCF(t, 0)
		as := crossedTAS(t, s)
		for round := range 3 {
			d := as.newDialog("leg")
			var ends atomic.Int32
			var by atomic.Value
			d.whenEnded(func(b string) { ends.Add(1); by.Store(b) })
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				select {
				case <-s.rung:
				case <-time.After(10 * time.Second):
				}
				cancel()
			}()
			code, err := as.invite(ctx, d, "<tel:+447700900101>", "tel:"+crossedNumber, "tel:+447700900101", crossedSDP, nil)
			if code != 487 || !errors.Is(err, context.Canceled) {
				t.Fatalf("round %d: invite returned %d %v, want 487 and the context's cancellation", round, code, err)
			}
			if !d.done() {
				t.Fatalf("round %d: the dialog of a call answered as it was cancelled had not ended when invite returned", round)
			}
			if d.target != crossedCallee || string(d.answer) != string(crossedSDP) {
				t.Fatalf("round %d: the dialog the 2xx made was not recorded: target %q", round, d.target)
			}
			d.end("tas") // as every caller of invite does with a call it was told was not answered
			if n, b := ends.Load(), by.Load(); n != 1 || b != "tas" {
				t.Fatalf("round %d: the end hooks ran %d times (by %v), want once, by the TAS", round, n, b)
			}
			s.hungUp(t, d.callID)
			crossedReleased(t, as)
		}
	})
	t.Run("late answer", func(t *testing.T) {
		old := inviteCancelWait
		inviteCancelWait = 200 * time.Millisecond
		t.Cleanup(func() { inviteCancelWait = old })
		s := newCrossedSCSCF(t, 700*time.Millisecond)
		place(t, s, crossedTAS(t, s), 2)
	})
}
