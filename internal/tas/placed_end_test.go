package tas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// The tests of the calls the TAS makes and how they end run on their own
// loopback address: the TAS's listener and media, and the stand-in
// S-CSCF.
const placedAddr = "127.0.0.219"

// placedParty is the number the tests' calls are counted busy for.
const placedParty = "447700900101"

// placedContact is the Contact of a device that answers a call in a
// placedSCSCF's 2xx with its tag: "callee" is crossedCallee, any other
// a device of its own.
func placedContact(tag string) string {
	if tag == "callee" {
		return crossedCallee
	}
	return "sip:" + tag + "@192.0.2.11:5060"
}

// placedSCSCF stands in for the S-CSCF and the devices beyond it. A new
// INVITE is rung (180) and answered by each device of tags in turn, 50 ms
// apart, as a forked INVITE is (a 2xx each, with its own tag and
// Contact), at once or when the CANCEL comes (onCancel); each 2xx
// record-routes the call through the stand-in, so the TAS's ACK and BYE
// in every dialog come back to it, and is repeated once 200 ms later, as
// a device does until the ACK comes. answered runs before a device's
// first 2xx goes, as the TAS's entry in a call counts it busy then
// (watchAnswer). Every other request is answered 200. It keeps every
// request and response.
type placedSCSCF struct {
	conn     *net.UDPConn
	tags     []string
	onCancel bool
	rung     chan string
	mu       sync.Mutex
	answered func(callID string)
	got      []*sip.Message
	resps    []*sip.Message
	invites  map[string]crossedInvite
}

func newPlacedSCSCF(t *testing.T, onCancel bool, tags ...string) *placedSCSCF {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(placedAddr)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", placedAddr, err)
	}
	s := &placedSCSCF{conn: c, tags: tags, onCancel: onCancel, rung: make(chan string, 16), invites: map[string]crossedInvite{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			m, err := sip.Parse(append([]byte(nil), buf[:n]...))
			if err != nil {
				continue
			}
			if m.StatusCode != 0 {
				s.mu.Lock()
				s.resps = append(s.resps, m)
				s.mu.Unlock()
				continue
			}
			s.handle(m, from)
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	return s
}

func (s *placedSCSCF) uri() string { return "sip:" + s.conn.LocalAddr().String() }

// whenAnswered sets answered.
func (s *placedSCSCF) whenAnswered(f func(callID string)) {
	s.mu.Lock()
	s.answered = f
	s.mu.Unlock()
}

func (s *placedSCSCF) send(m *sip.Message, to netip.AddrPort) {
	_, _ = s.conn.WriteToUDPAddrPort(m.Bytes(), to)
}

func (s *placedSCSCF) handle(m *sip.Message, from netip.AddrPort) {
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
		if again {
			return
		}
		if len(s.tags) > 0 {
			s.send(sip.NewResponse(m, 180, "", s.tags[0]), from)
		}
		if !s.onCancel {
			s.answer(m.CallID())
		}
		s.rung <- m.CallID()
	case sip.MethodCancel:
		s.send(sip.NewResponse(m, 200, "", ""), from)
		if s.onCancel {
			s.answer(m.CallID())
		}
	default:
		s.send(sip.NewResponse(m, 200, "", ""), from)
	}
}

// answer answers a call from each device in turn.
func (s *placedSCSCF) answer(callID string) {
	s.mu.Lock()
	inv, ok := s.invites[callID]
	answered := s.answered
	s.mu.Unlock()
	if !ok {
		return
	}
	for i, tag := range s.tags {
		ok200 := s.ok200(inv, tag)
		time.AfterFunc(time.Duration(i)*50*time.Millisecond, func() {
			if answered != nil {
				answered(callID)
			}
			s.send(ok200, inv.from)
			time.AfterFunc(200*time.Millisecond, func() { s.send(ok200, inv.from) })
		})
	}
}

// ok200 is the 2xx of the device of tag to the INVITE of inv.
func (s *placedSCSCF) ok200(inv crossedInvite, tag string) *sip.Message {
	ok200 := sip.NewResponse(inv.m, 200, "", tag)
	ok200.Add(sip.HdrRecordRoute, "<"+s.uri()+";lr>")
	ok200.Add(sip.HdrContact, "<"+placedContact(tag)+">")
	ok200.SetBody("application/sdp", crossedSDP)
	return ok200
}

// late answers a call again, once and at once, from the device of tag:
// an answer that comes as late as it may (the INVITE's transaction takes
// 2xx for 64*T1 after the first), counted busy as it passes the TAS's
// entry in the call (answered).
func (s *placedSCSCF) late(callID, tag string) {
	s.mu.Lock()
	inv, ok := s.invites[callID]
	answered := s.answered
	s.mu.Unlock()
	if !ok {
		return
	}
	if answered != nil {
		answered(callID)
	}
	s.send(s.ok200(inv, tag), inv.from)
}

// ringing waits for a new INVITE to be rung and returns its Call-ID.
func (s *placedSCSCF) ringing(t *testing.T) string {
	t.Helper()
	select {
	case id := <-s.rung:
		return id
	case <-time.After(10 * time.Second):
		t.Fatal("no INVITE reached the S-CSCF")
		return ""
	}
}

// requests are the requests of a method in a call in the dialog of a To
// tag ("": any), once each: a retransmission (the same Via) is not
// another.
func (s *placedSCSCF) requests(callID, method, tag string) []*sip.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []*sip.Message
	for _, m := range s.got {
		if m.CallID() == callID && m.Method == method && (tag == "" || m.ToTag() == tag) && !seen[m.First(sip.HdrVia)] {
			seen[m.First(sip.HdrVia)] = true
			out = append(out, m)
		}
	}
	return out
}

// waitFor waits up to ten seconds for n requests (requests).
func (s *placedSCSCF) waitFor(t *testing.T, n int, callID, method, tag string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); len(s.requests(callID, method, tag)) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d %s in the dialog of tag %q, want %d", len(s.requests(callID, method, tag)), method, tag, n)
		}
	}
}

// do sends a request to the TAS (at) from the stand-in, as the S-CSCF
// would, and waits for its final response.
func (s *placedSCSCF) do(t *testing.T, at netip.AddrPort, method, ruri, from, to, callID string, cseq int, routes ...string) *sip.Message {
	t.Helper()
	m := proxy.NewRequest(method, ruri, from, to, callID, cseq)
	for _, r := range routes {
		m.Add(sip.HdrRoute, r)
	}
	return s.doMsg(t, at, m)
}

// doMsg is do for a request already made (without its Via).
func (s *placedSCSCF) doMsg(t *testing.T, at netip.AddrPort, m *sip.Message) *sip.Message {
	t.Helper()
	callID := m.CallID()
	cseq, method, _ := m.CSeq()
	local := s.conn.LocalAddr().(*net.UDPAddr)
	m.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.IP.String(), local.Port, sip.NewBranch(), true))
	s.send(m, at)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		for _, r := range s.resps {
			if n, mth, _ := r.CSeq(); r.CallID() == callID && n == cseq && mth == method && r.StatusCode >= 200 {
				s.mu.Unlock()
				return r
			}
		}
		s.mu.Unlock()
	}
	t.Fatalf("no final response to the %s (CSeq %d)", method, cseq)
	return nil
}

// placedTAS is a TAS with a SIP listener and media on placedAddr, whose
// S-CSCF is s. log (nil: none) is its log; advertise, when set, the
// address its listener advertises, which makes the node a live one to
// the egress guard; tweak changes its configuration.
func placedTAS(t *testing.T, s *placedSCSCF, log *slog.Logger, advertise string, tweak func(cfg *config.Config)) *TAS {
	t.Helper()
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), log)
	cfg := config.Default()
	cfg.TAS.BuiltinVoice = new(bool)
	cfg.Data.Dir = t.TempDir()
	cfg.TAS.Media = config.TASMedia{Address: placedAddr, PortMin: 47200, PortMax: 47239, Codecs: []string{"PCMA"}}
	cfg.ApplyDefaults()
	cfg.TAS.SCSCF = s.uri()
	if tweak != nil {
		tweak(cfg)
	}
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	as, err := New(core.NewEnv(cfg, log, eng, events.NewBus(16), table))
	if err != nil {
		t.Fatal(err)
	}
	as.Node = eng.NewNode(as, NodeConfig(cfg))
	l, err := tm.Listen(transport.ListenerConfig{Name: "t", Proto: "UDP", Addr: netip.MustParseAddrPort(placedAddr + ":0"), Advertise: advertise, Workers: 1}, as.Node.Handler())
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

// placedAt is the TAS's listener.
func placedAt(as *TAS) netip.AddrPort { return as.Node.Listeners()[0].LocalAddr() }

// placedLeg is a call the TAS made (placed) or a dialog of a call it
// proxies, established: its tag a1, the callee's b1, its BYE's route set
// route. setup, when given, finishes the dialog before the TAS has it.
func placedLeg(as *TAS, callID, route string, placed bool, setup ...func(d *dialog)) *dialog {
	d := as.newDialog("leg")
	d.callID, d.local, d.remote, d.target = callID, "<tel:+"+placedParty+">;tag=a1", "<tel:"+crossedNumber+">;tag=b1", crossedCallee
	d.routes = []string{route}
	d.contact = "<sip:" + d.id + "@" + placedAt(as).String() + ">"
	d.coreOnly, d.placed = true, placed
	for _, f := range setup {
		f(d)
	}
	as.track(d)
	return d
}

// placedLog keeps what a TAS logs.
type placedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *placedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *placedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// logger logs to l.
func (l *placedLog) logger() *slog.Logger { return slog.New(slog.NewTextHandler(l, nil)) }

// reported says whether l has a recovered panic logged with its stack
// from where (safe).
func (l *placedLog) reported(where string) bool {
	for _, line := range strings.Split(l.String(), "\n") {
		if strings.Contains(line, `msg="recovered from panic"`) && strings.Contains(line, `where="`+where+`"`) &&
			strings.Contains(line, `stack="goroutine`) {
			return true
		}
	}
	return false
}

// placedEventually waits up to ten seconds for ok, and says whether it
// came.
func placedEventually(ok func() bool) bool {
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			return ok()
		}
	}
	return true
}

// placedReleased waits for the TAS's dialogs, sessions and media to be
// released.
func placedReleased(t *testing.T, as *TAS) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); as.Dialogs() != 0 || as.Sessions().Now != 0 || as.Media().Active() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("left: %d dialogs, %d sessions, %d media endpoints", as.Dialogs(), as.Sessions().Now, as.Media().Active())
		}
	}
}

// TestForkedAnswerHungUp (V12A-4, RFC 3261 §13.2.2.4): a call the TAS
// makes, whose INVITE forked, answered by two devices: the first 2xx's
// dialog is the call, and the other device's 2xx gets an ACK of its own
// dialog (its To tag, Contact and route set), never the call's, and a
// BYE at once. Its repeats get its ACK again. The call's busy record,
// the TAS's sessions and dialogs, and what the TAS counts are as a call
// answered by one device leaves them, until the call ends as any does; a
// call cancelled as both devices answer is hung up in both dialogs, its
// busy record ended though the second 2xx came after the call ended, as
// it counts the call busy again at the TAS's entry. Before, the TAS sent
// the second device the call's own ACK, which acknowledges nothing it
// knows, and left it to hang up the call on its own after 32 s, in a
// dialog the TAS then took for the call's.
//
// VF13A-1: answers with ever new tags after the call ended, more than
// maxForks of them: the first maxForks are hung up in dialogs of their
// own, and none past the cap gets a request, but the count each makes at
// the TAS's entry as it passes ends all the same. Before, the count made
// by an answer past the cap stayed until the six-hour sweep.
func TestForkedAnswerHungUp(t *testing.T) {
	notCore := func(as *TAS) uint64 { return as.M.Sessions.With("tas", "dialog", "own_route_not_core").Value() }
	// own checks a device's dialog: its ACK (one per 2xx it sent, at
	// least) and one BYE, each to its Contact by the route set its 2xx
	// gave, in its dialog, and no request of another dialog to it.
	own := func(t *testing.T, s *placedSCSCF, callID, tag string, acks int, from string) {
		t.Helper()
		route := "<" + s.uri() + ";lr>"
		if n := len(s.requests(callID, sip.MethodAck, tag)); n < acks {
			t.Fatalf("%d ACKs in the dialog of %s, want %d at least", n, tag, acks)
		}
		for _, m := range append(s.requests(callID, sip.MethodAck, tag), s.requests(callID, sip.MethodBye, tag)...) {
			n, method, _ := m.CSeq()
			want := uint32(1)
			if m.Method == sip.MethodBye {
				want = 2
			}
			if m.RequestURI != placedContact(tag) || len(m.Values(sip.HdrRoute)) != 1 || m.First(sip.HdrRoute) != route ||
				n < want || method != m.Method || m.FromTag() != from {
				t.Fatalf("the %s in the dialog of %s: %s, Route %q, CSeq %d %s, From tag %q", m.Method, tag, m.RequestURI, m.Values(sip.HdrRoute), n, method, m.FromTag())
			}
		}
		for _, method := range []string{sip.MethodAck, sip.MethodBye} {
			for _, m := range s.requests(callID, method, "") {
				if m.RequestURI == placedContact(tag) && m.ToTag() != tag {
					t.Fatalf("a %s of the dialog of %s went to the device of %s", method, m.ToTag(), tag)
				}
			}
		}
	}

	t.Run("after the answer", func(t *testing.T) {
		s := newPlacedSCSCF(t, false, "callee", "fork2")
		as := placedTAS(t, s, nil, "", nil)
		s.whenAnswered(func(callID string) { as.busy.start(callID, placedParty) })
		before := notCore(as)
		d := as.newDialog("leg")
		code, err := as.invite(context.Background(), d, "<tel:+"+placedParty+">", "tel:"+crossedNumber, "tel:+"+placedParty, crossedSDP, nil)
		if code != 200 || err != nil {
			t.Fatalf("invite: %d %v", code, err)
		}
		if tagOf(d.remote) != "callee" || d.target != crossedCallee {
			t.Fatalf("the call is the dialog of %q at %s, want the first answer's", tagOf(d.remote), d.target)
		}
		s.waitFor(t, 1, d.callID, sip.MethodBye, "fork2")
		time.Sleep(500 * time.Millisecond) // the repeated 2xx, and any second BYE
		own(t, s, d.callID, "fork2", 2, tagOf(d.local))
		own(t, s, d.callID, "callee", 2, tagOf(d.local))
		if n := len(s.requests(d.callID, sip.MethodBye, "fork2")); n != 1 {
			t.Fatalf("%d BYEs to the other device, want 1", n)
		}
		if n := len(s.requests(d.callID, sip.MethodBye, "callee")); n != 0 {
			t.Fatalf("the call was hung up (%d BYEs)", n)
		}
		if n := as.busy.active(placedParty); n != 1 {
			t.Fatalf("counted busy %d times while the call goes on, want 1", n)
		}
		if as.Dialogs() != 1 || as.Sessions().Now != 1 || d.done() {
			t.Fatalf("%d dialogs and %d sessions while the call goes on (ended %v), want 1 each", as.Dialogs(), as.Sessions().Now, d.done())
		}
		if n := notCore(as) - before; n != 0 {
			t.Fatalf("%d requests refused", n)
		}
		// The call ends as any does.
		d.hangup("")
		if n := len(s.requests(d.callID, sip.MethodBye, "callee")); n != 1 {
			t.Fatalf("%d BYEs ending the call, want 1", n)
		}
		if n := as.busy.active(placedParty); n != 0 {
			t.Fatalf("counted busy %d times after the call ended, want 0", n)
		}
		placedReleased(t, as)
	})

	t.Run("as it is cancelled", func(t *testing.T) {
		s := newPlacedSCSCF(t, true, "callee", "fork2")
		as := placedTAS(t, s, nil, "", nil)
		s.whenAnswered(func(callID string) { as.busy.start(callID, placedParty) })
		for round := range 3 {
			d := as.newDialog("leg")
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				select {
				case <-s.rung:
				case <-time.After(10 * time.Second):
				}
				cancel()
			}()
			code, err := as.invite(ctx, d, "<tel:+"+placedParty+">", "tel:"+crossedNumber, "tel:+"+placedParty, crossedSDP, nil)
			if code != 487 || !errors.Is(err, context.Canceled) {
				t.Fatalf("round %d: invite returned %d %v, want 487 and the context's cancellation", round, code, err)
			}
			d.end("tas")
			s.waitFor(t, 1, d.callID, sip.MethodBye, "callee")
			s.waitFor(t, 1, d.callID, sip.MethodBye, "fork2")
			time.Sleep(500 * time.Millisecond)
			own(t, s, d.callID, "callee", 1, tagOf(d.local))
			own(t, s, d.callID, "fork2", 1, tagOf(d.local))
			for _, tag := range []string{"callee", "fork2"} {
				if n := len(s.requests(d.callID, sip.MethodBye, tag)); n != 1 {
					t.Fatalf("round %d: %d BYEs in the dialog of %s, want 1", round, n, tag)
				}
			}
			if n := as.busy.active(placedParty); n != 0 {
				t.Fatalf("round %d: counted busy %d times after the call was cancelled, want 0", round, n)
			}
			placedReleased(t, as)
		}
	})

	t.Run("new tags past the cap after the call ended", func(t *testing.T) {
		s := newPlacedSCSCF(t, false, "callee")
		as := placedTAS(t, s, nil, "", nil)
		s.whenAnswered(func(callID string) { as.busy.start(callID, placedParty) })
		d := as.newDialog("leg")
		code, err := as.invite(context.Background(), d, "<tel:+"+placedParty+">", "tel:"+crossedNumber, "tel:+"+placedParty, crossedSDP, nil)
		if code != 200 || err != nil {
			t.Fatalf("invite: %d %v", code, err)
		}
		d.hangup("")
		if n := as.busy.active(placedParty); n != 0 {
			t.Fatalf("counted busy %d times after the call ended, want 0", n)
		}
		var late []string
		for i := range maxForks + 2 {
			late = append(late, fmt.Sprintf("late%02d", i))
		}
		// Up to the cap, one at a time: each is hung up in a dialog of its
		// own, its count ended before its BYE goes (fork).
		for _, tag := range late[:maxForks] {
			s.late(d.callID, tag)
			s.waitFor(t, 1, d.callID, sip.MethodBye, tag)
			own(t, s, d.callID, tag, 1, tagOf(d.local))
		}
		if n := as.busy.active(placedParty); n != 0 {
			t.Fatalf("counted busy %d times after %d late answers were hung up, want 0", n, maxForks)
		}
		// Past it.
		for _, tag := range late[maxForks:] {
			s.late(d.callID, tag)
		}
		if !placedEventually(func() bool { return as.busy.active(placedParty) == 0 }) {
			t.Fatalf("counted busy %d times after answers past the cap came for the ended call, want 0", as.busy.active(placedParty))
		}
		time.Sleep(300 * time.Millisecond) // any request to a device past the cap
		for _, tag := range late[maxForks:] {
			if n := len(s.requests(d.callID, sip.MethodAck, tag)) + len(s.requests(d.callID, sip.MethodBye, tag)); n != 0 {
				t.Fatalf("%d requests in the dialog of %s, past the cap", n, tag)
			}
			for _, method := range []string{sip.MethodAck, sip.MethodBye} {
				for _, m := range s.requests(d.callID, method, "") {
					if m.RequestURI == placedContact(tag) {
						t.Fatalf("a %s of the dialog of %s went to the device of %s, past the cap", method, m.ToTag(), tag)
					}
				}
			}
		}
		if n := as.busy.active(placedParty); n != 0 {
			t.Fatalf("counted busy %d times, want 0", n)
		}
		if n := len(s.requests(d.callID, sip.MethodBye, "callee")); n != 1 {
			t.Fatalf("%d BYEs ending the call, want 1", n)
		}
		placedReleased(t, as)
	})
}

// TestEntryByeOfAnotherDialog (V12A-4): at the TAS's entry in a call, a
// BYE ends the call's records only in the dialog the call's record was
// made for: another dialog of the call, as a forked INVITE answered by a
// second device makes, which its caller hangs up at once, ends neither
// the busy record nor the call's record. Before, any BYE with the
// Call-ID did. The call's own BYE, either way round, still does.
func TestEntryByeOfAnotherDialog(t *testing.T) {
	s := newPlacedSCSCF(t, false)
	as := placedTAS(t, s, nil, "", nil)
	at := placedAt(as)
	entry := "<sip:" + at.String() + ";lr;tas=o>"
	next := "<" + s.uri() + ";lr>"
	const caller, callee = "<tel:+447700900101>", "<tel:+447700900123>"
	for _, c := range []struct {
		what     string
		from, to string
	}{
		{"the caller's", caller + ";tag=a1", callee + ";tag=b1"},
		{"the callee's", callee + ";tag=b1", caller + ";tag=a1"},
	} {
		t.Run(c.what, func(t *testing.T) {
			callID := "entry-" + sip.NewTag() + "@ims.example.test"
			pd := &proxy.Dialog{CallID: callID, Caller: proxy.DialogSide{To: caller + ";tag=a1"}, Callee: proxy.DialogSide{To: callee + ";tag=b1"}}
			as.proxied.put(callID+"|o", &proxiedCall{pd: pd, s: served{uri: "tel:+" + placedParty, key: placedParty, orig: true}, caller: true})
			as.busy.start(callID, placedParty)
			// The BYE of the other device's dialog (tag f2).
			if res := s.do(t, at, sip.MethodBye, placedContact("f2"), caller+";tag=a1", callee+";tag=f2", callID, 2, entry, next); res.StatusCode != 200 {
				t.Fatalf("the other dialog's BYE: %d", res.StatusCode)
			}
			if n := as.busy.active(placedParty); n != 1 {
				t.Fatalf("counted busy %d times after another dialog's BYE, want 1", n)
			}
			if as.proxied.get(callID+"|o") == nil {
				t.Fatal("the call's record went with another dialog's BYE")
			}
			// The call's own.
			if res := s.do(t, at, sip.MethodBye, crossedCallee, c.from, c.to, callID, 3, entry, next); res.StatusCode != 200 {
				t.Fatalf("the call's BYE: %d", res.StatusCode)
			}
			if n := as.busy.active(placedParty); n != 0 {
				t.Fatalf("counted busy %d times after the call's BYE, want 0", n)
			}
			if as.proxied.get(callID+"|o") != nil {
				t.Fatal("the call's record outlived its BYE")
			}
		})
	}
}

// TestAnswerResendContained (A5): the 2xx the TAS answers an INVITE with
// is resent until the ACK comes, and the call hung up when none does
// (answer). A panic there, in the hang-up's end hooks say, ends that
// goroutine only, logged with its stack and counted; the process goes on.
// Before, it was a bare goroutine: such a panic ended the process.
func TestAnswerResendContained(t *testing.T) {
	s := newPlacedSCSCF(t, false)
	logs := &placedLog{}
	as := placedTAS(t, s, logs.logger(), "", func(cfg *config.Config) {
		cfg.Timers.T1 = config.D(10 * time.Millisecond)
		cfg.Timers.T2 = config.D(40 * time.Millisecond)
	})
	ep, err := as.Media().NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	callID := "resend-" + sip.NewTag() + "@ims.example.test"
	d := placedLeg(as, callID, "<"+s.uri()+";lr>", false, func(d *dialog) {
		d.ep = ep
		d.whenEnded(func(string) { panic("an end hook's bug") })
	})
	before := safe.Panics()
	// A re-INVITE without an offer, straight to the TAS's dialog, whose
	// 2xx is never acknowledged.
	if res := s.do(t, placedAt(as), sip.MethodInvite, "sip:"+d.id+"@"+placedAt(as).String(), "<tel:"+crossedNumber+">;tag=b1",
		"<tel:+"+placedParty+">;tag=a1", callID, 7); res.StatusCode != 200 {
		t.Fatalf("the re-INVITE: %d", res.StatusCode)
	}
	if !placedEventually(func() bool { return logs.reported("tas 2xx resend") && safe.Panics() > before }) {
		t.Fatalf("no panic reported from the 2xx's resending (%d counted): %s", safe.Panics()-before, logs.String())
	}
	if !d.done() {
		t.Fatal("the call without an ACK did not end")
	}
	placedReleased(t, as)
}

// TestCallOutApplicationPanic (A5): an application CallOut runs on an
// answered call that panics is contained as the TAS's applications are
// (apps.go): logged as the application's ("TAS application panic", with
// it) and with its stack, counted, and the call hung up. Before, the
// recovery was CallOut's own: no stack, nothing counted.
func TestCallOutApplicationPanic(t *testing.T) {
	s := newPlacedSCSCF(t, false, "callee")
	logs := &placedLog{}
	as := placedTAS(t, s, logs.logger(), "", nil)
	before := safe.Panics()
	got := as.CallOut(context.Background(), callOut{Number: crossedNumber, CallerID: "130", App: "crashy", Run: func(*Call) { panic("an application's bug") }})
	if got != "answered" {
		t.Fatalf("CallOut: %q, want answered", got)
	}
	callID := s.ringing(t)
	if !placedEventually(func() bool {
		out := logs.String()
		return logs.reported("TAS application crashy") && strings.Contains(out, `msg="TAS application panic"`) && strings.Contains(out, "app=crashy") &&
			safe.Panics() > before
	}) {
		t.Fatalf("the application's panic was not reported as the TAS's applications' are (%d counted): %s", safe.Panics()-before, logs.String())
	}
	s.waitFor(t, 1, callID, sip.MethodBye, "callee")
	placedReleased(t, as)
}

// TestHangupsAtOnceOneBye (A5): of two hang-ups of a dialog at the same
// moment, only the one that ends the dialog sends a BYE. Before, both
// got past the check that it had not ended and sent one each.
func TestHangupsAtOnceOneBye(t *testing.T) {
	s := newPlacedSCSCF(t, false)
	as := placedTAS(t, s, nil, "", nil)
	for round := range 5 {
		callID := "twice-" + sip.NewTag() + "@ims.example.test"
		d := placedLeg(as, callID, "<"+s.uri()+";lr>", round%2 == 0)
		var ends int
		d.whenEnded(func(string) { ends++ })
		// Both hang-ups get past done() and wait for the dialog's lock,
		// held here, to build their BYEs.
		d.mu.Lock()
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() { defer wg.Done(); d.hangup("") }()
		}
		time.Sleep(100 * time.Millisecond)
		d.mu.Unlock()
		wg.Wait()
		time.Sleep(300 * time.Millisecond) // any second BYE
		if n := len(s.requests(callID, sip.MethodBye, "")); n != 1 {
			t.Fatalf("round %d: %d BYEs, want 1", round, n)
		}
		if ends != 1 {
			t.Fatalf("round %d: the end hooks ran %d times, want once", round, ends)
		}
	}
	placedReleased(t, as)
}
