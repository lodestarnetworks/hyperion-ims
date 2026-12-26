package tas

import (
	"context"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// TestAnswerRepeatsBounded (VF13A-5): a device that answered a call the
// TAS makes repeats its 2xx until the ACK reaches it, and a far end can
// repeat it as fast as it likes until the INVITE's transaction ends. Each
// repeat comes on the transport reader of the TAS's listener, which
// serves every peer there. The ACK it gets goes from elsewhere, and only
// one at a time in each dialog: the call's, and that of another device
// that answered the forked INVITE too. A repeat that comes while one is
// sending gets no other, and the ACK goes where the dialog's first went,
// its next hop found once. Here the lookup of each dialog's next hop is
// held up: a flood of repeats in either dialog leaves the reader free to
// answer another request, and starts no second lookup or send, nor any
// goroutine (VF14A-2); once the lookups go on, the repeats that came
// meanwhile get no ACK of their own. Every repeat that comes after that
// gets its dialog's ACK again (its tag, Contact and route set), with no
// other lookup. Before, the call's repeats were acknowledged on the
// reader, which a lookup held up held for every peer; another device's
// each started a goroutine of its own, as many at once as came.
func TestAnswerRepeatsBounded(t *testing.T) {
	s := newPlacedSCSCF(t, false) // it rings nothing and answers nothing itself
	as := placedTAS(t, s, nil, "", nil)
	at := placedAt(as)
	stand := s.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	// The route set of each device's 2xx leads through a name of its own,
	// which the resolver knows (as a pool's): the stand-in, once the gate
	// is open.
	const calleeHop, forkHop = "callee.slow.example.test", "fork2.slow.example.test"
	var (
		mu      sync.Mutex
		looked  = map[string]int{} // lookups of each name
		running = map[string]int{} // lookups of each name under way
		most    = map[string]int{} // the most under way at once
	)
	gate := make(chan struct{})
	var opened sync.Once
	open := func() { opened.Do(func() { close(gate) }) }
	t.Cleanup(open)
	as.Node.E.Res.SetPools(func(host string, _ int, proto, _ string) ([]transport.Target, bool) {
		if host != calleeHop && host != forkHop {
			return nil, false
		}
		mu.Lock()
		looked[host]++
		running[host]++
		most[host] = max(most[host], running[host])
		mu.Unlock()
		<-gate
		mu.Lock()
		running[host]--
		mu.Unlock()
		return []transport.Target{{Proto: proto, Addr: stand}}, true
	})
	lookups := func(host string) (n, atOnce, now int) {
		mu.Lock()
		defer mu.Unlock()
		return looked[host], most[host], running[host]
	}
	within := func(wait time.Duration, ok func() bool) bool {
		for deadline := time.Now().Add(wait); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				return ok()
			}
		}
		return true
	}

	d := as.newDialog("leg")
	d.callID = "repeats-" + sip.NewTag() + "@ims.example.test"
	type outcome struct {
		code int
		err  error
	}
	out := make(chan outcome, 1)
	go func() {
		code, err := as.invite(context.Background(), d, "<tel:+"+placedParty+">", "tel:"+crossedNumber, "tel:+"+placedParty, crossedSDP, nil)
		out <- outcome{code, err}
	}()
	if callID := s.ringing(t); callID != d.callID {
		t.Fatalf("the S-CSCF got the INVITE of %s, want %s", callID, d.callID)
	}
	s.mu.Lock()
	inv := s.invites[d.callID]
	s.mu.Unlock()
	// answer is the 2xx of the device of tag, its route set through host.
	route := func(host string) string { return "<sip:" + host + ":" + strconv.Itoa(int(stand.Port())) + ";lr>" }
	answer := func(tag, host string) *sip.Message {
		ok := s.ok200(inv, tag)
		ok.Set(sip.HdrRecordRoute, route(host))
		return ok
	}
	call, fork := answer("callee", calleeHop), answer("fork2", forkHop)
	// The call is answered, and its ACK's lookup held up; then another
	// device answers, and its ACK's lookup is held up too.
	s.send(call, inv.from)
	if !within(10*time.Second, func() bool { _, _, now := lookups(calleeHop); return now == 1 }) {
		t.Fatal("the call's ACK did not look up its next hop")
	}
	s.send(fork, inv.from)
	if !within(10*time.Second, func() bool { _, _, now := lookups(forkHop); return now == 1 }) {
		t.Fatal("the other device's ACK did not look up its next hop")
	}
	flood := func(m *sip.Message) {
		for range 100 {
			s.send(m, inv.from)
			time.Sleep(200 * time.Microsecond)
		}
	}
	// probe has the TAS answer a request that comes on its listener
	// behind the repeats: a BYE in no dialog (481), retransmitted as a
	// client's is until its answer comes, for five seconds at most.
	probes := 0
	probe := func(t *testing.T, behind string) {
		t.Helper()
		probes++
		callID := "probe-" + strconv.Itoa(probes) + "-" + sip.NewTag() + "@ims.example.test"
		m := proxy.NewRequest(sip.MethodBye, "sip:nobody@"+at.String(), "<sip:probe@192.0.2.1>;tag=p1", "<sip:nobody@"+at.String()+">;tag=p2", callID, 1)
		local := s.conn.LocalAddr().(*net.UDPAddr)
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.IP.String(), local.Port, sip.NewBranch(), true))
		answered := func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, r := range s.resps {
				if r.CallID() == callID && r.StatusCode >= 200 {
					return true
				}
			}
			return false
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			s.send(m, at)
			if within(500*time.Millisecond, answered) {
				return
			}
		}
		t.Errorf("the TAS did not answer a request that came behind %s: its listener's reader is held", behind)
	}

	before := runtime.NumGoroutine()
	flood(fork)
	probe(t, "the other device's repeats")
	if n, atOnce, _ := lookups(forkHop); n != 1 || atOnce != 1 {
		t.Errorf("the other device's repeats, its ACK's first lookup held up: %d lookups of its next hop, %d at once, want 1", n, atOnce)
	}
	flood(call)
	probe(t, "the call's repeats")
	if n, atOnce, _ := lookups(calleeHop); n != 1 || atOnce != 1 {
		t.Errorf("the call's repeats, its ACK's first lookup held up: %d lookups of its next hop, %d at once, want 1", n, atOnce)
	}
	// Nor did a repeat start a goroutine, to send its ACK or to wait for
	// the send under way: the ACKs being sent are each dialog's first.
	if n := ackRepeatGoroutines("(*dialog).repeatAck"); n != 0 {
		t.Errorf("%d goroutines for the repeats while each dialog's first ACK was being sent, want none", n)
	}
	if n := ackRepeatGoroutines("(*dialog).sendAckLocked"); n != 2 {
		t.Errorf("%d ACK sends under way, want 2: each dialog's first", n)
	}
	if grown := runtime.NumGoroutine() - before; grown > 20 {
		t.Errorf("the repeats left %d more goroutines", grown)
	}
	if t.Failed() {
		return
	}

	// The lookups go on: the call is answered and acknowledged, and the
	// other device's dialog acknowledged and hung up.
	open()
	select {
	case o := <-out:
		if o.code != 200 || o.err != nil {
			t.Fatalf("invite: %d %v", o.code, o.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("invite did not return once the lookup went on")
	}
	s.waitFor(t, 1, d.callID, sip.MethodAck, "callee")
	s.waitFor(t, 1, d.callID, sip.MethodAck, "fork2")
	s.waitFor(t, 1, d.callID, sip.MethodBye, "fork2")
	// The repeats that came while the first ACKs were being sent got none:
	// one ACK in each dialog, and no more once those sends are over.
	time.Sleep(500 * time.Millisecond)
	for _, tag := range []string{"callee", "fork2"} {
		if n := len(s.requests(d.callID, sip.MethodAck, tag)); n != 1 {
			t.Fatalf("%d ACKs in the dialog of %s once the lookups went on, want 1: a repeat that came while its ACK was sent gets none", n, tag)
		}
	}
	// Every repeat that comes once its dialog's send is over gets the ACK
	// again: a device repeats its 2xx until the ACK comes, 500 ms apart
	// here.
	for range 3 {
		for _, dev := range []struct {
			m   *sip.Message
			tag string
		}{{call, "callee"}, {fork, "fork2"}} {
			n := len(s.requests(d.callID, sip.MethodAck, dev.tag))
			got := false
			for try := 0; try < 10 && !got; try++ {
				s.send(dev.m, inv.from)
				got = within(500*time.Millisecond, func() bool { return len(s.requests(d.callID, sip.MethodAck, dev.tag)) > n })
			}
			if !got {
				t.Fatalf("no ACK in the dialog of %s for its 2xx's repeats once the lookups went on", dev.tag)
			}
		}
	}
	// Each went where its dialog's first went: no other lookup (the other
	// device's BYE has one of its own).
	if n, _, _ := lookups(calleeHop); n != 1 {
		t.Errorf("%d lookups of the call's next hop for its ACKs, want 1", n)
	}
	if n, _, _ := lookups(forkHop); n != 2 {
		t.Errorf("%d lookups of the other device's next hop for its ACKs and BYE, want 2", n)
	}
	// Each dialog's ACK is its own: its tag, Contact and route set.
	for _, dev := range []struct{ tag, host string }{{"callee", calleeHop}, {"fork2", forkHop}} {
		acks := s.requests(d.callID, sip.MethodAck, dev.tag)
		if len(acks) < 4 {
			t.Fatalf("%d ACKs in the dialog of %s, want 4 at least", len(acks), dev.tag)
		}
		for _, m := range acks {
			if n, method, _ := m.CSeq(); m.RequestURI != placedContact(dev.tag) || len(m.Values(sip.HdrRoute)) != 1 || m.First(sip.HdrRoute) != route(dev.host) ||
				n != 1 || method != sip.MethodAck || m.FromTag() != tagOf(d.local) {
				t.Fatalf("an ACK in the dialog of %s: %s, Route %q, CSeq %d %s, From tag %q", dev.tag, m.RequestURI, m.Values(sip.HdrRoute), n, method, m.FromTag())
			}
		}
		for _, m := range s.requests(d.callID, sip.MethodAck, "") {
			if m.RequestURI == placedContact(dev.tag) && m.ToTag() != dev.tag {
				t.Fatalf("an ACK of the dialog of %s went to the device of %s", m.ToTag(), dev.tag)
			}
		}
	}
	if n := len(s.requests(d.callID, sip.MethodBye, "fork2")); n != 1 {
		t.Fatalf("%d BYEs to the other device, want 1", n)
	}
	if n := len(s.requests(d.callID, sip.MethodBye, "callee")); n != 0 || d.done() {
		t.Fatalf("the call was hung up (%d BYEs, ended %v)", n, d.done())
	}
	// The call ends as any does.
	d.hangup("")
	s.waitFor(t, 1, d.callID, sip.MethodBye, "callee")
	placedReleased(t, as)
}

// ackRepeatGoroutines counts the goroutines with a call of fn on their stack.
func ackRepeatGoroutines(fn string) int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, fn) {
			count++
		}
	}
	return count
}
