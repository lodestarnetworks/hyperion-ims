package txn_test

import (
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// ackFirst is a function that has ack deal with each ACK, and says which requests
// have come to it.
type ackFirst struct {
	ack func(m *sip.Message)
	got chan string // Call-ID and method
}

func (f ackFirst) HandleAck(m *sip.Message) { f.ack(m) }
func (f ackFirst) HandleRequest(st *txn.ServerTx) {
	m := st.Req
	f.got <- m.CallID() + " " + m.Method
}

func ackMessage(t *testing.T, method, callID, from, to string, l *transport.Listener) *sip.Message {
	t.Helper()
	if to != "" {
		to = ";tag=" + to
	}
	m, err := sip.Parse(fmt.Appendf(nil, "%s sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:9;branch=%s\r\nFrom: <sip:a@test>;tag=%s\r\nTo: <sip:b@test>%s\r\n"+
		"Call-ID: %s\r\nCSeq: 1 %s\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", method, sip.NewBranch(), from, to, callID, method))
	if err != nil {
		t.Fatal(err)
	}
	m.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:9"), Local: l.LocalAddr(), Socket: l}
	return m
}

// TestRequestWaitsForTheAckBeforeIt: a request comes behind the ACKs of its sender in
// the same call, and is dealt with after them. Nobody else waits: another call, the
// other party, or a call that only begins. An ACK that takes long does not hold a
// request up for long.
func TestRequestWaitsForTheAckBeforeIt(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, func(*sip.Message) {})
	if err != nil {
		t.Fatal(err)
	}
	tl := txn.NewLayer(tm, nil)
	held := map[string]chan struct{}{"first": make(chan struct{}), "second": make(chan struct{}), "stuck": make(chan struct{})}
	defer close(held["stuck"])
	got := make(chan string, 16)
	f := ackFirst{got: got, ack: func(m *sip.Message) { <-held[m.Get("Subject")] }}
	ack := func(callID, name string) {
		m := ackMessage(t, sip.MethodAck, callID, "a", "b", l)
		m.Set("Subject", name)
		tl.Receive(f, m)
	}
	ack("call", "first")
	ack("call", "second")
	tl.Receive(f, ackMessage(t, sip.MethodBye, "call", "a", "b", l))
	for _, m := range []*sip.Message{ackMessage(t, sip.MethodBye, "another", "a", "b", l), ackMessage(t, sip.MethodInfo, "call", "b", "a", l),
		ackMessage(t, sip.MethodInvite, "call", "a", "", l)} {
		tl.Receive(f, m)
		select {
		case x := <-got:
			if want := m.CallID() + " " + m.Method; x != want {
				t.Fatalf("%s came before %s", x, want)
			}
		case <-time.After(400 * time.Millisecond):
			t.Fatalf("%s %s waits for another's ACK", m.CallID(), m.Method)
		}
	}
	close(held["first"])
	select {
	case x := <-got:
		t.Fatalf("%s did not wait for the second ACK before it", x)
	case <-time.After(50 * time.Millisecond):
	}
	close(held["second"])
	if x := <-got; x != "call BYE" {
		t.Fatalf("%s came after the ACKs", x)
	}

	ack("stuck", "stuck")
	began := time.Now()
	tl.Receive(f, ackMessage(t, sip.MethodBye, "stuck", "a", "b", l))
	select {
	case <-got:
		if d := time.Since(began); d < 300*time.Millisecond {
			t.Errorf("the BYE went on after %v, with its ACK still on the way", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a BYE waits for good for an ACK that does not get on")
	}
}

// TestAckStaysAheadBetweenFunctions: two functions of this process hand each other the
// ACK of an answer and the BYE that follows it at once. They come to the next one in
// that order, however busy the host is.
func TestAckStaysAheadBetweenFunctions(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	var mu sync.Mutex
	acked, late := map[string]bool{}, 0
	over := make(chan struct{}, 4096)
	f := order{ack: func(m *sip.Message) {
		mu.Lock()
		defer mu.Unlock()
		acked[m.CallID()] = true
	}, bye: func(m *sip.Message) {
		mu.Lock()
		if !acked[m.CallID()] {
			late++
		}
		mu.Unlock()
		over <- struct{}{}
	}}
	listen := func(h transport.Handler) *transport.Listener {
		l, err := tm.Listen(transport.ListenerConfig{Name: "f", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, h)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	from, to := listen(func(*sip.Message) {}), listen(func(m *sip.Message) { tl.Receive(f, m) })
	stop := make(chan struct{})
	defer close(stop)
	for range 2 * runtime.GOMAXPROCS(0) {
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	const calls = 2000
	dst := transport.Target{Proto: "UDP", Addr: to.LocalAddr()}
	for i := range calls {
		for _, method := range []string{sip.MethodAck, sip.MethodBye} {
			if _, err := tm.Send(from, ackMessage(t, method, fmt.Sprint("call-", i), "a", "b", from), dst); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range calls {
		<-over
	}
	mu.Lock()
	defer mu.Unlock()
	if late > 0 {
		t.Errorf("%d of %d BYEs came before the ACK that was sent before them", late, calls)
	}
}

type order struct{ ack, bye func(m *sip.Message) }

func (o order) HandleAck(m *sip.Message)       { o.ack(m) }
func (o order) HandleRequest(st *txn.ServerTx) { o.bye(st.Req) }
