package proxy_test

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestACKGoesToTheNextNode: an ACK went to the first node of a pool, which had
// stopped. Once that is known the next one gets it, as it was and once. An ACK
// that comes later goes there at once.
func TestACKGoesToTheNextNode(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	node := eng.NewNode(relay.Relay{}, proxy.NodeConfig{})
	l, err := tm.Listen(transport.ListenerConfig{Name: "edge", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	node.SetListeners([]*transport.Listener{l})
	got := [2]chan *sip.Message{make(chan *sip.Message, 8), make(chan *sip.Message, 8)}
	var cores []transport.Target
	var core []*ua.Transport
	for i := range got {
		tr := uas(t, func(_ *ua.Transport, m *sip.Message) { got[i] <- m })
		core = append(core, tr)
		cores = append(cores, transport.Target{Proto: "UDP", Addr: tr.Local()})
	}
	eng.Res.SetPools(func(host string, _ int, _, _ string) ([]transport.Target, bool) { return cores, host == "core.pool" })
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(phone.Close)
	ack := func(seq int) *sip.Message {
		m := request(sip.MethodAck, "sip:b@192.0.2.9", seq)
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRoute, Value: "<sip:core.pool;lr;orig>"}, sip.Header{Name: sip.HdrRoute, Value: "<sip:192.0.2.11;lr;trunk=t>"})
		m.SetBody("application/sdp", []byte("the answer to an offer in the 200"))
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(phone.Local().Port()), sip.NewBranch(), true))
		if err := phone.Send(m, l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		return m
	}
	arrives := func(at chan *sip.Message, sent *sip.Message) {
		t.Helper()
		select {
		case m := <-at:
			if m.CallID() != sent.CallID() || m.Get(sip.HdrCSeq) != sent.Get(sip.HdrCSeq) || string(m.Body) != string(sent.Body) || m.Count(sip.HdrRoute) != 2 || m.Count(sip.HdrVia) != 2 {
				t.Errorf("sent:\n%s\ncame:\n%s", sent, m)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no ACK %s", sent.Get(sip.HdrCSeq))
		}
	}
	nothing := func() {
		t.Helper()
		select {
		case m := <-got[0]:
			t.Errorf("the node that has stopped got %s", m.Get(sip.HdrCSeq))
		case m := <-got[1]:
			t.Errorf("the next node got %s", m.Get(sip.HdrCSeq))
		case <-time.After(100 * time.Millisecond):
		}
	}
	first := func(dst netip.AddrPort, _ time.Time, _ *sip.Message) bool { return dst == cores[0].Addr }

	arrives(got[0], ack(1)) // nothing is remembered yet
	if n := eng.AcksAgain(first); n != 0 {
		t.Errorf("%d ACKs sent again at a node that is alone", n)
	}
	eng.KeepAcks(500 * time.Millisecond)
	sent := ack(2)
	arrives(got[0], sent)
	if n := eng.AcksAgain(func(netip.AddrPort, time.Time, *sip.Message) bool { return false }); n != 0 {
		t.Errorf("%d ACKs sent again although nothing was lost", n)
	}
	tl.SetGone(map[netip.AddrPort]bool{cores[0].Addr: true})
	if n := eng.AcksAgain(first); n != 1 {
		t.Errorf("%d ACKs sent again, want one", n)
	}
	arrives(got[1], sent)
	if n := eng.AcksAgain(first); n != 0 {
		t.Errorf("%d ACKs sent again twice", n)
	}
	arrives(got[1], ack(3))
	tl.SetGone(nil)
	arrives(got[0], ack(4))
	time.Sleep(600 * time.Millisecond)
	if n := eng.AcksAgain(first); n != 0 {
		t.Errorf("%d old ACKs sent again", n)
	}

	// The last ACK of a dialog counts, until a BYE ends the dialog.
	sent = ack(5)
	arrives(got[0], sent)
	if err := phone.Send(sent, l.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	arrives(got[0], sent)
	remembered := func() (n int) {
		eng.AcksAgain(func(netip.AddrPort, time.Time, *sip.Message) bool { n++; return false })
		return n
	}
	for _, tc := range []struct {
		other bool // another dialog of the call, as with two answers
		left  int
	}{{true, 1}, {false, 0}} {
		bye := request(sip.MethodBye, "sip:b@192.0.2.9", 6)
		bye.Set(sip.HdrCallID, sent.CallID())
		if tc.other {
			bye.Set(sip.HdrTo, "<sip:b@192.0.2.9>;tag=other")
		}
		bye.Headers = append(bye.Headers, sip.Header{Name: sip.HdrRoute, Value: "<sip:core.pool;lr;orig>"})
		bye.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(phone.Local().Port()), sip.NewBranch(), true))
		if err := phone.Send(bye, l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-got[0]:
			if m.Method != sip.MethodBye {
				t.Errorf("%s instead of the BYE", m.Method)
			}
			respondVia(core[0], m, 200, "")
		case <-time.After(3 * time.Second):
			t.Fatal("no BYE")
		}
		if n := remembered(); n != tc.left {
			t.Errorf("another dialog %v: %d ACKs remembered after a BYE, want %d", tc.other, n, tc.left)
		}
	}
	nothing()
}

// chooser sends ACKs to the next of its targets each time it is asked.
type chooser struct {
	relay.Relay
	asked chan int
	to    []transport.Target
}

func (c chooser) OnAck(a *proxy.Ack) {
	n := <-c.asked
	c.asked <- n + 1
	_ = a.Forward(proxy.Target{Dst: &c.to[min(n, len(c.to)-1)]})
}

// TestACKWhoseNextHopHasJustGone: it becomes known that a node has stopped while
// a function chooses it for an ACK. The function is asked once more, and no
// oftener if it does not know better. The ACK of an emergency call goes there all
// the same.
func TestACKWhoseNextHopHasJustGone(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	target := func(name string, got chan string) transport.Target {
		return transport.Target{Proto: "UDP", Addr: uas(t, func(*ua.Transport, *sip.Message) { got <- name }).Local()}
	}
	got := make(chan string, 4)
	gone, next := target("gone", got), target("next", got)
	tl.SetGone(map[netip.AddrPort]bool{gone.Addr: true})
	for _, tc := range []struct {
		name  string
		to    []transport.Target
		sos   bool
		where string
		asked int
	}{
		{"another node", []transport.Target{gone, next}, false, "next", 2},
		{"no other node", []transport.Target{gone}, false, "", 2},
		{"an emergency call", []transport.Target{gone, next}, true, "gone", 1},
	} {
		c := chooser{asked: make(chan int, 1), to: tc.to}
		c.asked <- 0
		eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
		eng.OfEmergency = func(*sip.Message) bool { return tc.sos }
		node := eng.NewNode(c, proxy.NodeConfig{})
		l, err := tm.Listen(transport.ListenerConfig{Name: "c", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, node.Handler())
		if err != nil {
			t.Fatal(err)
		}
		node.SetListeners([]*transport.Listener{l})
		m := request(sip.MethodAck, "sip:b@192.0.2.9", 1)
		m.Prepend(sip.HdrVia, "SIP/2.0/UDP 127.0.0.1:9;branch="+sip.NewBranch())
		node.HandleAck(m)
		where := ""
		select {
		case where = <-got:
		case <-time.After(300 * time.Millisecond):
		}
		if n := <-c.asked; where != tc.where || n != tc.asked {
			t.Errorf("%s: the ACK went to %q and the function was asked %d times, want %q and %d", tc.name, where, n, tc.where, tc.asked)
		}
	}
}
