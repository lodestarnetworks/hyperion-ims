package proxy_test

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Hold the first forwarding attempt just before the proxy remembers the
// destination. No failure or replay has occurred when the BYE arrives.
type lateFirstACK struct {
	relay.Relay
	dst                   transport.Target
	waiting, release, bye chan struct{}
	forwarded             chan error
}

func (g *lateFirstACK) OnAck(a *proxy.Ack) {
	target := proxy.Target{Dst: &g.dst}
	if a.In.ToTag() == "ending" {
		target.Modify = func(*sip.Message) {
			close(g.waiting)
			<-g.release
		}
	}
	g.forwarded <- a.Forward(target)
}

func (g *lateFirstACK) OnRequest(r *proxy.Request) {
	r.Reply(200, "", nil)
	if r.In.Method == sip.MethodBye {
		close(g.bye)
	}
}

func TestAckFirstLateAfterHangup(t *testing.T) {
	t.Run("direct", func(t *testing.T) { firstLateAfterHangup(t, false) })
	t.Run("local-relay", func(t *testing.T) { firstLateAfterHangup(t, true) })
}

func firstLateAfterHangup(t *testing.T, local bool) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	tl := txn.NewLayer(tm, nil)
	eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	eng.KeepAcks(10 * time.Second)
	delivered := make(chan string, 4)
	endpoint := uas(t, func(_ *ua.Transport, m *sip.Message) {
		if m.Method == sip.MethodAck {
			delivered <- m.ToTag()
		}
	}).Local()
	next := endpoint
	if local {
		second := eng.NewNode(relay.Relay{}, proxy.NodeConfig{})
		hop, err := tm.Listen(transport.ListenerConfig{Name: "relay", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, second.Handler())
		if err != nil {
			t.Fatal(err)
		}
		second.SetListeners([]*transport.Listener{hop})
		next = hop.LocalAddr()
		if !tm.IsLoopback(transport.Target{Proto: "UDP", Addr: next}) {
			t.Fatal("expected in-process relay")
		}
	}
	g := &lateFirstACK{
		dst:     transport.Target{Proto: "UDP", Addr: next},
		waiting: make(chan struct{}), release: make(chan struct{}), bye: make(chan struct{}),
		forwarded: make(chan error, 2),
	}
	unblock := sync.OnceFunc(func() { close(g.release) })
	defer unblock()
	n := eng.NewNode(g, proxy.NodeConfig{})
	l, err := tm.Listen(transport.ListenerConfig{Name: "edge", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, n.Handler())
	if err != nil {
		t.Fatal(err)
	}
	n.SetListeners([]*transport.Listener{l})
	phone, id := uas(t, func(*ua.Transport, *sip.Message) {}).Local(), sip.NewCallID("test")
	msg := func(method, tag string, seq int) *sip.Message {
		m := request(method, "sip:b@"+endpoint.String(), seq)
		m.Set(sip.HdrCallID, id)
		m.Set(sip.HdrTo, "<sip:b@192.0.2.8>;tag="+tag)
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(phone.Port()), sip.NewBranch(), true))
		m.Recv = &sip.RecvInfo{Proto: "UDP", Src: phone, Local: l.LocalAddr(), Socket: l}
		return m
	}
	forwarded := func(want string) {
		t.Helper()
		select {
		case err := <-g.forwarded:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ACK forwarding did not finish")
		}
		select {
		case got := <-delivered:
			if got != want {
				t.Fatalf("received ACK for %q, want %q", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("lost the original ACK")
		}
	}

	// The other answer to this call must remain eligible for replay.
	tl.Receive(n, msg(sip.MethodAck, "other", 1))
	forwarded("other")
	tl.Receive(n, msg(sip.MethodAck, "ending", 1))
	select {
	case <-g.waiting:
	case <-time.After(2 * time.Second):
		t.Fatal("the first ACK never reached the forwarding gate")
	}
	start := time.Now()
	tl.Receive(n, msg(sip.MethodBye, "ending", 2))
	select {
	case <-g.bye:
		if d := time.Since(start); d < 300*time.Millisecond || d > 900*time.Millisecond {
			t.Fatalf("first ACK held the BYE for %v, want a single bounded wait", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the BYE did not progress independently of the first ACK")
	}
	unblock()
	forwarded("ending")

	var offered []string
	eng.AcksAgain(func(dst netip.AddrPort, _ time.Time, in *sip.Message) bool {
		if dst != endpoint || in.CallID() != id {
			t.Errorf("unexpected ACK destination or call")
		}
		offered = append(offered, in.ToTag())
		return false
	})
	if len(offered) != 1 || offered[0] != "other" {
		t.Fatalf("ACKs offered for replay after hang-up: %v, want only the other dialog", offered)
	}
}

// The second choice of server may also be gone. A hang-up from the
// other party retires a stalled replay without waiting for that sender.
func TestAckRetiredBeforeLastAttempt(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	tl := txn.NewLayer(tm, nil)
	eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	eng.KeepAcks(10 * time.Second)
	target := func() transport.Target {
		return transport.Target{Proto: "UDP", Addr: uas(t, func(*ua.Transport, *sip.Message) {}).Local()}
	}
	g := &retryGate{first: target(), next: target(), waiting: make(chan struct{}), release: make(chan struct{}), events: make(chan string, 8)}
	unblock := sync.OnceFunc(func() { close(g.release) })
	defer unblock()
	n := eng.NewNode(g, proxy.NodeConfig{})
	l, err := tm.Listen(transport.ListenerConfig{Name: "edge", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, n.Handler())
	if err != nil {
		t.Fatal(err)
	}
	n.SetListeners([]*transport.Listener{l})
	phone := target().Addr
	m := request(sip.MethodAck, "sip:b@192.0.2.8", 1)
	m.Set(sip.HdrTo, "<sip:b@192.0.2.8>;tag=ending")
	m.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(phone.Port()), sip.NewBranch(), true))
	m.Recv = &sip.RecvInfo{Proto: "UDP", Src: phone, Local: l.LocalAddr(), Socket: l}
	n.HandleAck(m)
	if eng.AcksAgain(func(dst netip.AddrPort, _ time.Time, _ *sip.Message) bool { return dst == g.first.Addr }) != 1 {
		t.Fatal("expected a replay")
	}
	select {
	case <-g.waiting:
	case <-time.After(2 * time.Second):
		t.Fatal("replay did not start")
	}
	tl.SetGone(map[netip.AddrPort]bool{g.next.Addr: true})
	bye := request(sip.MethodBye, "sip:a@127.0.0.1", 2)
	bye.Set(sip.HdrCallID, m.CallID())
	bye.Set(sip.HdrFrom, m.Get(sip.HdrTo))
	bye.Set(sip.HdrTo, m.Get(sip.HdrFrom))
	bye.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(phone.Port()), sip.NewBranch(), true))
	bye.Recv = &sip.RecvInfo{Proto: "UDP", Src: phone, Local: l.LocalAddr(), Socket: l}
	tl.Receive(n, bye)
	for _, want := range []string{"BYE ending", txn.ErrPeerGone.Error()} {
		select {
		case got := <-g.events:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("missing %q", want)
		}
		unblock()
	}
	for until := time.Now().Add(time.Second); tl.PendingACKs() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("ACKs did not finish")
		}
	}
	if g.attempts.Load() != 2 {
		t.Fatal("a retired replay started a further attempt")
	}
}
