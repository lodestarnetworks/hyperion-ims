package proxy_test

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// retryGate holds the second attempt at an ACK while a hang-up follows.
type retryGate struct {
	relay.Relay
	first, next      transport.Target
	attempts         atomic.Int32
	waiting, release chan struct{}
	events           chan string
}

func (g *retryGate) OnAck(a *proxy.Ack) {
	switch g.attempts.Add(1) {
	case 1:
		_ = a.Forward(proxy.Target{Dst: &g.first})
	case 2:
		close(g.waiting)
		<-g.release
		if err := a.Forward(proxy.Target{Dst: &g.next}); err != nil {
			g.events <- err.Error()
			return
		}
		g.events <- "ACK"
	default:
		g.events <- "extra ACK"
	}
}

func (g *retryGate) OnRequest(r *proxy.Request) {
	g.events <- r.In.Method + " " + r.In.FromTag()
	r.Reply(200, "", nil)
}

func TestAckRetryAheadOfHangup(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		gone, overlap, stalled, active bool
	}{
		{name: "remembered"},
		{name: "peer gone", gone: true},
		{name: "hang-up during selection", overlap: true},
		{name: "bounded wait", stalled: true},
		{name: "peer gone bounded wait", gone: true, stalled: true},
		{name: "active call", active: true},
		{name: "peer gone active call", gone: true, active: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			id := sip.NewCallID("test")
			msg := func(method, from, to string, seq int) *sip.Message {
				m := request(method, "sip:b@192.0.2.8", seq)
				m.Set(sip.HdrCallID, id)
				m.Set(sip.HdrFrom, "<sip:a@127.0.0.1>;tag="+from)
				m.Set(sip.HdrTo, "<sip:b@192.0.2.8>;tag="+to)
				m.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(phone.Port()), sip.NewBranch(), true))
				m.Recv = &sip.RecvInfo{Proto: "UDP", Src: phone, Local: l.LocalAddr(), Socket: l}
				return m
			}
			expect := func(want string) {
				t.Helper()
				select {
				case event := <-g.events:
					if event != want {
						t.Fatalf("got %s, expected %s", event, want)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("timed out waiting for %s", want)
				}
			}
			bye := msg(sip.MethodBye, "a", "b", 2)
			if tc.gone {
				tl.SetGone(map[netip.AddrPort]bool{g.first.Addr: true})
			}
			n.HandleAck(msg(sip.MethodAck, "a", "b", 1))
			if !tc.gone {
				if count := eng.AcksAgain(func(dst netip.AddrPort, _ time.Time, _ *sip.Message) bool {
					// The ACK is still in memory. Admit a BYE before the replay
					// can be registered, so it races selection at the proxy.
					if tc.overlap {
						tl.Receive(n, bye)
					}
					return dst == g.first.Addr
				}); count != 1 {
					t.Fatalf("retried %d ACKs", count)
				}
			}
			select {
			case <-g.waiting:
			case <-time.After(2 * time.Second):
				t.Fatal("the ACK was not retried")
			}
			remembered := func() (n int) {
				eng.AcksAgain(func(dst netip.AddrPort, _ time.Time, _ *sip.Message) bool {
					if dst != g.next.Addr {
						t.Errorf("unexpected ACK destination %v", dst)
					}
					n++
					return false
				})
				return n
			}
			if remembered() != 0 {
				t.Fatal("retry already in flight was offered for replay")
			}
			if tc.active {
				unblock()
				expect("ACK")
				if remembered() != 1 {
					t.Fatal("retry did not remember the new destination")
				}
				return
			}
			start := time.Now()
			if !tc.overlap {
				tl.Receive(n, bye)
			}
			tl.Receive(n, msg(sip.MethodInfo, "b", "a", 3))
			expect("INFO b")
			if tc.stalled {
				expect("BYE a")
				if elapsed := time.Since(start); elapsed < 300*time.Millisecond || elapsed > 900*time.Millisecond {
					t.Fatalf("ACK retry wait was %v, want a single bounded wait", elapsed)
				}
				unblock()
				expect("ACK")
			} else {
				select {
				case event := <-g.events:
					t.Fatalf("%s passed the blocked ACK retry", event)
				case <-time.After(50 * time.Millisecond):
				}
				unblock()
				expect("ACK")
				expect("BYE a")
			}
			if n := remembered(); n != 0 || g.attempts.Load() != 2 {
				t.Fatalf("after hang-up: %d remembered, %d attempts", n, g.attempts.Load())
			}
		})
	}
}
