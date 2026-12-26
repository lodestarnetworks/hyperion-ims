package proxy_test

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// oneReader starts a node for fn on a UDP listener with a single reader:
// anything that holds up that reader stops the node.
func oneReader(t *testing.T, fn proxy.Function, configure func(*proxy.Engine)) (*transport.Listener, *txn.Layer) {
	t.Helper()
	tm := transport.NewManager(nil)
	tl := txn.NewLayer(tm, nil)
	tl.SetTimers(txn.Timers{T1: 50 * time.Millisecond, NoResponse: 2 * time.Second})
	eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	if configure != nil {
		configure(eng)
	}
	node := eng.NewNode(fn, proxy.NodeConfig{NoResponse: 2 * time.Second, Send100: true})
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	node.SetListeners([]*transport.Listener{l})
	t.Cleanup(func() { go tm.Close() }) // a wedged reader would hold Close up
	return l, tl
}

// stalledServer accepts TCP connections and never says anything: a TLS
// handshake with it never ends.
func stalledServer(t *testing.T) (net.Listener, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		for {
			select {
			case c := <-accepted:
				c.Close()
			default:
				return
			}
		}
	})
	return ln, accepted
}

// pingNode sends an OPTIONS with Max-Forwards 0, which the node answers
// itself (483), and reports whether an answer came.
func pingNode(t *testing.T, cli *net.UDPConn, node netip.AddrPort, n int) bool {
	t.Helper()
	me := cli.LocalAddr().(*net.UDPAddr).AddrPort()
	id := strconv.Itoa(n)
	msg := "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP " + me.String() + ";branch=z9hG4bKping" + id + ";rport\r\n" +
		"Max-Forwards: 0\r\nFrom: <sip:a@127.0.0.1>;tag=f" + id + "\r\nTo: <sip:x@127.0.0.1>\r\n" +
		"Call-ID: ping" + id + "\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	if _, err := cli.WriteToUDPAddrPort([]byte(msg), node); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65536)
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		k, _, err := cli.ReadFromUDPAddrPort(buf)
		if err != nil {
			return false
		}
		if strings.Contains(string(buf[:k]), "Call-ID: ping"+id+"\r\n") {
			return true
		}
	}
}

// A response that matches no transaction is discarded (RFC 6026 §8.10):
// it is not sent on to the address in its next Via, which its sender
// chose, and handling it does not hold up the reader that received it.
func TestStrayResponseIsDiscarded(t *testing.T) {
	l, tl := oneReader(t, relay.Relay{}, nil)
	stall, accepted := stalledServer(t)
	cli, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	px := l.LocalAddr()
	if !pingNode(t, cli, px, 1) {
		t.Fatal("the node does not answer")
	}
	stray := "SIP/2.0 200 OK\r\n" +
		"Via: SIP/2.0/UDP " + px.String() + ";branch=z9hG4bKstray1\r\n" +
		"Via: SIP/2.0/TLS " + stall.Addr().String() + ";branch=z9hG4bKvictim\r\n" +
		"From: <sip:a@x>;tag=1\r\nTo: <sip:b@x>;tag=2\r\nCall-ID: stray1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	if _, err := cli.WriteToUDPAddrPort([]byte(stray), px); err != nil {
		t.Fatal(err)
	}
	if !pingNode(t, cli, px, 2) {
		t.Fatal("the reader stopped serving after a stray 2xx")
	}
	select {
	case c := <-accepted:
		t.Fatalf("the node connected to the address in the stray's second Via (from %s)", c.RemoteAddr())
	case <-time.After(300 * time.Millisecond):
	}
	if n := tl.Stats.StrayResponses.Load(); n != 1 {
		t.Fatalf("stray responses counted: %d, want 1", n)
	}
}

// A response whose Vias all name the node, then a third party, is neither
// sent back to the node nor on to the third party.
func TestStrayResponseIsNotBounced(t *testing.T) {
	l, tl := oneReader(t, relay.Relay{}, nil)
	victim, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer victim.Close()
	px := l.LocalAddr().String()
	var b strings.Builder
	b.WriteString("SIP/2.0 200 OK\r\n")
	// Many Vias naming the node, but fewer than sip.MaxHeaders: a message
	// over that limit is dropped by the parser before it reaches the
	// transaction layer, and would not be counted as a stray.
	for i := 0; i < 100; i++ {
		b.WriteString("Via: SIP/2.0/UDP " + px + ";branch=z9hG4bKb\r\n")
	}
	b.WriteString("Via: SIP/2.0/UDP " + victim.LocalAddr().String() + ";branch=z9hG4bKv\r\n")
	b.WriteString("From: <sip:a@x>;tag=1\r\nTo: <sip:b@x>;tag=2\r\nCall-ID: bounce\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	cli, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.WriteToUDPAddrPort([]byte(b.String()), l.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = victim.SetReadDeadline(time.Now().Add(time.Second))
	if k, _, err := victim.ReadFromUDPAddrPort(make([]byte, 65536)); err == nil {
		t.Fatalf("%d bytes reached the third party", k)
	}
	if n := tl.Stats.StrayResponses.Load(); n != 1 {
		t.Fatalf("stray responses counted: %d, want 1 (the node sent the response to itself)", n)
	}
}

type hidingRelay struct{ relay.Relay }

func (hidingRelay) OnRequest(r *proxy.Request) { r.ForwardOrFail(proxy.Target{Hide: true}) }

// A 2xx that the next hop repeats after the request is over goes upstream
// again through the server transaction, in the Accepted state (RFC 6026
// §7.1), also for a branch whose topology is hidden.
func TestRepeated2xxOfHiddenBranchGoesUpstream(t *testing.T) {
	l, _ := oneReader(t, hidingRelay{}, func(e *proxy.Engine) { e.Hider.Store(proxy.NewHider([]byte("test"))) })
	invites := make(chan *sip.Message, 1)
	srv := uas(t, func(tr *ua.Transport, m *sip.Message) {
		if m.Method == sip.MethodInvite {
			invites <- m
		}
	})
	cli, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	inv := request(sip.MethodInvite, "sip:b@"+srv.Local().String(), 1)
	inv.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", cli.LocalAddr().(*net.UDPAddr).Port, sip.NewBranch(), true))
	if _, err := cli.WriteToUDPAddrPort(inv.Bytes(), l.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var got *sip.Message
	select {
	case got = <-invites:
	case <-time.After(2 * time.Second):
		t.Fatal("no INVITE downstream")
	}
	ok := sip.NewResponse(got, 200, "OK", "answer")
	for i := 0; i < 2; i++ {
		if err := srv.Send(ok, got.Recv.Src); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			// The request is over once its 2xx went upstream.
			time.Sleep(200 * time.Millisecond)
		}
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			buf := make([]byte, 65536)
			k, _, err := cli.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("2xx number %d did not reach the caller: %v", i+1, err)
			}
			resp, err := sip.Parse(buf[:k])
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode < 200 {
				continue
			}
			if resp.StatusCode != 200 || resp.ToTag() != "answer" {
				t.Fatalf("got %d with tag %q", resp.StatusCode, resp.ToTag())
			}
			break
		}
	}
}

// panicky panics on the first provisional response it sees.
type panicky struct{ relay.Relay }

func (panicky) OnRequest(r *proxy.Request) {
	if r.In.Method == sip.MethodInvite {
		r.OnReply = func(_ *proxy.Branch, resp *sip.Message) bool {
			if resp.StatusCode == 180 {
				panic("OnReply failed")
			}
			return true
		}
	}
	r.ForwardOrFail(proxy.Target{})
}

// A panic while a request's responses are handled ends that request: the
// caller is answered 500 and the branch cancelled. The node, and the
// reader that delivers the branch's later responses, carry on.
func TestPanicInResponseHandlingEndsOnlyThatRequest(t *testing.T) {
	l, _ := oneReader(t, panicky{}, nil)
	cancelled := make(chan struct{}, 1)
	var mu sync.Mutex
	var invite *sip.Message
	srv := uas(t, func(tr *ua.Transport, m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			mu.Lock()
			invite = m
			mu.Unlock()
			respondVia(tr, m, 180, "u1")
		case sip.MethodCancel:
			respondVia(tr, m, 200, "u1")
			mu.Lock()
			inv := invite
			mu.Unlock()
			respondVia(tr, inv, 487, "u1")
			cancelled <- struct{}{}
		default:
			respondVia(tr, m, 200, "u2")
		}
	})
	before := safe.Panics()
	cli, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := cli.Do(ctx, request(sip.MethodInvite, "sip:b@"+srv.Local().String(), 1), l.LocalAddr(), nil)
	if err != nil || res.StatusCode != 500 {
		t.Fatalf("INVITE: %v %+v; want 500", err, res)
	}
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("the branch was not cancelled")
	}
	if safe.Panics() == before {
		t.Fatal("the panic was not counted")
	}
	res, err = cli.Do(ctx, request(sip.MethodOptions, "sip:b@"+srv.Local().String(), 1), l.LocalAddr(), nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("OPTIONS after the panic: %v %+v", err, res)
	}
}
