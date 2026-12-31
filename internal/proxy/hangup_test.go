package proxy_test

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// slowToConnect is a TCP listener that takes a new connection only when the
// first SYN is repeated, a second later, as a handset does that has to be
// paged first: its queue is full until free is called.
func slowToConnect(t *testing.T) (ln net.Listener, free func()) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "listener")
	ln, err = net.FileListener(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	filler, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return ln, func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
		filler.Close()
	}
}

// TestHangUpWhileTheConnectionOpens: the caller hangs up while the connection
// its INVITE is to go on is being opened. The request must not be sent any
// more: the phone would ring for a call that is over.
func TestHangUpWhileTheConnectionOpens(t *testing.T) {
	ln, free := slowToConnect(t)
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	tl.SetTimers(txn.Timers{NoResponse: 10 * time.Second})
	eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	node := eng.NewNode(relay.Relay{}, proxy.NodeConfig{NoResponse: 10 * time.Second, Send100: true})
	var ls []*transport.Listener
	for _, proto := range []string{"UDP", "TCP"} {
		l, err := tm.Listen(transport.ListenerConfig{Name: proto, Proto: proto, Addr: netip.MustParseAddrPort("127.0.0.1:0")}, node.Handler())
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
	}
	node.SetListeners(ls)
	px := ls[0].LocalAddr()
	cli, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	inv := request(sip.MethodInvite, "sip:b@"+ln.Addr().String()+";transport=tcp", 1)
	done := make(chan *sip.Message, 1)
	trying := make(chan struct{}, 8)
	go func() {
		res, _ := cli.Do(ctx, inv, px, func(*sip.Message) { trying <- struct{}{} })
		done <- res
	}()
	select {
	case <-trying:
	case <-time.After(3 * time.Second):
		t.Fatal("no 100 Trying")
	}
	time.Sleep(300 * time.Millisecond)
	c := &sip.Message{Method: sip.MethodCancel, RequestURI: inv.RequestURI}
	c.Headers = append([]sip.Header{{Name: sip.HdrVia, Value: inv.First(sip.HdrVia)}}, sip.Header{Name: sip.HdrMaxForwards, Value: "70"},
		sip.Header{Name: sip.HdrFrom, Value: inv.Get(sip.HdrFrom)}, sip.Header{Name: sip.HdrTo, Value: inv.Get(sip.HdrTo)},
		sip.Header{Name: sip.HdrCallID, Value: inv.CallID()}, sip.Header{Name: sip.HdrCSeq, Value: "1 CANCEL"})
	if err := cli.Send(c, px); err != nil {
		t.Fatal(err)
	}
	hung := time.Now()
	time.Sleep(200 * time.Millisecond)
	free()
	got := make(chan string, 4)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for r := bufio.NewScanner(conn); r.Scan(); {
			if line := strings.TrimSpace(r.Text()); strings.HasSuffix(line, "SIP/2.0") {
				got <- strings.Fields(line)[0]
			}
		}
	}()
	select {
	case m := <-got:
		t.Errorf("the called party got %s %v after the caller had hung up", m, time.Since(hung).Round(time.Millisecond))
	case <-time.After(1500 * time.Millisecond):
	}
	select {
	case res := <-done:
		if res == nil || res.StatusCode != 487 {
			t.Errorf("the caller got %v, want 487", res)
		}
	default:
		t.Error("the caller got no final answer")
	}
}

// largeRelay sends what is too large for a datagram over TCP, with the datagram
// as its fallback, as a P-CSCF does.
type largeRelay struct {
	udp, tcp transport.Target
	over     *atomic.Pointer[transport.Listener]
}

func (largeRelay) Name() string       { return "relay" }
func (largeRelay) OnAck(a *proxy.Ack) { _ = a.Forward(proxy.Target{}) }
func (f largeRelay) OnRequest(r *proxy.Request) {
	r.ForwardOrFail(proxy.Target{Dst: &f.udp, Large: &f.tcp, LargeListener: f.over.Load()})
}

// TestHangUpBeforeTheDatagram: the phone takes no connection, and the caller
// hangs up while it is tried. The INVITE must not go out by datagram after that.
func TestHangUpBeforeTheDatagram(t *testing.T) {
	ln, _ := slowToConnect(t)
	phone, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	var tcp atomic.Pointer[transport.Listener]
	node := eng.NewNode(largeRelay{udp: transport.Target{Proto: "UDP", Addr: phone.LocalAddr().(*net.UDPAddr).AddrPort()},
		tcp: transport.Target{Proto: "TCP", Addr: ln.Addr().(*net.TCPAddr).AddrPort()}, over: &tcp}, proxy.NodeConfig{NoResponse: 10 * time.Second, Send100: true})
	var ls []*transport.Listener
	for _, proto := range []string{"UDP", "TCP"} {
		l, err := tm.Listen(transport.ListenerConfig{Name: proto, Proto: proto, Addr: netip.MustParseAddrPort("127.0.0.1:0")}, node.Handler())
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
	}
	tcp.Store(ls[1])
	node.SetListeners(ls)
	cli, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	inv := request(sip.MethodInvite, "sip:b@phone.test", 1)
	inv.SetBody("text/plain", []byte(strings.Repeat("x", 1600)))
	trying := make(chan struct{}, 8)
	go func() {
		_, _ = cli.Do(t.Context(), inv, ls[0].LocalAddr(), func(*sip.Message) { trying <- struct{}{} })
	}()
	select {
	case <-trying:
	case <-time.After(3 * time.Second):
		t.Fatal("no 100 Trying")
	}
	c := &sip.Message{Method: sip.MethodCancel, RequestURI: inv.RequestURI}
	c.Headers = []sip.Header{{Name: sip.HdrVia, Value: inv.First(sip.HdrVia)}, {Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: inv.Get(sip.HdrFrom)},
		{Name: sip.HdrTo, Value: inv.Get(sip.HdrTo)}, {Name: sip.HdrCallID, Value: inv.CallID()}, {Name: sip.HdrCSeq, Value: "1 CANCEL"}}
	if err := cli.Send(c, ls[0].LocalAddr()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	ln.Close() // the phone refuses the connection now
	_ = phone.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, _, err := phone.ReadFrom(make([]byte, 4096)); err == nil {
		t.Errorf("the phone got %d bytes after the caller had hung up", n)
	}
}
