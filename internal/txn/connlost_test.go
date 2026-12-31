package txn_test

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// tcpPeer is a SIP server on TCP whose behaviour a test scripts: serve gets
// each connection in turn, with its number from 1.
type tcpPeer struct {
	addr netip.AddrPort
	ln   net.Listener
	mu   sync.Mutex
	got  []string // the requests read, as "connection method branch"
}

func newTCPPeer(t *testing.T, serve func(p *tcpPeer, n int, c net.Conn)) *tcpPeer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpPeer{addr: ln.Addr().(*net.TCPAddr).AddrPort(), ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for n := 1; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go serve(p, n, c)
		}
	}()
	return p
}

// read reads one request on connection n and notes it.
func (p *tcpPeer) read(n int, br *bufio.Reader) (*sip.Message, error) {
	raw, err := readMessage(br)
	if err != nil {
		return nil, err
	}
	m, err := sip.Parse([]byte(raw))
	if err != nil {
		return nil, err
	}
	via, _ := m.TopVia()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, string(rune('0'+n))+" "+m.Method+" "+via.Branch())
	return m, nil
}

func (p *tcpPeer) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.got)
}

type outcome struct {
	code int
	err  error
	at   time.Duration
}

// caller is a transaction layer with one listener. Its no-response limit
// is far beyond what the tests wait for: an outcome that comes in time did
// not come from the timer.
type caller struct {
	tm *transport.Manager
	tl *txn.Layer
	l  *transport.Listener
}

func newCaller(t *testing.T) *caller {
	t.Helper()
	c := &caller{tm: transport.NewManager(nil)}
	t.Cleanup(func() { go c.tm.Close() })
	c.tl = txn.NewLayer(c.tm, nil)
	tm := txn.DefaultTimers()
	tm.NoResponse = time.Minute
	c.tl.SetTimers(tm)
	l, err := c.tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
		func(m *sip.Message) { c.tl.Receive(nopHandler{}, m) })
	if err != nil {
		t.Fatal(err)
	}
	c.l = l
	return c
}

func (c *caller) invite(t *testing.T, dst transport.Target, callID string) (branch string, done chan outcome) {
	t.Helper()
	branch, done = sip.NewBranch(), make(chan outcome, 4)
	start := time.Now()
	if _, err := c.tl.Send(invite("SIP/2.0/TCP "+c.l.LocalAddr().String(), branch, callID), branch, c.l, dst, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, r *sip.Message) {
			if r.StatusCode >= 200 {
				done <- outcome{code: r.StatusCode, at: time.Since(start)}
			}
		},
		Failure: func(_ *txn.ClientTx, err error) { done <- outcome{err: err, at: time.Since(start)} },
	}); err != nil {
		t.Fatal(err)
	}
	return branch, done
}

func (c *caller) wait(t *testing.T, done chan outcome) outcome {
	t.Helper()
	select {
	case o := <-done:
		return o
	case <-time.After(10 * time.Second):
		t.Fatal("nothing told the caller what became of its request")
		return outcome{}
	}
}

// TestRequestSentAgainWhenConnectionCloses: a peer closes a connection it
// has not used for a while just as a request arrives on it. The request is
// lost, and TCP says it was taken. It goes out again at once on a new
// connection, as the same transaction, and the call goes through.
func TestRequestSentAgainWhenConnectionCloses(t *testing.T) {
	c := newCaller(t)
	peer := newTCPPeer(t, func(p *tcpPeer, n int, nc net.Conn) {
		br := bufio.NewReader(nc)
		for {
			m, err := p.read(n, br)
			if err != nil {
				return
			}
			if m.CallID() == "second" && n == 1 {
				nc.Close() // read or not, it is never answered here
				return
			}
			if m.Method == sip.MethodInvite {
				_, _ = nc.Write(sip.NewResponse(m, 486, "", "u").Bytes())
			}
		}
	})
	dst := transport.Target{Proto: "TCP", Addr: peer.addr}
	first, done := c.invite(t, dst, "first")
	if o := c.wait(t, done); o.code != 486 {
		t.Fatalf("the first request: %+v", o)
	}
	second, done := c.invite(t, dst, "second")
	o := c.wait(t, done)
	if o.code != 486 {
		t.Fatalf("the request on the closing connection: %+v", o)
	}
	if o.at > 5*time.Second {
		t.Errorf("answered after %v", o.at)
	}
	got := peer.requests()
	for _, want := range []string{"1 INVITE " + first, "1 INVITE " + second, "2 INVITE " + second} {
		if !slices.Contains(got, want) {
			t.Errorf("the peer got %q, without %q", got, want)
		}
	}
	for until := time.Now().Add(5 * time.Second); c.tl.Stats.ConnResent.Load() != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(until) { // it is counted once it is sent, and the answer can be quicker
			t.Fatalf("%d requests sent again, want 1", c.tl.Stats.ConnResent.Load())
		}
	}
	select {
	case o := <-done:
		t.Fatalf("told twice: %+v", o)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestRequestFailsWithItsConnection: a request that cannot go out again
// fails after a moment, not when the timer runs out, and as one that was not
// answered: what the network does then (another route, a diversion, voicemail)
// is the same, sooner.
func TestRequestFailsWithItsConnection(t *testing.T) {
	closing := func(p *tcpPeer, n int, nc net.Conn) {
		_, _ = p.read(n, bufio.NewReader(nc))
		if n == 1 {
			p.ln.Close()
		}
		nc.Close()
	}
	t.Run("nothing listens any more", func(t *testing.T) {
		c := newCaller(t)
		peer := newTCPPeer(t, closing)
		branch, done := c.invite(t, transport.Target{Proto: "TCP", Addr: peer.addr}, "gone")
		o := c.wait(t, done)
		if !errors.Is(o.err, txn.ErrConnLost) || !errors.Is(o.err, txn.ErrTimeout) {
			t.Fatalf("%+v", o)
		}
		if o.at < 900*time.Millisecond || o.at > 5*time.Second {
			t.Errorf("given up after %v, want about a second in which an answer may still come another way", o.at)
		}
		// The peer had read it after all, and rings only now. The call has
		// gone elsewhere: the peer is told to stop.
		from, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(peer.addr))
		if err != nil {
			t.Skipf("the peer's port is taken over UDP: %v", err)
		}
		defer from.Close()
		stop := make(chan string, 1)
		again, err := net.Listen("tcp", peer.addr.String())
		if err != nil {
			t.Skipf("the peer's port is taken: %v", err)
		}
		defer again.Close()
		go func() {
			if nc, err := again.Accept(); err == nil {
				defer nc.Close()
				m, _ := readMessage(bufio.NewReader(nc))
				stop <- m
			}
		}()
		m := invite("SIP/2.0/TCP "+c.l.LocalAddr().String(), branch, "gone")
		if _, err := from.WriteToUDPAddrPort(sip.NewResponse(m, 180, "", "u").Bytes(), c.l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-stop:
			if !strings.HasPrefix(m, "CANCEL ") || !strings.Contains(m, branch) {
				t.Errorf("the peer that rang too late got %q", m)
			}
		case <-time.After(5 * time.Second):
			t.Error("the peer that rang too late was left ringing")
		}
	})
	t.Run("the peer closes every connection", func(t *testing.T) {
		c := newCaller(t)
		peer := newTCPPeer(t, func(p *tcpPeer, n int, nc net.Conn) {
			_, _ = p.read(n, bufio.NewReader(nc))
			nc.Close()
		})
		_, done := c.invite(t, transport.Target{Proto: "TCP", Addr: peer.addr}, "refused")
		if o := c.wait(t, done); !errors.Is(o.err, txn.ErrConnLost) {
			t.Fatalf("%+v", o)
		}
		if got := peer.requests(); len(got) != 2 {
			t.Errorf("the peer got %q, want the request twice", got)
		}
	})
	t.Run("a phone's own connection", func(t *testing.T) {
		// A registered phone is reached on the connection it opened and no
		// other: the address it came from takes none.
		c := newCaller(t)
		flows := make(chan *transport.Conn, 1)
		tcp, err := c.tm.Listen(transport.ListenerConfig{Name: "tcp", Proto: "TCP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
			func(m *sip.Message) {
				select {
				case flows <- m.Recv.Conn.(*transport.Conn):
				default:
				}
			})
		if err != nil {
			t.Fatal(err)
		}
		phone, err := net.Dial("tcp", tcp.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer phone.Close()
		if _, err := phone.Write(options(2)); err != nil {
			t.Fatal(err)
		}
		flow := <-flows
		_, done := c.invite(t, transport.Target{Proto: "TCP", Addr: flow.Remote(), Conn: flow, ExactConn: true}, "phone")
		if _, err := readMessage(bufio.NewReader(phone)); err != nil {
			t.Fatal(err)
		}
		phone.Close()
		if o := c.wait(t, done); !errors.Is(o.err, txn.ErrConnLost) {
			t.Fatalf("%+v", o)
		}
		if n := c.tl.Stats.ConnResent.Load(); n != 0 {
			t.Errorf("sent again %d times, off the phone's connection", n)
		}
	})
}

// TestAnsweredRequestOutlivesItsConnection: once the peer has answered with
// a provisional response it has the request, and may send the final one on
// another connection. The transaction goes on waiting, and sends nothing
// again.
func TestAnsweredRequestOutlivesItsConnection(t *testing.T) {
	c := newCaller(t)
	invites := make(chan *sip.Message, 1)
	peer := newTCPPeer(t, func(p *tcpPeer, n int, nc net.Conn) {
		m, err := p.read(n, bufio.NewReader(nc))
		if err != nil {
			return
		}
		_, _ = nc.Write(sip.NewResponse(m, 180, "", "u").Bytes())
		time.Sleep(50 * time.Millisecond)
		nc.Close()
		invites <- m
	})
	_, done := c.invite(t, transport.Target{Proto: "TCP", Addr: peer.addr}, "ringing")
	m := <-invites
	select {
	case o := <-done:
		t.Fatalf("given up while it rang: %+v", o)
	case <-time.After(300 * time.Millisecond):
	}
	// The answer, from where the request went.
	from, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(peer.addr))
	if err != nil {
		t.Skipf("the peer's port is taken over UDP: %v", err)
	}
	defer from.Close()
	if _, err := from.WriteToUDPAddrPort(sip.NewResponse(m, 200, "", "u").Bytes(), c.l.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if o := c.wait(t, done); o.code != 200 {
		t.Fatalf("%+v", o)
	}
	if got := peer.requests(); len(got) != 1 {
		t.Errorf("the peer got %q, want the request once", got)
	}
}

// TestWhichRequestsAreRepeated: a lost request goes out again only where a
// peer that had read it does nothing twice.
func TestWhichRequestsAreRepeated(t *testing.T) {
	for method, again := range map[string]bool{"INVITE": true, "BYE": true, "UPDATE": true, "PRACK": true, "OPTIONS": true, "REGISTER": true,
		"MESSAGE": false, "INFO": false, "REFER": false, "SUBSCRIBE": false, "NOTIFY": false, "PUBLISH": false} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			c := newCaller(t)
			peer := newTCPPeer(t, func(p *tcpPeer, n int, nc net.Conn) {
				_, _ = p.read(n, bufio.NewReader(nc))
				nc.Close()
			})
			m := invite("SIP/2.0/TCP "+c.l.LocalAddr().String(), sip.NewBranch(), method)
			m.Method = method
			m.Set(sip.HdrCSeq, "1 "+method)
			via, _ := m.TopVia()
			done := make(chan outcome, 2)
			if _, err := c.tl.Send(m, via.Branch(), c.l, transport.Target{Proto: "TCP", Addr: peer.addr}, txn.ClientEvents{
				Failure: func(_ *txn.ClientTx, err error) { done <- outcome{err: err} },
			}); err != nil {
				t.Fatal(err)
			}
			if o := c.wait(t, done); !errors.Is(o.err, txn.ErrConnLost) {
				t.Fatalf("%+v", o)
			}
			if want, n := map[bool]int{true: 2, false: 1}[again], len(peer.requests()); n != want {
				t.Errorf("reached the peer %d times, want %d", n, want)
			}
		})
	}
}
