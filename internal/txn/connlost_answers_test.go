package txn_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// edgeNode is a transaction layer with UDP and TCP on one address and port,
// as a P-CSCF has.
func edgeNode(t *testing.T, fixed bool, noResponse time.Duration) (*txn.Layer, *transport.Listener) {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	ti := txn.DefaultTimers()
	ti.NoResponse = noResponse
	tl.SetTimers(ti)
	_, tcp := listenBoth(t, tm, fixed, func(m *sip.Message) { tl.Receive(nopHandler{}, m) })
	return tl, tcp
}

// listenBoth opens a UDP and a TCP listener at one port. A port that is free for
// the one may be in use for the other: then it tries another.
func listenBoth(t *testing.T, tm *transport.Manager, fixed bool, h func(*sip.Message)) (udp, tcp *transport.Listener) {
	t.Helper()
	for try := 1; ; try++ {
		udp, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, h)
		if err != nil {
			t.Fatal(err)
		}
		tcp, err := tm.Listen(transport.ListenerConfig{Name: "p-tcp", Proto: "TCP", Addr: udp.LocalAddr(), DialFromPort: fixed}, h)
		if err == nil {
			return udp, tcp
		}
		tm.CloseListener(udp)
		if try == 20 {
			t.Fatal(err)
		}
	}
}

func sendOne(t *testing.T, tl *txn.Layer, l *transport.Listener, m *sip.Message, branch string, dst transport.Target) chan outcome {
	t.Helper()
	done := make(chan outcome, 8)
	start := time.Now()
	if _, err := tl.Send(m, branch, l, dst, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, r *sip.Message) {
			if r.StatusCode >= 200 {
				done <- outcome{code: r.StatusCode, at: time.Since(start)}
			}
		},
		Failure: func(_ *txn.ClientTx, err error) { done <- outcome{err: err, at: time.Since(start)} },
	}); err != nil {
		t.Fatal(err)
	}
	return done
}

// closingPhone takes requests over TCP. It closes each connection once it has
// read the request on it: its answers go another way.
func closingPhone(t *testing.T) (netip.AddrPort, chan *sip.Message) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan *sip.Message, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			raw, err := readMessage(bufio.NewReader(c))
			c.Close()
			if err != nil {
				continue
			}
			if m, err := sip.Parse([]byte(raw)); err == nil {
				got <- m
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), got
}

// A phone takes the INVITE over TCP, closes the connection and answers by
// datagram a moment later: 180, then 200.
func TestLostConnAnswerByDatagramAfterClose(t *testing.T) {
	tl, tcp := edgeNode(t, false, 8*time.Second)
	phone, got := closingPhone(t)
	branch := sip.NewBranch()
	done := sendOne(t, tl, tcp, invite("SIP/2.0/TCP "+tcp.LocalAddr().String(), branch, "dgram"), branch, transport.Target{Proto: "TCP", Addr: phone})
	m := <-got
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(phone))
	if err != nil {
		t.Skip(err)
	}
	defer u.Close()
	for _, code := range []int{180, 200} {
		time.Sleep(150 * time.Millisecond)
		if _, err := u.WriteToUDPAddrPort(sip.NewResponse(m, code, "", "u").Bytes(), tcp.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	if o := <-done; o.code != 200 {
		t.Fatalf("the phone answered 200, the caller got: code %d err %v after %v (stray responses %d)", o.code, o.err, o.at, tl.Stats.StrayResponses.Load())
	}
}

// The same with the answers on a connection the peer opens to the Via's
// address, as RFC 3261 section 18.2.2 has it once the first one is closed.
func TestLostConnAnswerOnNewConnectionAfterClose(t *testing.T) {
	tl, tcp := edgeNode(t, false, 8*time.Second)
	peer, got := closingPhone(t)
	branch := sip.NewBranch()
	done := sendOne(t, tl, tcp, invite("SIP/2.0/TCP "+tcp.LocalAddr().String(), branch, "newconn"), branch, transport.Target{Proto: "TCP", Addr: peer})
	m := <-got
	time.Sleep(150 * time.Millisecond)
	c, err := net.Dial("tcp", tcp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, code := range []int{180, 200} {
		if _, err := c.Write(sip.NewResponse(m, code, "", "u").Bytes()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	if o := <-done; o.code != 200 {
		t.Fatalf("the peer answered 200, the caller got: code %d err %v after %v (stray responses %d)", o.code, o.err, o.at, tl.Stats.StrayResponses.Load())
	}
}

// smallBuffers listens with a small receive buffer, so that what is sent to a
// phone that is not reading waits at the sender, unacknowledged, as it
// does for a round trip over a radio bearer.
func smallBuffers(t *testing.T) net.Listener {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 2048) })
	}}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// A handset closes the connection from the P-CSCF as an INVITE arrives on
// it, listens on and takes a new one. The last of what was sent on the old
// connection is acknowledged 60 ms later.
func resendFrom(t *testing.T, fixed bool) {
	tl, tcp := edgeNode(t, fixed, 8*time.Second)
	ln := smallBuffers(t)
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := conns.Add(1)
			go func() {
				br := bufio.NewReader(c)
				for i := 1; ; i++ {
					if n == 1 && i == 3 { // after an INVITE and its ACK: the second call
						if _, err := br.Peek(1); err != nil {
							return
						}
						_ = c.(*net.TCPConn).CloseWrite()
						time.Sleep(60 * time.Millisecond)
						_, _ = io.Copy(io.Discard, br)
						c.Close()
						return
					}
					raw, err := readMessage(br)
					if err != nil {
						return
					}
					m, err := sip.Parse([]byte(raw))
					if err != nil || m.Method != sip.MethodInvite {
						continue
					}
					_, _ = io.CopyN(io.Discard, br, int64(largeBody))
					_, _ = c.Write(sip.NewResponse(m, 480, "", "u").Bytes())
				}
			}()
		}
	}()
	dst := transport.Target{Proto: "TCP", Addr: ln.Addr().(*net.TCPAddr).AddrPort()}
	call := func(id string) outcome {
		branch := sip.NewBranch()
		m := invite("SIP/2.0/TCP "+tcp.LocalAddr().String(), branch, id)
		m.SetBody("application/sdp", bytes.Repeat([]byte("x"), largeBody))
		return <-sendOne(t, tl, tcp, m, branch, dst)
	}
	if o := call("first"); o.code != 480 {
		t.Fatalf("first call: %+v", o)
	}
	time.Sleep(50 * time.Millisecond) // its ACK
	o := call("second")
	err := tl.TM.SendBytes(tcp, []byte("\r\n\r\n"), dst)
	t.Logf("the call the handset closed its connection on: code %d err %v after %v; connections %d; a send right then: %v", o.code, o.err, o.at, conns.Load(), err)
	if o.code != 480 {
		t.Errorf("the INVITE did not go out again on a new connection")
	}
	time.Sleep(300 * time.Millisecond)
	x := call("third")
	t.Logf("a call 300 ms later: code %d err %v; connections %d", x.code, x.err, conns.Load())
}

const largeBody = 12000

func TestLostConnResendFromAnyPort(t *testing.T)   { resendFrom(t, false) }
func TestLostConnResendFromFixedPort(t *testing.T) { resendFrom(t, true) }

// takeAll is a transaction user that takes every request it is given.
type takeAll struct{ n atomic.Int32 }

func (h *takeAll) HandleRequest(st *txn.ServerTx) {
	h.n.Add(1)
	_ = st.Respond(sip.NewResponse(st.Req, 200, "", st.ToTag()))
}
func (h *takeAll) HandleAck(*sip.Message) {}

// A MESSAGE reaches a Hyperion node over TCP and is answered. The
// connection is lost with the answer on its way back (a firewall between
// the two forgot it).
func TestLostConnMessageTakenTwice(t *testing.T) {
	far := transport.NewManager(nil)
	t.Cleanup(func() { go far.Close() })
	server, h := txn.NewLayer(far, nil), &takeAll{}
	fl, err := far.Listen(transport.ListenerConfig{Name: "s", Proto: "TCP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
		func(m *sip.Message) { server.Receive(h, m) })
	if err != nil {
		t.Fatal(err)
	}
	mid, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mid.Close()
	go func() {
		for n := 1; ; n++ {
			c, err := mid.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", fl.LocalAddr().String())
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(s, c) }()
			go func() {
				if n > 1 {
					_, _ = io.Copy(c, s)
					return
				}
				b := make([]byte, 4096)
				_, _ = s.Read(b) // the answer
				time.Sleep(40 * time.Millisecond)
				s.Close()
				c.Close()
			}()
		}
	}()
	tl, tcp := edgeNode(t, false, 3*time.Second)
	branch := sip.NewBranch()
	m := invite("SIP/2.0/TCP "+tcp.LocalAddr().String(), branch, "sms")
	m.Method = sip.MethodMessage
	m.Set(sip.HdrCSeq, "1 MESSAGE")
	o := <-sendOne(t, tl, tcp, m, branch, transport.Target{Proto: "TCP", Addr: mid.Addr().(*net.TCPAddr).AddrPort()})
	t.Logf("the sender got code %d err %v after %v", o.code, o.err, o.at)
	if n := h.n.Load(); n != 1 {
		t.Fatalf("one MESSAGE was taken and acted on %d times", n)
	}
}

// The first connection closes shortly before the transaction's deadline,
// and the next one takes a while to open (a TLS handshake): the
// transaction ends meanwhile, its user moves on, and nothing may be sent
// for it any more.
func TestLostConnInviteAfterGivingUp(t *testing.T) {
	tl, tcp := edgeNode(t, false, time.Second)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conf := serverTLS(t)
	start := time.Now()
	late := make(chan time.Duration, 4)
	go func() {
		for n := 1; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if n > 1 {
					time.Sleep(700 * time.Millisecond)
				}
				tc := tls.Server(c, conf)
				if _, err := readMessage(bufio.NewReader(tc)); err != nil {
					return
				}
				if n > 1 {
					late <- time.Since(start)
					return
				}
				time.Sleep(700 * time.Millisecond)
				tc.Close()
			}()
		}
	}()
	branch := sip.NewBranch()
	done := sendOne(t, tl, tcp, invite("SIP/2.0/TLS "+tcp.LocalAddr().String(), branch, "late"), branch,
		transport.Target{Proto: "TLS", Addr: ln.Addr().(*net.TCPAddr).AddrPort()})
	o := <-done
	select {
	case at := <-late:
		t.Fatalf("the transaction ended (%v) after %v, and its INVITE reached the peer after %v", o.err, o.at, at)
	case <-time.After(3 * time.Second):
		t.Logf("ended (%v) after %v; no INVITE after that", o.err, o.at)
	}
}

// Many transactions share connections that a peer closes at random moments,
// some are cancelled: each has exactly one outcome, and none is left.
func TestLostConnStress(t *testing.T) {
	tl, tcp := edgeNode(t, false, 4*time.Second)
	ti := tl.Timers()
	ti.Linger, ti.T1 = 100*time.Millisecond, 10*time.Millisecond
	tl.SetTimers(ti)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					raw, err := readMessage(br)
					if err != nil {
						return
					}
					m, err := sip.Parse([]byte(raw))
					if err != nil || m.Method == sip.MethodAck {
						continue
					}
					switch rand.IntN(60) {
					case 0:
						return // close, unanswered
					case 1:
						_, _ = c.Write(sip.NewResponse(m, 486, "", "u").Bytes())
						return // answer and close
					case 2:
						_, _ = c.Write(sip.NewResponse(m, 180, "", "u").Bytes())
					}
					code := 486
					if m.Method == sip.MethodCancel {
						code = 200
					}
					_, _ = c.Write(sip.NewResponse(m, code, "", "u").Bytes())
				}
			}()
		}
	}()
	dst := transport.Target{Proto: "TCP", Addr: ln.Addr().(*net.TCPAddr).AddrPort()}
	const total = 6000
	var none, twice, ok, lost, late, refused atomic.Int32
	var wg sync.WaitGroup
	gate := make(chan struct{}, 200)
	for i := range total {
		wg.Add(1)
		gate <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-gate }()
			branch := sip.NewBranch()
			m := invite("SIP/2.0/TCP "+tcp.LocalAddr().String(), branch, "s"+sip.Itoa(i))
			if i%3 == 0 {
				m.Method = sip.MethodOptions
				m.Set(sip.HdrCSeq, "1 OPTIONS")
			}
			var n atomic.Int32
			first := make(chan outcome, 1)
			tell := func(o outcome) {
				if n.Add(1) == 1 {
					first <- o
				}
			}
			ct, err := tl.Send(m, branch, tcp, dst, txn.ClientEvents{
				Response: func(_ *txn.ClientTx, r *sip.Message) {
					if r.StatusCode >= 200 {
						tell(outcome{code: r.StatusCode})
					}
				},
				Failure: func(_ *txn.ClientTx, err error) { tell(outcome{err: err}) },
				Ringing: 2 * time.Second,
			})
			if err != nil {
				refused.Add(1)
				return
			}
			if i%5 == 0 {
				ct.Cancel()
			}
			select {
			case o := <-first:
				switch {
				case o.err == nil:
					ok.Add(1)
				case errors.Is(o.err, txn.ErrTimeout) && o.err != txn.ErrTimeout:
					lost.Add(1)
				default:
					late.Add(1)
				}
			case <-time.After(20 * time.Second):
				none.Add(1)
			}
			time.Sleep(20 * time.Millisecond)
			if n.Load() > 1 {
				twice.Add(1)
			}
		}()
	}
	wg.Wait()
	for d := time.Now().Add(8 * time.Second); time.Now().Before(d); time.Sleep(50 * time.Millisecond) {
		if _, c := tl.Counts(); c == 0 {
			break
		}
	}
	_, left := tl.Counts()
	t.Logf("answered %d, connection lost %d, timed out %d, refused %d; without outcome %d, told twice %d; transactions left %d", ok.Load(), lost.Load(), late.Load(), refused.Load(), none.Load(), twice.Load(), left)
	if none.Load() != 0 || twice.Load() != 0 || left != 0 {
		t.Fail()
	}
}

// The same with an INVITE the far node has answered: the final answer, a
// refusal or a 2xx, is lost with the connection, and is what the repeated
// INVITE gets.
func TestLostConnFinalLostWithConnection(t *testing.T) {
	for _, code := range []int{486, 200} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			far := transport.NewManager(nil)
			t.Cleanup(func() { go far.Close() })
			server := txn.NewLayer(far, nil)
			var taken atomic.Int32
			h := handlerFunc(func(st *txn.ServerTx) {
				taken.Add(1)
				_ = st.Respond(sip.NewResponse(st.Req, code, "", st.ToTag()))
			})
			fl, err := far.Listen(transport.ListenerConfig{Name: "s", Proto: "TCP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
				func(m *sip.Message) { server.Receive(h, m) })
			if err != nil {
				t.Fatal(err)
			}
			mid := middlebox(t, fl.LocalAddr().String())
			tl, tcp := edgeNode(t, false, 3*time.Second)
			branch := sip.NewBranch()
			o := <-sendOne(t, tl, tcp, invite("SIP/2.0/TCP "+tcp.LocalAddr().String(), branch, "busy"), branch, transport.Target{Proto: "TCP", Addr: mid})
			t.Logf("the far node answered %d (%d requests taken, %d repeats absorbed); the caller got code %d err %v after %v", code, taken.Load(),
				server.Stats.RxRetransmissions.Load(), o.code, o.err, o.at)
			if o.code != code || o.at > 2*time.Second || taken.Load() != 1 {
				t.Errorf("the caller got %d (%v) after %v", o.code, o.err, o.at)
			}
		})
	}
}

type handlerFunc func(st *txn.ServerTx)

func (f handlerFunc) HandleRequest(st *txn.ServerTx) { f(st) }
func (f handlerFunc) HandleAck(*sip.Message)         {}

// middlebox passes TCP on to addr. It forgets its first connection as the
// answer comes back.
func middlebox(t *testing.T, addr string) netip.AddrPort {
	mid, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mid.Close() })
	go func() {
		for n := 1; ; n++ {
			c, err := mid.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(s, c) }()
			go func() {
				if n > 1 {
					_, _ = io.Copy(c, s)
					return
				}
				b := make([]byte, 4096)
				_, _ = s.Read(b)
				time.Sleep(40 * time.Millisecond)
				s.Close()
				c.Close()
			}()
		}
	}()
	return mid.Addr().(*net.TCPAddr).AddrPort()
}

// The caller hangs up while the new connection is still opening.
func TestLostConnInviteAfterCancel(t *testing.T) {
	tl, tcp := edgeNode(t, false, 6*time.Second)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conf := serverTLS(t)
	got := make(chan time.Time, 4)
	go func() {
		for n := 1; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if n > 1 {
					time.Sleep(800 * time.Millisecond) // a slow handshake
				}
				tc := tls.Server(c, conf)
				if _, err := readMessage(bufio.NewReader(tc)); err != nil {
					return
				}
				if n > 1 {
					got <- time.Now()
					return
				}
				tc.Close()
			}()
		}
	}()
	branch := sip.NewBranch()
	ct, err := tl.Send(invite("SIP/2.0/TLS "+tcp.LocalAddr().String(), branch, "hangup"), branch, tcp,
		transport.Target{Proto: "TLS", Addr: ln.Addr().(*net.TCPAddr).AddrPort()}, txn.ClientEvents{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	hung := time.Now()
	ct.Cancel()
	select {
	case at := <-got:
		t.Fatalf("the INVITE was sent %v after the caller hung up", at.Sub(hung))
	case <-time.After(3 * time.Second):
	}
}

// A handset behind the protected client port takes the INVITE over TCP,
// closes its side once, and answers by datagram from 5 ms on: 100, 180,
// 200. What was sent last on the connection is acknowledged 60 ms later.
func TestLostConnOneCloseThenDatagrams(t *testing.T) {
	tl, tcp := edgeNode(t, true, 8*time.Second)
	ln := smallBuffers(t)
	phone := ln.Addr().(*net.TCPAddr).AddrPort()
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(phone))
	if err != nil {
		t.Skip(err)
	}
	defer u.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if conns.Add(1) > 1 {
				c.Close()
				continue
			}
			go func() {
				br := bufio.NewReader(c)
				raw, err := readMessage(br)
				if err != nil {
					return
				}
				_ = c.(*net.TCPConn).CloseWrite()
				i := strings.Index(raw, "Content-Length:")
				m, err := sip.Parse([]byte(raw[:i] + "Content-Length: 0\r\n\r\n"))
				if err != nil {
					t.Error(err)
					return
				}
				for j, code := range []int{100, 180, 200} {
					time.Sleep([]time.Duration{5 * time.Millisecond, 55 * time.Millisecond, 200 * time.Millisecond}[j])
					_, _ = u.WriteToUDPAddrPort(sip.NewResponse(m, code, "", "u").Bytes(), tcp.LocalAddr())
					if code == 180 {
						_, _ = io.Copy(io.Discard, br)
						c.Close()
					}
				}
			}()
		}
	}()
	branch := sip.NewBranch()
	m := invite("SIP/2.0/TCP "+tcp.LocalAddr().String(), branch, "once")
	m.SetBody("application/sdp", bytes.Repeat([]byte("x"), largeBody))
	o := <-sendOne(t, tl, tcp, m, branch, transport.Target{Proto: "TCP", Addr: phone})
	time.Sleep(400 * time.Millisecond)
	t.Logf("the handset closed once and answered 100, 180, 200; the caller got code %d err %v after %v; connections %d, stray responses %d, counted as sent again %s", o.code, o.err, o.at,
		conns.Load(), tl.Stats.StrayResponses.Load(), rvResent(tl))
	if o.code != 200 {
		t.Fail()
	}
}

// rvResent reads the counter of requests sent again, where there is one.
func rvResent(tl *txn.Layer) string {
	f := reflect.ValueOf(&tl.Stats).Elem().FieldByName("ConnResent")
	if !f.IsValid() {
		return "(not counted)"
	}
	n := f.Addr().MethodByName("Load").Call(nil)[0]
	return sip.Itoa(int(n.Convert(reflect.TypeOf(int64(0))).Int()))
}
