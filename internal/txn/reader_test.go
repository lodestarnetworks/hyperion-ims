package txn_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

type nopHandler struct{}

func (nopHandler) HandleRequest(*txn.ServerTx) {}
func (nopHandler) HandleAck(*sip.Message)      {}

func serverTLS(t *testing.T) *tls.Config {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ue"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
}

// readMessage reads one SIP message, headers only, from a stream.
func readMessage(br *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return b.String(), err
		}
		b.WriteString(l)
		if l == "\r\n" {
			return b.String(), nil
		}
	}
}

// ueServer is a phone's TLS server. Its first connection reads the
// requests sent on it and hands them over; with drop set, the first one is
// answered with a 100 and the connection closed (without the 100 the
// request would go out again on another one, connlost_test.go). Later
// connections are accepted and stalled: the ClientHello is never answered.
func ueServer(t *testing.T, drop bool) (netip.AddrPort, <-chan string, *atomic.Int32) {
	t.Helper()
	conf := serverTLS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var conns atomic.Int32
	got := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			if conns.Add(1) > 1 {
				continue
			}
			go func() {
				tc := tls.Server(c, conf)
				br := bufio.NewReader(tc)
				for {
					m, err := readMessage(br)
					if err != nil {
						return
					}
					if drop {
						if req, err := sip.Parse([]byte(m)); err == nil {
							_, _ = tc.Write(sip.NewResponse(req, 100, "", "").Bytes())
						}
						tc.Close()
						got <- m
						return
					}
					got <- m
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), got, &conns
}

// trying waits for the 100 of a phone that then drops its connection.
func trying(t *testing.T, seen <-chan string) {
	t.Helper()
	select {
	case s := <-seen:
		if !strings.Contains(s, "100") {
			t.Fatalf("got %q, want the phone's 100", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no 100 from the phone")
	}
}

func invite(via, branch, callID string) *sip.Message {
	return &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:ue@127.0.0.1", Headers: []sip.Header{
		{Name: sip.HdrVia, Value: via + ";branch=" + branch},
		{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:a@x>;tag=1"}, {Name: sip.HdrTo, Value: "<sip:ue@x>"},
		{Name: sip.HdrCallID, Value: callID}, {Name: sip.HdrCSeq, Value: "1 INVITE"}}}
}

func options(n int) []byte {
	id := strconv.Itoa(n)
	return []byte("OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:9;branch=z9hG4bKo" + id + "\r\nMax-Forwards: 70\r\n" +
		"From: <sip:a@x>;tag=9\r\nTo: <sip:x@x>\r\nCall-ID: o" + id + "\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
}

// A response is taken by the client transaction only if it carries the Via
// its request did (RFC 3261 §18.1.2) and, for a request sent over a
// connection, arrives over one or as a datagram from the address the
// request went to. A datagram from another address claiming to answer an
// INVITE sent over TLS, or one with another Via, is discarded: it causes
// no ACK, so no new TLS connection, and the UDP reader goes on serving.
func TestResponseMustMatchTheRequest(t *testing.T) {
	ue, got, conns := ueServer(t, true)
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	seen := make(chan string, 8)
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1},
		func(m *sip.Message) {
			seen <- m.Summary()
			tl.Receive(nopHandler{}, m)
		})
	if err != nil {
		t.Fatal(err)
	}
	finals := make(chan int, 4)
	branch := sip.NewBranch()
	via := "SIP/2.0/TLS " + l.LocalAddr().String()
	if _, err := tl.Send(invite(via, branch, "x1"), branch, l, transport.Target{Proto: "TLS", Addr: ue}, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, r *sip.Message) {
			if r.StatusCode != 100 { // the phone's (trying)
				finals <- r.StatusCode
			}
		},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("INVITE not delivered")
	}
	trying(t, seen)
	time.Sleep(200 * time.Millisecond) // the phone has dropped the flow
	// cli shares the phone's address; other does not.
	cli, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	other, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.2:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	busy := func(via string) []byte {
		return []byte("SIP/2.0 486 Busy Here\r\nVia: " + via + ";branch=" + branch + "\r\n" +
			"From: <sip:a@x>;tag=1\r\nTo: <sip:ue@x>;tag=u\r\nCall-ID: x1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	}
	for _, d := range []struct {
		from *net.UDPConn
		b    []byte
	}{{other, busy(via)}, {cli, busy("SIP/2.0/UDP " + l.LocalAddr().String())}, {cli, busy("SIP/2.0/TLS 192.0.2.1:5061")}} {
		if _, err := d.from.WriteToUDPAddrPort(d.b, l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-seen:
		case <-time.After(3 * time.Second):
			t.Fatal("response not received")
		}
	}
	if _, err := cli.WriteToUDPAddrPort(options(1), l.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-seen:
		if !strings.HasPrefix(s, "OPTIONS") {
			t.Fatalf("reader took %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the UDP reader stopped serving")
	}
	select {
	case code := <-finals:
		t.Fatalf("the transaction took a %d it was not sent", code)
	default:
	}
	if n := tl.Stats.StrayResponses.Load(); n != 3 {
		t.Fatalf("discarded %d responses, want 3", n)
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d connections to the phone, want 1", n)
	}
}

// A handset may answer an INVITE that reached it over TCP (one too large
// for a datagram) with UDP datagrams. Such a response is taken when it
// comes from the address the INVITE went to and arrives at the address and
// port the INVITE was sent from (for IPsec, the protected port of the same
// security association), and counted apart; the ACK for a final goes over
// the connection, as the INVITE did. A datagram from another address, or
// to another port of the node, is not taken.
func TestDatagramAnswerFromTheDestination(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	reqs := make(chan string, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		t.Cleanup(func() { c.Close() })
		br := bufio.NewReader(c)
		for {
			m, err := readMessage(br)
			if err != nil {
				return
			}
			reqs <- m
		}
	}()
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	seen := make(chan string, 8)
	h := func(m *sip.Message) {
		seen <- m.Summary()
		tl.Receive(nopHandler{}, m)
	}
	// The node's TCP listener on the address and port of its UDP one, and
	// another UDP port of the node.
	udp, tcp := listenBoth(t, tm, false, h)
	elsewhere, err := tm.Listen(transport.ListenerConfig{Name: "q", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, h)
	if err != nil {
		t.Fatal(err)
	}
	codes := make(chan int, 4)
	branch := sip.NewBranch()
	via := "SIP/2.0/TCP " + tcp.LocalAddr().String()
	if _, err := tl.Send(invite(via, branch, "x9"), branch, tcp, transport.Target{Proto: "TCP", Addr: ln.Addr().(*net.TCPAddr).AddrPort()},
		txn.ClientEvents{Response: func(_ *txn.ClientTx, r *sip.Message) { codes <- r.StatusCode }}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reqs:
	case <-time.After(3 * time.Second):
		t.Fatal("INVITE not delivered")
	}
	phone, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	other, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.2:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	resp := func(status string) []byte {
		return []byte("SIP/2.0 " + status + "\r\nVia: " + via + ";branch=" + branch + "\r\n" +
			"From: <sip:a@x>;tag=1\r\nTo: <sip:ue@x>;tag=u\r\nCall-ID: x9\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	}
	for _, d := range []struct {
		from *net.UDPConn
		to   netip.AddrPort
		b    []byte
	}{
		{other, udp.LocalAddr(), resp("486 Busy Here")},
		{phone, elsewhere.LocalAddr(), resp("486 Busy Here")},
		{phone, udp.LocalAddr(), resp("180 Ringing")},
		{phone, udp.LocalAddr(), resp("486 Busy Here")},
	} {
		if _, err := d.from.WriteToUDPAddrPort(d.b, d.to); err != nil {
			t.Fatal(err)
		}
		select {
		case <-seen:
		case <-time.After(3 * time.Second):
			t.Fatal("response not received")
		}
	}
	for _, want := range []int{180, 486} {
		select {
		case code := <-codes:
			if code != want {
				t.Fatalf("the transaction took a %d, want %d", code, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("the %d from the phone was not taken", want)
		}
	}
	select {
	case ack := <-reqs:
		if !strings.HasPrefix(ack, "ACK ") || !strings.Contains(ack, branch) {
			t.Fatalf("got %q", ack)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ACK over the connection")
	}
	if n, d := tl.Stats.StrayResponses.Load(), tl.Stats.DatagramAnswers.Load(); n != 2 || d != 2 {
		t.Fatalf("discarded %d, taken as datagram answers %d; want 2 and 2", n, d)
	}
}

// A datagram answer from the address the INVITE went to over TLS is taken
// even after the phone dropped the flow: the ACK then needs a new
// connection, which is opened away from the UDP reader, and the reader
// goes on serving while the phone stalls the handshake.
func TestDatagramAnswerDoesNotHoldTheReader(t *testing.T) {
	ue, got, conns := ueServer(t, true)
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	seen := make(chan string, 8)
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1},
		func(m *sip.Message) {
			seen <- m.Summary()
			tl.Receive(nopHandler{}, m)
		})
	if err != nil {
		t.Fatal(err)
	}
	finals := make(chan int, 4)
	branch := sip.NewBranch()
	via := "SIP/2.0/TLS " + l.LocalAddr().String()
	if _, err := tl.Send(invite(via, branch, "x8"), branch, l, transport.Target{Proto: "TLS", Addr: ue}, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, r *sip.Message) {
			if r.StatusCode != 100 { // the phone's (trying)
				finals <- r.StatusCode
			}
		},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("INVITE not delivered")
	}
	trying(t, seen)
	time.Sleep(200 * time.Millisecond) // the phone has dropped the flow
	cli, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	busy := []byte("SIP/2.0 486 Busy Here\r\nVia: " + via + ";branch=" + branch + "\r\n" +
		"From: <sip:a@x>;tag=1\r\nTo: <sip:ue@x>;tag=u\r\nCall-ID: x8\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	for i, b := range [][]byte{busy, options(2)} {
		if _, err := cli.WriteToUDPAddrPort(b, l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-seen:
		case <-time.After(time.Second):
			t.Fatalf("message %d not served: the UDP reader is held", i)
		}
	}
	select {
	case code := <-finals:
		if code != 486 {
			t.Fatalf("final %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the 486 from the phone was not taken")
	}
	deadline := time.Now().Add(3 * time.Second)
	for conns.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := conns.Load(); n != 2 {
		t.Fatalf("%d connections to the phone, want 2 (the ACK's)", n)
	}
}

// The ACK for a non-2xx final goes back over the flow the INVITE and the
// response took.
func TestAckOnTheFlow(t *testing.T) {
	conf := serverTLS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acks := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := tls.Server(c, conf)
		br := bufio.NewReader(tc)
		inv, err := readMessage(br)
		if err != nil {
			return
		}
		m, err := sip.Parse([]byte(inv))
		if err != nil {
			return
		}
		if _, err := tc.Write(sip.NewResponse(m, 486, "", "u").Bytes()); err != nil {
			return
		}
		if ack, err := readMessage(br); err == nil {
			acks <- ack
		}
	}()
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
		func(m *sip.Message) { tl.Receive(nopHandler{}, m) })
	if err != nil {
		t.Fatal(err)
	}
	finals := make(chan int, 1)
	branch := sip.NewBranch()
	dst := transport.Target{Proto: "TLS", Addr: ln.Addr().(*net.TCPAddr).AddrPort()}
	// The response comes over the connection, which hands it to the
	// listener the request was sent from.
	if _, err := tl.Send(invite("SIP/2.0/TLS "+l.LocalAddr().String(), branch, "x2"), branch, l, dst, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, r *sip.Message) { finals <- r.StatusCode },
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-finals:
		if code != 486 {
			t.Fatalf("final %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no final response")
	}
	select {
	case ack := <-acks:
		if !strings.HasPrefix(ack, "ACK ") || !strings.Contains(ack, branch) {
			t.Fatalf("got %q", ack)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ACK on the flow")
	}
}

// A client transaction does not hold its lock while its request is sent:
// a response that comes while the send waits for a connection is taken
// at once, and Timer B runs from the start.
func TestSendDoesNotHoldTheTransaction(t *testing.T) {
	stall, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stall.Close()
	go func() {
		for {
			c, err := stall.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	responses := make(chan int, 4)
	branch := sip.NewBranch()
	via := "SIP/2.0/TLS " + l.LocalAddr().String()
	go func() {
		_, _ = tl.Send(invite(via, branch, "x3"), branch, l, transport.Target{Proto: "TLS", Addr: stall.Addr().(*net.TCPAddr).AddrPort()},
			txn.ClientEvents{Response: func(_ *txn.ClientTx, r *sip.Message) { responses <- r.StatusCode }})
	}()
	time.Sleep(200 * time.Millisecond) // the send is waiting for the handshake
	ringing, err := sip.Parse([]byte("SIP/2.0 180 Ringing\r\nVia: " + via + ";branch=" + branch + "\r\n" +
		"From: <sip:a@x>;tag=1\r\nTo: <sip:ue@x>;tag=u\r\nCall-ID: x3\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	ringing.Recv = &sip.RecvInfo{Proto: "TLS", Src: stall.Addr().(*net.TCPAddr).AddrPort(), Socket: l}
	done := make(chan struct{})
	go func() { tl.Receive(nopHandler{}, ringing); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the response waited for the send")
	}
	select {
	case code := <-responses:
		if code != 180 {
			t.Fatalf("got %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("the response was not delivered")
	}
}

// When the connection a request came over has closed, its response goes
// over a new one to the address the request came from and the port in its
// Via (RFC 3261 §18.2.2), where the peer listens; not to the source port
// of the closed connection.
func TestResponseAfterFlowClosedGoesToSentBy(t *testing.T) {
	// The peer's own TLS server, at the port its Via gives.
	peer, got, _ := ueServer(t, false)
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	reqs := make(chan *sip.Message, 1)
	l, err := tm.Listen(transport.ListenerConfig{Name: "tls", Proto: "TLS", Addr: netip.MustParseAddrPort("127.0.0.1:0"), TLS: serverTLS(t)},
		func(m *sip.Message) { reqs <- m })
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", l.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	req := "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TLS 127.0.0.1:" + strconv.Itoa(int(peer.Port())) + ";branch=z9hG4bKr1\r\n" +
		"Max-Forwards: 70\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:x@x>\r\nCall-ID: r1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	var m *sip.Message
	select {
	case m = <-reqs:
	case <-time.After(3 * time.Second):
		t.Fatal("no request")
	}
	c.Close()
	select {
	case <-m.Recv.Conn.(*transport.Conn).Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the close was not seen")
	}
	target, sock := txn.ResponseTarget(m)
	if target.Addr != peer {
		t.Fatalf("response target %v, want %v", target.Addr, peer)
	}
	if _, err := tm.Send(sock, sip.NewResponse(m, 200, "", "t1"), target); err != nil {
		t.Fatal(err)
	}
	select {
	case resp := <-got:
		if !strings.HasPrefix(resp, "SIP/2.0 200") {
			t.Fatalf("got %q", resp)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the response did not reach the peer's server")
	}
}

type panicHandler struct{}

func (panicHandler) HandleRequest(*txn.ServerTx) { panic("handler failed") }
func (panicHandler) HandleAck(*sip.Message)      {}

// A transaction user that panics ends that request only: it is answered
// 500, and the next request is handled.
func TestHandlerPanicAnswers500(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	tl := txn.NewLayer(tm, nil)
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
		func(m *sip.Message) { tl.Receive(panicHandler{}, m) })
	if err != nil {
		t.Fatal(err)
	}
	cli, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	before := safe.Panics()
	for i := 0; i < 2; i++ {
		req := strings.Replace(string(options(i)), "127.0.0.1:9", cli.LocalAddr().String(), 1)
		if _, err := cli.WriteToUDPAddrPort([]byte(req), l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := cli.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("request %d: no answer: %v", i, err)
		}
		if !strings.HasPrefix(string(buf[:n]), "SIP/2.0 500") {
			t.Fatalf("request %d: got %q", i, buf[:n])
		}
	}
	if safe.Panics() < before+2 {
		t.Fatalf("panics counted: %d, want %d", safe.Panics()-before, 2)
	}
}
