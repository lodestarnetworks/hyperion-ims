package txn_test

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// TestPeerGoneEndsTheWait: a next hop that has said 100 Trying has minutes
// to go on. Once it is known to have failed, the request to it fails at
// once, and one to another peer goes on waiting.
func TestPeerGoneEndsTheWait(t *testing.T) {
	c := newCaller(t)
	trying := func(p *tcpPeer, n int, nc net.Conn) {
		if m, err := p.read(n, bufio.NewReader(nc)); err == nil {
			_, _ = nc.Write(sip.NewResponse(m, 100, "", "").Bytes())
		}
	}
	failed, other := newTCPPeer(t, trying), newTCPPeer(t, trying)
	_, lost := c.invite(t, transport.Target{Proto: "TCP", Addr: failed.addr}, "lost")
	_, kept := c.invite(t, transport.Target{Proto: "TCP", Addr: other.addr}, "kept")
	time.Sleep(200 * time.Millisecond) // both have their 100
	fate := func(ap netip.AddrPort) (txn.Fate, time.Time) {
		if ap == failed.addr {
			return txn.Gone, time.Time{}
		}
		return txn.Stands, time.Time{}
	}
	if requests, calls := c.tl.PeerGone(fate); requests != 1 || calls != 0 {
		t.Fatalf("%d requests and %d calls ended, want 1 and 0", requests, calls)
	}
	if o := c.wait(t, lost); !errors.Is(o.err, txn.ErrPeerGone) || !errors.Is(o.err, txn.ErrTimeout) {
		t.Errorf("%+v", o)
	}
	select {
	case o := <-kept:
		t.Errorf("a request to another peer ended: %+v", o)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestRequestToGonePeer: a request that is to go to a peer known to have
// stopped fails at once, although PeerGone has been called already.
func TestRequestToGonePeer(t *testing.T) {
	c := newCaller(t)
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	at := silent.LocalAddr().(*net.UDPAddr).AddrPort()
	c.tl.SetGone(map[netip.AddrPort]bool{at: true})
	_, lost := c.invite(t, transport.Target{Proto: "UDP", Addr: at}, "lost")
	if o := c.wait(t, lost); !errors.Is(o.err, txn.ErrPeerGone) || o.at > time.Second {
		t.Errorf("%+v", o)
	}
	c.tl.SetGone(nil) // it is back
	_, kept := c.invite(t, transport.Target{Proto: "UDP", Addr: at}, "kept")
	select {
	case o := <-kept:
		t.Errorf("a request to a peer that is back ended: %+v", o)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestPeerGoneCancelsItsCalls: a call that came from a failed node is
// cancelled as by its caller, once; one that is answered is left alone.
func TestPeerGoneCancelsItsCalls(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	cancels := make(chan string, 4)
	seen := make(chan struct{}, 4)
	h := handlerFunc(func(st *txn.ServerTx) {
		id, req := st.Req.CallID(), st.Req
		st.OnCancel(func(m *sip.Message) { cancels <- id + " " + m.Get(sip.HdrReason) })
		if id == "answered" {
			_ = st.Respond(sip.NewResponse(req, 200, "", "u"))
		} else {
			_ = st.Respond(sip.NewResponse(req, 180, "", "u"))
		}
		seen <- struct{}{}
	})
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
		func(m *sip.Message) { tl.Receive(h, m) })
	if err != nil {
		t.Fatal(err)
	}
	node, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	from := node.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, id := range []string{"ringing", "answered"} {
		m := invite("SIP/2.0/UDP "+from.String(), sip.NewBranch(), id)
		if _, err := node.WriteToUDPAddrPort(m.Bytes(), l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		<-seen
	}
	fate := func(ap netip.AddrPort) (txn.Fate, time.Time) {
		if ap == from {
			return txn.Gone, time.Time{}
		}
		return txn.Stands, time.Time{}
	}
	if _, calls := tl.PeerGone(fate); calls != 1 {
		t.Fatalf("%d calls ended, want the ringing one", calls)
	}
	select {
	case got := <-cancels:
		if got != `ringing SIP;cause=503;text="The node the call came from has failed"` {
			t.Errorf("cancelled: %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the ringing call was not cancelled")
	}
	if _, calls := tl.PeerGone(fate); calls != 0 {
		t.Error("cancelled again")
	}
}

// TestPeerGoneSparesTheNextOne: this node learns that a peer has failed when
// another one answers at its address already. What was between this node and the
// failed one ends. A request that the next one has heard goes on, as does one
// that nobody has answered, and a call that has come from there since.
func TestPeerGoneSparesTheNextOne(t *testing.T) {
	c := newCaller(t)
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	at := node.LocalAddr().(*net.UDPAddr).AddrPort()
	silent := make(chan bool, 1)
	silent <- false
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := node.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			quiet := <-silent
			silent <- quiet
			if m, err := sip.Parse(append([]byte(nil), b[:n]...)); err == nil && !quiet {
				_, _ = node.WriteToUDPAddrPort(sip.NewResponse(m, 100, "", "").Bytes(), from)
			}
		}
	}()
	to := transport.Target{Proto: "UDP", Addr: at}
	_, before := c.invite(t, to, "before")
	time.Sleep(100 * time.Millisecond)
	<-silent
	silent <- true
	_, between := c.invite(t, to, "between") // it is heard by the next one alone
	time.Sleep(50 * time.Millisecond)
	until := time.Now()
	<-silent
	silent <- false
	_, after := c.invite(t, to, "after")
	time.Sleep(700 * time.Millisecond) // the one between is sent again after 500 ms
	if requests, _ := c.tl.PeerGone(func(ap netip.AddrPort) (txn.Fate, time.Time) { return txn.Moved, until }); requests != 1 {
		t.Errorf("%d requests ended, want the one that the failed peer had", requests)
	}
	if o := c.wait(t, before); !errors.Is(o.err, txn.ErrPeerGone) {
		t.Errorf("%+v", o)
	}
	for _, kept := range []<-chan outcome{between, after} {
		select {
		case o := <-kept:
			t.Errorf("a request that the next peer has ended: %+v", o)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestCallFromTheNextPeerStays is the same for calls that come from there.
func TestCallFromTheNextPeerStays(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	cancels, seen := make(chan string, 4), make(chan struct{}, 4)
	h := handlerFunc(func(st *txn.ServerTx) {
		id := st.Req.CallID()
		st.OnCancel(func(*sip.Message) { cancels <- id })
		_ = st.Respond(sip.NewResponse(st.Req, 180, "", "u"))
		seen <- struct{}{}
	})
	l, err := tm.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(m *sip.Message) { tl.Receive(h, m) })
	if err != nil {
		t.Fatal(err)
	}
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	var until time.Time
	for _, id := range []string{"before", "after"} {
		m := invite("SIP/2.0/UDP "+node.LocalAddr().String(), sip.NewBranch(), id)
		if _, err := node.WriteToUDPAddrPort(m.Bytes(), l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		<-seen
		if id == "before" {
			time.Sleep(5 * time.Millisecond)
			until = time.Now()
		}
	}
	if _, calls := tl.PeerGone(func(netip.AddrPort) (txn.Fate, time.Time) { return txn.Moved, until }); calls != 1 {
		t.Errorf("%d calls ended, want one", calls)
	}
	select {
	case id := <-cancels:
		if id != "before" {
			t.Errorf("the call %q was cancelled", id)
		}
	case <-time.After(3 * time.Second):
		t.Error("no call was cancelled")
	}
}
