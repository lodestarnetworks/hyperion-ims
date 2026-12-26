package diameter

import (
	"context"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ishidawataru/sctp"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// listenSCTPOrSkip starts n listening on SCTP, or skips the test on a
// system without SCTP.
func listenSCTPOrSkip(t *testing.T, n *Node) *sctp.SCTPAddr {
	t.Helper()
	a, err := n.Listen("sctp", "127.0.0.1:0", nil)
	if err != nil {
		t.Skipf("no SCTP: %v", err)
	}
	ra, err := sctp.ResolveSCTPAddr("sctp", a.String())
	if err != nil {
		t.Fatal(err)
	}
	return ra
}

// closeWithin closes n, failing the test if that takes longer than d.
func closeWithin(t *testing.T, n *Node, d time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*d)
	defer cancel()
	start := time.Now()
	n.Close(ctx)
	if took := time.Since(start); took > d {
		t.Errorf("Close took %v", took)
	}
}

// abortSCTP ends an association with an ABORT, as a crashing or
// restarting peer does, instead of a SHUTDOWN.
func abortSCTP(c *sctp.SCTPConn) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0})
		_ = syscall.Close(int(fd))
	})
}

// TestSCTPListenerCloses: closing a node stops its SCTP listener at once,
// so that the address can be listened on again (as a rebuilt node does).
// Closing the library's blocking socket does not interrupt a pending
// accept.
func TestSCTPListenerCloses(t *testing.T) {
	n := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	ra := listenSCTPOrSkip(t, n)
	time.Sleep(100 * time.Millisecond) // the accept loop is waiting
	closeWithin(t, n, time.Second)
	again := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	again.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	defer closeWithin(t, again, time.Second)
	if _, err := again.Listen("sctp", ra.String(), nil); err != nil {
		t.Fatalf("listening again on %s: %v", ra, err)
	}
	c, err := sctp.DialSCTP("sctp", nil, ra)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if code, err := capabilities(sctpConn{c}, "scscf.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA %d, %v", code, err)
	}
}

// TestSCTPListenAgainWhileConnected: as TestListenAgainWhileConnected, for
// SCTP, where the old node's associations hold the port.
func TestSCTPListenAgainWhileConnected(t *testing.T) {
	old := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	old.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	ra := listenSCTPOrSkip(t, old)
	defer closeWithin(t, old, time.Second)
	c, err := sctp.DialSCTP("sctp", nil, ra)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if code, err := capabilities(sctpConn{c}, "scscf.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA %d, %v", code, err)
	}

	old.CloseListeners()
	next := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	next.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	defer closeWithin(t, next, time.Second)
	if _, err := next.Listen("sctp", ra.String(), nil); err != nil {
		t.Fatalf("listening again on %s: %v", ra, err)
	}
	c2, err := sctp.DialSCTP("sctp", nil, ra)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if code, err := capabilities(sctpConn{c2}, "scscf2.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA from the new node %d, %v", code, err)
	}
	if !watchdogAnswered(sctpConn{c}) {
		t.Fatal("the old node's association ended when its listener closed")
	}
}

// TestSCTPAssociationsEndingAtOnce: associations that end as soon as they
// are set up, with a SHUTDOWN (a port probe) or an ABORT (a restarting
// peer), neither crash the node that accepted them nor the node that
// dialled them, and need no panic to be contained. Afterwards the
// listener still admits a peer.
func TestSCTPAssociationsEndingAtOnce(t *testing.T) {
	before := safe.Panics()
	n := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	n.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	ra := listenSCTPOrSkip(t, n)
	defer closeWithin(t, n, 3*time.Second)
	for i := 0; i < 300; i++ {
		c, err := sctp.DialSCTP("sctp", nil, ra)
		if err != nil {
			continue
		}
		if i%2 == 0 {
			_ = c.Close()
		} else {
			abortSCTP(c)
		}
	}

	// The dialling side: a peer that aborts every association at once.
	ln, err := listenSCTP("127.0.0.1:0")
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
			abortSCTP(c.(sctpConn).SCTPConn)
		}
	}()
	dialler := NewNode(Config{OriginHost: "pcscf.test", OriginRealm: "test", Logger: quietLog(),
		Peers: []PeerConfig{{Host: "pcrf.test", Realm: "test", Address: ln.Addr().String(), Transport: "sctp", Connect: true}}})
	dialler.Advertise(AppSpec{ID: AppRx, Vendor: Vendor3GPP})
	dialler.Start()
	time.Sleep(3500 * time.Millisecond) // three attempts: at once, after 1 s and after 2 s more
	closeWithin(t, dialler, 2*time.Second)

	c, err := sctp.DialSCTP("sctp", nil, ra)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if code, err := capabilities(sctpConn{c}, "scscf.test"); err != nil || code != ResultSuccess {
		t.Fatalf("after the associations ended: CEA %d, %v", code, err)
	}
	if panics := safe.Panics() - before; panics != 0 {
		t.Fatalf("%d panics contained", panics)
	}
}

// TestSCTPStalledPeer: an SCTP peer that stops reading while its kernel
// keeps the association up (the kernel answers heartbeats) does not hold
// the node's callers: each gives up by its deadline, the write that is
// stuck fails at WriteTimeout, and the connection is closed.
func TestSCTPStalledPeer(t *testing.T) {
	ln, err := listenSCTP("127.0.0.1:0")
	if err != nil {
		t.Skipf("no SCTP: %v", err)
	}
	defer ln.Close()
	_ = ln.(*sctpListener).rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
	})
	hang := make(chan struct{})
	defer close(hang)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		raw, err := ReadMessage(c)
		if err != nil {
			return
		}
		cer, _ := Decode(raw)
		cea := cer.Answer()
		cea.Result(ResultSuccess).Add(OriginHost.Str("hss.test"), OriginRealm.Str("test"),
			VendorSpecificApplicationID.Group(VendorID.U32(Vendor3GPP), AuthApplicationID.U32(AppCx)))
		_, _ = c.Write(cea.Encode())
		<-hang // the application hangs; the kernel keeps the association
	}()
	var closed atomic.Bool
	n := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", Logger: quietLog(), WriteTimeout: time.Second,
		Peers:  []PeerConfig{{Host: "hss.test", Realm: "test", Address: ln.Addr().String(), Transport: "sctp", Connect: true}},
		Routes: []Route{{Realm: "test", Peers: []string{"hss.test"}}}})
	n.SetHooks(Hooks{OnPeerState: func(p *Peer) {
		if p.State() == StateClosed && p.Host() == "hss.test" {
			closed.Store(true)
		}
	}})
	n.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	n.Start()
	defer closeWithin(t, n, 3*time.Second)
	waitOpen(t, n, 1)

	var returned atomic.Int32
	big := make([]byte, 64<<10)
	const calls = 40
	for range calls {
		go func() {
			defer returned.Add(1)
			m := NewRequest(CmdMultimediaAuth, AppCx)
			m.Add(SessionID.Str(n.NewSessionID()), DestinationRealm.Str("test"), CxUserData.Raw(big))
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, _ = n.Send(ctx, m)
		}()
	}
	time.Sleep(2500 * time.Millisecond)
	if got := returned.Load(); got != calls {
		t.Errorf("after 2.5 s, %d of %d requests (500 ms budget each) have returned", got, calls)
	}
	if !closed.Load() {
		t.Error("the connection to the stalled peer was not closed")
	}
}
