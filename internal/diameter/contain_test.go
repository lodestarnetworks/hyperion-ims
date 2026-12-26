package diameter

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// goneConn is one end of a connection whose transport has gone away: an
// SCTP association that was shut down or aborted before it was served
// reports no addresses, so RemoteAddr and LocalAddr are nil.
type goneConn struct {
	net.Conn
	remote, local net.Addr
	closed        atomic.Bool
}

func (c *goneConn) RemoteAddr() net.Addr { return c.remote }
func (c *goneConn) LocalAddr() net.Addr  { return c.local }
func (c *goneConn) Close() error         { c.closed.Store(true); return c.Conn.Close() }

// TestConnectionGoneBeforeServed: a connection whose transport is gone by
// the time it is served (an SCTP association that closed before it was
// accepted, or right after it was dialled) is closed and dropped, as the
// listener's and as the dialling side, without a panic.
func TestConnectionGoneBeforeServed(t *testing.T) {
	before := safe.Panics()
	n := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	defer n.Close(t.Context())
	for _, initiator := range []bool{false, true} {
		a, b := net.Pipe()
		defer b.Close()
		c := &goneConn{Conn: a}
		var pc *PeerConfig
		if initiator {
			pc = &PeerConfig{Host: "hss.test", Address: "127.0.0.2:3868", Transport: "sctp", Connect: true}
		}
		if p := n.serveConn(c, "sctp", pc, initiator); p != nil {
			t.Errorf("initiator %v: a connection without a transport was served", initiator)
		}
		if !c.closed.Load() {
			t.Errorf("initiator %v: a connection without a transport was left open", initiator)
		}
	}
	if peers, panics := len(n.Peers()), safe.Panics()-before; peers != 0 || panics != 0 {
		t.Fatalf("%d peers, %d panics", peers, panics)
	}
}

// TestCapabilitiesWithoutLocalAddress: when the transport no longer
// reports this end's address (a closing SCTP association), the answer to
// a CER still goes out, with the loopback address as Host-IP-Address.
func TestCapabilitiesWithoutLocalAddress(t *testing.T) {
	before := safe.Panics()
	n := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	n.Handle(AppSpec{ID: AppCx, Vendor: Vendor3GPP}, CmdMultimediaAuth, func(_ context.Context, _ *Peer, req *Message) *Message {
		return req.Answer().Result(ResultSuccess)
	})
	defer n.Close(t.Context())
	a, b := net.Pipe()
	defer b.Close()
	go n.serveConn(&goneConn{Conn: a, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 3868}}, "sctp", nil, false)
	cea, err := capabilityAnswer(b, "scscf.test")
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := cea.ResultCodes(); code != ResultSuccess || !net.IPv4(127, 0, 0, 1).Equal(cea.Find(HostIPAddress).Address()) {
		t.Fatalf("CEA result %d, Host-IP-Address %v", code, cea.Find(HostIPAddress).Address())
	}
	if panics := safe.Panics() - before; panics != 0 {
		t.Fatalf("%d panics", panics)
	}
}

// TestPanicEndsOnlyItsConnection: a panic in a handler is answered with
// DIAMETER_UNABLE_TO_COMPLY; a panic while reading a message (here in an
// observer) closes that connection. Both are logged and counted, and the
// node goes on serving.
func TestPanicEndsOnlyItsConnection(t *testing.T) {
	before := safe.Panics()
	n := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	n.Handle(AppSpec{ID: AppCx, Vendor: Vendor3GPP}, CmdMultimediaAuth, func(context.Context, *Peer, *Message) *Message {
		panic("handler")
	})
	n.SetHooks(Hooks{OnMessage: func(inbound bool, _ *Peer, m *Message) {
		if inbound && m.Code == CmdDeviceWatchdog {
			panic("observer")
		}
	}})
	addr := listenOn(t, n, "127.0.0.1")
	defer n.Close(t.Context())

	c := dialFrom(t, "127.0.0.1", addr)
	if code, err := capabilities(c, "scscf.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA %d, %v", code, err)
	}
	mar := NewRequest(CmdMultimediaAuth, AppCx)
	mar.HopByHop, mar.EndToEnd = 2, 2
	mar.Add(SessionID.Str("scscf.test;1;1"), OriginHost.Str("scscf.test"), OriginRealm.Str("test"), DestinationRealm.Str("test"))
	if _, err := c.Write(mar.Encode()); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadMessage(c)
	if err != nil {
		t.Fatal(err)
	}
	if ans, _ := Decode(raw); ans == nil || ans.U32(ResultCode) != ResultUnableToComply {
		t.Fatalf("answer to a request whose handler panicked: %v", ans)
	}
	dwr := NewRequest(CmdDeviceWatchdog, AppCommon)
	dwr.Flags = FlagRequest
	dwr.HopByHop, dwr.EndToEnd = 3, 3
	dwr.Add(OriginHost.Str("scscf.test"), OriginRealm.Str("test"))
	if _, err := c.Write(dwr.Encode()); err != nil {
		t.Fatal(err)
	}
	if raw, err := ReadMessage(c); err == nil {
		t.Fatalf("the connection stayed open after a panic while reading (got %d bytes)", len(raw))
	}
	if panics := safe.Panics() - before; panics != 2 {
		t.Errorf("%d panics counted, want 2", panics)
	}
	if code, err := capabilities(dialFrom(t, "127.0.0.1", addr), "scscf2.test"); err != nil || code != ResultSuccess {
		t.Fatalf("after the panics: CEA %d, %v", code, err)
	}
	waitOpen(t, n, 1)
}
