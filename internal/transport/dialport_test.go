package transport

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestDialFromListenerPort: a stream listener that dials from its own
// port (a P-CSCF's protected client port, TS 33.203; or its SIP port,
// when the firewall in front of the handsets only lets traffic to that
// port back in) reaches a peer from that port while it keeps listening
// on it.
func TestDialFromListenerPort(t *testing.T) {
	peer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	from := make(chan string, 1)
	go func() {
		c, err := peer.Accept()
		if err != nil {
			return
		}
		from <- c.RemoteAddr().String()
		time.Sleep(200 * time.Millisecond)
		c.Close()
	}()

	m := NewManager(nil)
	defer m.Close()
	l, err := m.Listen(ListenerConfig{Name: "p-tcp", Proto: "TCP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), DialFromPort: true},
		func(*sip.Message) {})
	if err != nil {
		t.Fatal(err)
	}
	msg := &sip.Message{Method: sip.MethodOptions, RequestURI: "sip:peer@127.0.0.1"}
	msg.Headers = []sip.Header{{Name: sip.HdrVia, Value: "SIP/2.0/TCP 127.0.0.1;branch=z9hG4bKtest"}, {Name: sip.HdrFrom, Value: "<sip:a@test>;tag=1"},
		{Name: sip.HdrTo, Value: "<sip:b@test>"}, {Name: sip.HdrCallID, Value: "dialport@test"}, {Name: sip.HdrCSeq, Value: "1 OPTIONS"}}
	dst := Target{Proto: "TCP", Addr: netip.MustParseAddrPort(peer.Addr().String())}
	if _, err := m.Send(l, msg, dst); err != nil {
		t.Fatalf("dialling from the listener's port: %v", err)
	}
	select {
	case got := <-from:
		if got != l.Cfg.Addr.String() {
			t.Fatalf("the connection came from %s, not the listener's %s", got, l.Cfg.Addr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no connection reached the peer")
	}
	// And the listener still takes connections on that port.
	c, err := net.DialTimeout("tcp", l.Cfg.Addr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("the listener stopped accepting: %v", err)
	}
	c.Close()
}
