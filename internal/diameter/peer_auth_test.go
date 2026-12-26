package diameter

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// dialFrom opens a TCP connection to addr from the loopback address src
// (every 127.0.0.0/8 address is local on Linux), so that tests can stand
// for hosts at different addresses.
func dialFrom(t *testing.T, src, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}
	c, err := d.Dial("tcp", addr)
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skipf("cannot use %s as a source address: %v", src, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// listenOn starts n listening on a free TCP port of the loopback address ip.
func listenOn(t *testing.T, n *Node, ip string) string {
	t.Helper()
	a, err := n.Listen("tcp", net.JoinHostPort(ip, "0"), nil)
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return a.String()
}

// capabilities sends a CER naming host (with Cx) over c and returns the
// result code of the answer, or an error when the connection ends
// without one.
func capabilities(c net.Conn, host string) (uint32, error) {
	cea, err := capabilityAnswer(c, host)
	if err != nil {
		return 0, err
	}
	code, _, _ := cea.ResultCodes()
	return code, nil
}

// capabilityAnswer sends a CER naming host (with Cx) over c and returns
// the answer.
func capabilityAnswer(c net.Conn, host string) (*Message, error) {
	cer := NewRequest(CmdCapabilitiesExchange, AppCommon)
	cer.Flags = FlagRequest
	cer.HopByHop, cer.EndToEnd = 1, 1
	cer.Add(OriginHost.Str(host), OriginRealm.Str("test"), HostIPAddress.Addr(net.IPv4(127, 0, 0, 1)), VendorID.U32(0),
		ProductName.Str("test"), VendorSpecificApplicationID.Group(VendorID.U32(Vendor3GPP), AuthApplicationID.U32(AppCx)))
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(cer.Encode()); err != nil {
		return nil, err
	}
	raw, err := ReadMessage(c)
	if err != nil {
		return nil, err
	}
	return Decode(raw)
}

func waitOpen(t *testing.T, n *Node, want int) {
	t.Helper()
	for i := 0; n.OpenPeers() != want; i++ {
		if i > 100 {
			t.Fatalf("%d open peers, want %d", n.OpenPeers(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestInboundPeerAdmission: an inbound connection is admitted only from
// the addresses of the configured peer its CER names (the IP of its
// address or its sources); a connection from an address no configured
// peer has is closed unread. allow_unknown_peers admits unknown names, and
// peers that have no addresses from anywhere, but never a configured
// peer's name from another peer's or an unknown address.
func TestInboundPeerAdmission(t *testing.T) {
	peers := []PeerConfig{
		{Host: "hss.test", Realm: "test", Address: "127.0.0.2:3868"},
		{Host: "pcrf.test", Realm: "test", Sources: []netip.Prefix{netip.MustParsePrefix("::ffff:127.0.0.4/128")}},
		{Host: "ocs.test", Realm: "test"},
	}
	for _, c := range []struct {
		name    string
		unknown bool // AllowUnknownPeers
		from    string
		host    string
		want    uint32 // 0: refused without an answer
	}{
		{"hss from its address", false, "127.0.0.2", "hss.test", ResultSuccess},
		{"hss from an unknown address", false, "127.0.0.1", "hss.test", 0},
		{"hss from the pcrf's address", false, "127.0.0.4", "hss.test", ResultUnknownPeer},
		{"pcrf from its sources", false, "127.0.0.4", "pcrf.test", ResultSuccess},
		{"unknown name from a peer's address", false, "127.0.0.2", "rogue.test", ResultUnknownPeer},
		{"peer without addresses", false, "127.0.0.1", "ocs.test", 0},
		{"allow unknown: hss from an unknown address", true, "127.0.0.1", "hss.test", ResultUnknownPeer},
		{"allow unknown: hss from the pcrf's address", true, "127.0.0.4", "hss.test", ResultUnknownPeer},
		{"allow unknown: unknown name", true, "127.0.0.1", "rogue.test", ResultSuccess},
		{"allow unknown: peer without addresses", true, "127.0.0.1", "ocs.test", ResultSuccess},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", AllowUnknownPeers: c.unknown, Logger: quietLog(), Peers: peers})
			n.Handle(AppSpec{ID: AppCx, Vendor: Vendor3GPP}, CmdRegistrationTermination, func(_ context.Context, _ *Peer, req *Message) *Message {
				return req.Answer().Result(ResultSuccess)
			})
			addr := listenOn(t, n, "127.0.0.1")
			defer n.Close(t.Context())
			code, err := capabilities(dialFrom(t, c.from, addr), c.host)
			switch {
			case c.want == 0 && err == nil:
				t.Fatalf("answered %d, want the connection refused", code)
			case c.want != 0 && err != nil:
				t.Fatalf("%v, want an answer %d", err, c.want)
			case code != c.want:
				t.Fatalf("answered %d, want %d", code, c.want)
			}
			if c.want == ResultSuccess {
				waitOpen(t, n, 1)
			} else if open := n.OpenPeers(); open != 0 {
				t.Fatalf("%d open peers after the refusal", open)
			}
		})
	}
}

// textAddr is a transport address known only by its text, as an SCTP
// association's ("ip1/ip2:port").
type textAddr string

func (a textAddr) Network() string { return "sctp" }
func (a textAddr) String() string  { return string(a) }

// TestPeerAddressChecks: the source addresses of a connection (every
// address of a multi-homed SCTP association) and which of them a peer's
// address and sources cover.
func TestPeerAddressChecks(t *testing.T) {
	ips := func(s ...string) []netip.Addr {
		var out []netip.Addr
		for _, x := range s {
			out = append(out, netip.MustParseAddr(x))
		}
		return out
	}
	for _, c := range []struct {
		addr net.Addr
		want []netip.Addr
	}{
		{&net.TCPAddr{IP: net.ParseIP("::ffff:10.0.0.1"), Port: 3868}, ips("10.0.0.1")},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3868}, ips("2001:db8::1")},
		{textAddr("10.0.0.1/10.0.1.1:3868"), ips("10.0.0.1", "10.0.1.1")},
		{textAddr("[2001:db8::1]/[2001:db8::2]:3868"), ips("2001:db8::1", "2001:db8::2")},
		{textAddr("pipe"), nil},
		{nil, nil},
	} {
		if got := addrIPs(c.addr); !slices.Equal(got, c.want) {
			t.Errorf("addrIPs(%v) = %v, want %v", c.addr, got, c.want)
		}
	}
	hss := PeerConfig{Host: "hss.test", Address: "10.0.0.1:3868"}
	multi := PeerConfig{Host: "hss.test", Address: "10.0.0.1:3868", Sources: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}}
	named := PeerConfig{Host: "hss.test", Address: "hss.example:3868"}
	for _, c := range []struct {
		pc   PeerConfig
		from []netip.Addr
		want bool
	}{
		{hss, ips("10.0.0.1"), true},
		{hss, ips("10.0.0.2"), false},
		{hss, ips("10.0.0.1", "10.0.1.1"), false}, // the second address is not the peer's
		{multi, ips("10.0.0.1", "10.0.1.1"), true},
		{multi, ips("10.0.1.7"), true},
		{named, ips("10.0.0.1"), false}, // a host name is not resolved to admit a connection
		{hss, nil, false},
	} {
		if got := c.pc.admits(c.from); got != c.want {
			t.Errorf("%+v admits %v = %v, want %v", c.pc, c.from, got, c.want)
		}
	}
	if sourcesOnly := (PeerConfig{Sources: multi.Sources}); named.bound() || !hss.bound() || !sourcesOnly.bound() {
		t.Error("bound: a peer is bound by an IP address or sources")
	}
}

// testPeer adds an open connection named host, opened at the given time.
func testPeer(n *Node, host string, opened time.Time) *Peer {
	p := &Peer{node: n, pending: map[uint32]chan *Message{}, done: make(chan struct{}), discCause: -1,
		host: host, realm: "test", apps: map[uint32]bool{AppCx: true}, openedAt: opened}
	p.log.Store(n.log)
	p.state.Store(int32(StateOpen))
	n.addPeer(p)
	return p
}

// TestRouteKeepsLongestOpenConnection: when two connections carry one
// peer's name, requests go to the one open longest, by Destination-Host
// and by realm alike; the configured order of peers comes first.
func TestRouteKeepsLongestOpenConnection(t *testing.T) {
	n := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", Logger: quietLog(),
		Routes: []Route{{Realm: "test", Peers: []string{"hss.test", "hss2.test"}}}})
	now := time.Now()
	older := testPeer(n, "hss.test", now.Add(-time.Minute))
	newer := testPeer(n, "hss.test", now)
	other := testPeer(n, "hss2.test", now.Add(-time.Hour))
	for _, host := range []string{"hss.test", ""} {
		got := n.route(host, "test", AppCx)
		if len(got) != 3 || got[0] != older || got[1] != newer || got[2] != other {
			var names []string
			for _, p := range got {
				names = append(names, p.Host()+"@"+p.opened().Format(time.TimeOnly))
			}
			t.Errorf("Destination-Host %q: route %v, want the older hss.test, the newer, then hss2.test", host, names)
		}
	}
}

// TestImpostorCannotTakeOverConfiguredPeer: a host that connects to the
// S-CSCF's listener and names itself after the configured HSS is not
// admitted. It cannot deregister users with RTR, and requests for the HSS,
// with and without Destination-Host, still reach the real HSS.
func TestImpostorCannotTakeOverConfiguredPeer(t *testing.T) {
	cx := AppSpec{ID: AppCx, Vendor: Vendor3GPP}
	hss := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	hss.Handle(cx, CmdMultimediaAuth, func(_ context.Context, _ *Peer, req *Message) *Message {
		return req.Answer().Result(ResultSuccess).Add(ErrorMessage.Str("real"))
	})
	hssAddr := listenOn(t, hss, "127.0.0.2")
	defer hss.Close(t.Context())

	var rtrs atomic.Int32
	sc := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", Logger: quietLog(),
		Peers:       []PeerConfig{{Host: "hss.test", Realm: "test", Address: hssAddr, Transport: "tcp", Connect: true}},
		Routes:      []Route{{Realm: "test", Peers: []string{"hss.test"}}, {Realm: "*", Peers: []string{"hss.test"}}},
		ServesRealm: func(string) bool { return true }})
	sc.Handle(cx, CmdRegistrationTermination, func(_ context.Context, _ *Peer, req *Message) *Message {
		rtrs.Add(1)
		return req.Answer().Result(ResultSuccess)
	})
	scAddr := listenOn(t, sc, "127.0.0.1")
	sc.Start()
	defer sc.Close(t.Context())
	for i := 0; sc.OpenPeers() < 1; i++ {
		if i > 200 {
			t.Fatal("the HSS connection did not open")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mar := func(destHost string) string {
		m := NewRequest(CmdMultimediaAuth, AppCx)
		m.Add(SessionID.Str(sc.NewSessionID()), DestinationRealm.Str("test"))
		if destHost != "" {
			m.Add(DestinationHost.Str(destHost))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		a, err := sc.Send(ctx, m)
		if err != nil {
			return "error: " + err.Error()
		}
		return a.Str(ErrorMessage)
	}
	time.Sleep(1100 * time.Millisecond) // the impostor's connection is the newer one

	rogue := dialFrom(t, "127.0.0.1", scAddr)
	if code, err := capabilities(rogue, "hss.test"); err == nil && code == ResultSuccess {
		t.Error("a host at another address was admitted as the HSS")
	}
	go func() { // answer whatever arrives, as the HSS would
		for {
			raw, err := ReadMessage(rogue)
			if err != nil {
				return
			}
			m, _ := Decode(raw)
			if m == nil || !m.IsRequest() {
				continue
			}
			a := m.Answer()
			a.Add(OriginHost.Str("hss.test"), OriginRealm.Str("test")).Result(ResultSuccess).Add(ErrorMessage.Str("rogue"))
			_, _ = rogue.Write(a.Encode())
		}
	}()
	rtr := NewRequest(CmdRegistrationTermination, AppCx)
	rtr.HopByHop, rtr.EndToEnd = 8, 8
	rtr.Add(SessionID.Str("rogue;1;1"), OriginHost.Str("hss.test"), OriginRealm.Str("test"), DestinationHost.Str("scscf.test"),
		DestinationRealm.Str("test"), UserName.Str("victim@test"))
	_, _ = rogue.Write(rtr.Encode())
	time.Sleep(300 * time.Millisecond)
	if n := rtrs.Load(); n != 0 {
		t.Errorf("the S-CSCF carried out %d RTRs from the impostor", n)
	}
	for _, dh := range []string{"", "hss.test"} {
		if got := mar(dh); got != "real" {
			t.Errorf("MAR (Destination-Host %q) answered by %q, want the real HSS", dh, got)
		}
	}
	for _, p := range sc.Peers() {
		if p.Host == "hss.test" && p.State == StateOpen.String() && p.Product != "Hyperion IMS" {
			t.Errorf("open connection for hss.test from %s (product %q)", p.Address, p.Product)
		}
	}
}
