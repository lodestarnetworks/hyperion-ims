package turn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func streamServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.Listen, cfg.Relay, cfg.Realm, cfg.Secret = "127.0.0.1:0", netip.MustParseAddr("127.0.0.1"), "test", "s3cret"
	cfg.PortMin, cfg.PortMax = 29800, 29899
	s := serve(t, cfg)
	t.Cleanup(s.Close)
	return s
}

// serve starts a server on any port. The kernel picks one that is free for UDP,
// and another program can have the same one for TCP: it takes the next then.
func serve(t *testing.T, cfg Config) *Server {
	t.Helper()
	for range 20 {
		s, err := New(cfg)
		if err == nil {
			return s
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	t.Fatal("no port that is free for both")
	return nil
}

// closed reports whether the server closes a connection within d.
func closed(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 64))
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return err != nil
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func stunHeader(length int, cookie uint32) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, msgType(mBinding, cRequest))
	binary.BigEndian.PutUint16(h[2:], uint16(length))
	binary.BigEndian.PutUint32(h[4:], cookie)
	_, _ = rand.Read(h[8:])
	return h
}

// A stranger holds a few TCP connections, briefly, with little memory: no
// more than MaxPendingPerSource from one address, none past the deadline,
// and none that announce something other than a short STUN message.
func TestTURNStreamLimits(t *testing.T) {
	defer func(d time.Duration) { connectDeadline = d }(connectDeadline)
	connectDeadline = 300 * time.Millisecond
	s := streamServer(t, Config{MaxPendingPerSource: 4})
	addr := s.Addr().String()

	t.Run("per source", func(t *testing.T) {
		var held []net.Conn
		for range 4 {
			held = append(held, dial(t, addr))
		}
		time.Sleep(50 * time.Millisecond)
		if extra := dial(t, addr); !closed(extra, 150*time.Millisecond) {
			t.Fatal("a fifth idle connection from one address was kept")
		}
		if s.Refused.Load() == 0 {
			t.Fatal("the refusal was not counted")
		}
		// The held ones time out, and the address may connect again.
		for _, c := range held {
			if !closed(c, time.Second) {
				t.Fatal("an idle connection outlived the deadline")
			}
		}
		time.Sleep(50 * time.Millisecond)
		c := dial(t, addr)
		id := txid()
		if _, err := c.Write(newMessage(mBinding, cRequest, id).finish(nil)); err != nil {
			t.Fatal(err)
		}
		tc := &tclient{t: t, tcp: c}
		if m, err := parse(tc.read()); err != nil || m.txid != id || m.class != cSuccess {
			t.Fatalf("binding over TCP after the others ended: %v", err)
		}
	})
	t.Run("long message", func(t *testing.T) {
		c := dial(t, addr)
		if _, err := c.Write(stunHeader(65516, magic)); err != nil {
			t.Fatal(err)
		}
		if !closed(c, 150*time.Millisecond) {
			t.Fatal("a 64 KiB message was awaited before authentication")
		}
	})
	t.Run("not STUN", func(t *testing.T) {
		c := dial(t, addr)
		if _, err := c.Write(stunHeader(8, 0x12345678)); err != nil {
			t.Fatal(err)
		}
		if !closed(c, 150*time.Millisecond) {
			t.Fatal("a header without the magic cookie was awaited")
		}
	})
	t.Run("channel without allocation", func(t *testing.T) {
		c := dial(t, addr)
		if _, err := c.Write([]byte{0x40, 0x00, 0x10, 0x00}); err != nil {
			t.Fatal(err)
		}
		if !closed(c, 150*time.Millisecond) {
			t.Fatal("ChannelData was awaited on a connection without an allocation")
		}
	})
	t.Run("allocation", func(t *testing.T) {
		// A connection with an allocation is no longer a stranger's.
		user, pass := RESTCredentials("s3cret", "alice", time.Hour)
		c := dial(t, addr)
		tc := &tclient{t: t, tcp: c, user: user, pass: pass}
		if m := tc.request(mAllocate, func(b *builder) { b.add(aRequestedTransport, []byte{17, 0, 0, 0}) }); m.class != cSuccess {
			t.Fatalf("allocate: %d", code(m))
		}
		if closed(c, 2*connectDeadline) {
			t.Fatal("a connection with an allocation was closed while idle")
		}
		// Its allocation ended, it ends.
		if m := tc.request(mRefresh, func(b *builder) { b.u32(aLifetime, 0) }); m.class != cSuccess {
			t.Fatalf("refresh: %d", code(m))
		}
		if !closed(c, time.Second) {
			t.Fatal("the connection outlived its allocation")
		}
	})
}

// The TLS handshake has the same deadline as the first message.
func TestTURNTLSHandshakeDeadline(t *testing.T) {
	defer func(d time.Duration) { connectDeadline = d }(connectDeadline)
	connectDeadline = 300 * time.Millisecond
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := streamServer(t, Config{TLSListen: "127.0.0.1:0", TLS: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}})
	c := dial(t, s.TLSAddr())
	if closed(c, 100*time.Millisecond) {
		t.Fatal("closed at once")
	}
	if !closed(c, time.Second) {
		t.Fatal("a silent TLS client was waited for past the deadline")
	}
}

// TURN clients reach the media relay's ports, not this node's other
// services, denied networks or addresses that are not on the internet.
func TestTURNPeers(t *testing.T) {
	s := &Server{cfg: Config{
		Relay:        netip.MustParseAddr("192.0.2.10"),
		Advertise:    netip.MustParseAddr("203.0.113.10"),
		Own:          []netip.Addr{netip.MustParseAddr("198.51.100.20")},
		AllowedPeers: []netip.Prefix{netip.MustParsePrefix("10.5.0.0/16")},
		DeniedPeers:  []netip.Prefix{netip.MustParsePrefix("10.5.1.0/24"), netip.MustParsePrefix("198.51.100.64/26")},
		PeerRanges: []PeerRange{
			{Prefix: netip.MustParsePrefix("10.0.0.7/32"), Min: 30000, Max: 39999},
			{Prefix: netip.MustParsePrefix("203.0.113.10/32"), Min: 30000, Max: 39999},
			{Prefix: netip.MustParsePrefix("127.0.0.1/32"), Min: 30000, Max: 39999},
		},
	}}
	s.ownCfg = ownAddrs(s.cfg)
	for _, c := range []struct {
		peer string
		ok   bool
	}{
		{"8.8.8.8:3478", true},
		{"[2001:4860:4860::8888]:3478", true},
		{"8.8.8.8:0", false},
		// The media relay's ports, on its private, public and loopback addresses.
		{"10.0.0.7:30000", true},
		{"10.0.0.7:39999", true},
		{"10.0.0.7:5060", false},
		{"203.0.113.10:31000", true},
		{"203.0.113.10:5060", false},
		{"127.0.0.1:30001", true},
		{"[::ffff:127.0.0.1]:30001", true},
		{"127.0.0.1:5060", false},
		{"127.0.0.2:30001", false},
		{"[::1]:5060", false},
		// This node's other addresses: the TURN relay's, its listeners'.
		{"192.0.2.10:49200", false},
		{"198.51.100.20:5060", false},
		// Allowed and denied networks.
		{"10.5.9.9:5060", true},
		{"10.5.1.9:5060", false},
		{"198.51.100.70:161", false},
		{"10.1.2.3:5000", false},
		{"172.16.0.1:53", false},
		{"100.64.1.1:53", false},
		{"[fd00::1]:53", false},
		{"[fe80::1%eth0]:53", false},
		{"169.254.169.254:80", false},
		// Special IPv4 ranges.
		{"0.1.2.3:53", false},
		{"192.0.0.8:53", false},
		{"198.18.0.1:53", false},
		{"240.0.0.1:53", false},
		{"255.255.255.255:53", false},
		{"224.0.0.251:5353", false},
		// IPv6 addresses that reach IPv4 ones.
		{"[64:ff9b::a00:1]:53", false},
		{"[64:ff9b::808:808]:53", true},
		{"[64:ff9b:1::a00:1]:53", false},
		{"[2002:a00:1::1]:53", false},
		{"[2002:808:808::1]:53", true},
		{"[2001:0:808:808:0:0:f5ff:fffe]:53", false}, // Teredo client 10.0.0.1
		{"[::a00:1]:53", false},
		{"[::ffff:0:a00:1]:53", false},
		{"[::ffff:10.0.0.1]:53", false},
		{"[2002:7f00:1::1]:30001", false}, // 6to4 of loopback
		{"[64:ff9b::7f00:1]:30001", false},
		{"[64:ff9b::c000:20a]:31000", false}, // NAT64 of the TURN relay
	} {
		ap, err := netip.ParseAddrPort(c.peer)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.peerAllowed(ap); got != c.ok {
			t.Errorf("peer %s allowed %v, want %v", c.peer, got, c.ok)
		}
		if c.ok && !s.permissionAllowed(ap.Addr()) {
			t.Errorf("no permission for %s", c.peer)
		}
	}
	if s.permissionAllowed(netip.MustParseAddr("198.51.100.20")) || s.permissionAllowed(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("a permission that leads nowhere was allowed")
	}
}

// Over the wire: channels and Send indications reach the media relay's
// ports on this node, and nothing else of the node's.
func TestTURNRefusesNodeServices(t *testing.T) {
	media, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	service, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	mp := media.LocalAddr().(*net.UDPAddr).AddrPort()
	sp := service.LocalAddr().(*net.UDPAddr).AddrPort()
	s := streamServer(t, Config{PeerRanges: []PeerRange{{Prefix: netip.MustParsePrefix("127.0.0.1/32"), Min: int(mp.Port()), Max: int(mp.Port())}}})
	user, pass := RESTCredentials("s3cret", "bob", time.Hour)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &tclient{t: t, udp: conn, server: s.Addr(), user: user, pass: pass}
	if m := c.request(mAllocate, func(b *builder) { b.add(aRequestedTransport, []byte{17, 0, 0, 0}) }); m.class != cSuccess {
		t.Fatalf("allocate: %d", code(m))
	}
	if m := c.request(mCreatePermission, func(b *builder) { b.xorAddr(aXorPeerAddress, sp) }); m.class != cSuccess {
		t.Fatalf("permission for the node's address: %d", code(m))
	}
	if m := c.request(mChannelBind, func(b *builder) {
		b.add(aChannelNumber, []byte{0x40, 0x02, 0, 0}).xorAddr(aXorPeerAddress, sp)
	}); code(m) != 403 {
		t.Fatalf("a channel to the node's service: %d", code(m))
	}
	c.write(newMessage(mSend, cIndication, txid()).xorAddr(aXorPeerAddress, sp).add(aData, []byte("OPTIONS sip:x SIP/2.0\r\n")).finish(nil))
	c.write(newMessage(mSend, cIndication, txid()).xorAddr(aXorPeerAddress, mp).add(aData, []byte("media")).finish(nil))
	buf := make([]byte, 1500)
	_ = media.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := media.ReadFromUDPAddrPort(buf); err != nil || string(buf[:n]) != "media" {
		t.Fatalf("media port got %q: %v", buf[:n], err)
	}
	_ = service.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := service.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("the node's service got %q through TURN", buf[:n])
	}
}
