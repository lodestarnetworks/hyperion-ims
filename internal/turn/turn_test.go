package turn

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// tclient is a minimal TURN client over UDP or TCP.
type tclient struct {
	t      *testing.T
	udp    *net.UDPConn
	tcp    net.Conn
	server netip.AddrPort
	user   string
	pass   string
	realm  string
	nonce  string
}

func txid() [12]byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return id
}

func (c *tclient) write(b []byte) {
	if c.tcp != nil {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		if _, err := c.tcp.Write(b); err != nil {
			c.t.Fatal(err)
		}
		return
	}
	if _, err := c.udp.WriteToUDPAddrPort(b, c.server); err != nil {
		c.t.Fatal(err)
	}
}

func (c *tclient) read() []byte {
	c.t.Helper()
	if c.tcp != nil {
		_ = c.tcp.SetReadDeadline(time.Now().Add(2 * time.Second))
		h := make([]byte, 4)
		if _, err := io.ReadFull(c.tcp, h); err != nil {
			c.t.Fatal(err)
		}
		n := int(binary.BigEndian.Uint16(h[2:]))
		if h[0] < 0x40 {
			n += 16
		} else if n%4 != 0 {
			n += 4 - n%4
		}
		b := make([]byte, 4+n)
		copy(b, h)
		if _, err := io.ReadFull(c.tcp, b[4:]); err != nil {
			c.t.Fatal(err)
		}
		return b
	}
	buf := make([]byte, 2048)
	_ = c.udp.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := c.udp.ReadFromUDPAddrPort(buf)
	if err != nil {
		c.t.Fatal(err)
	}
	return buf[:n]
}

// request sends an authenticated request (learning realm and nonce from
// a 401 first) and returns the answer.
func (c *tclient) request(method int, add func(b *builder)) *message {
	c.t.Helper()
	for tries := 0; tries < 3; tries++ {
		id := txid()
		b := newMessage(method, cRequest, id)
		if add != nil {
			add(b)
		}
		var key []byte
		if c.nonce != "" {
			b.add(aUsername, []byte(c.user)).add(aRealm, []byte(c.realm)).add(aNonce, []byte(c.nonce))
			key = longTermKey(c.user, c.realm, c.pass)
		}
		c.write(b.finish(key))
		var m *message
		for {
			r, err := parse(c.read())
			if err != nil {
				c.t.Fatal(err)
			}
			if r.txid == id {
				m = r
				break
			}
		}
		if m.class == cError {
			ec, _ := m.get(aErrorCode)
			code := int(ec[2])*100 + int(ec[3])
			if code == 401 || code == 438 {
				if r, ok := m.get(aRealm); ok {
					c.realm = string(r)
				}
				n, _ := m.get(aNonce)
				if code == 401 && c.nonce != "" && string(n) != "" && tries > 0 {
					return m
				}
				c.nonce = string(n)
				continue
			}
		}
		if m.class == cSuccess && key != nil && !m.check(key) {
			c.t.Fatal("the server's answer fails MESSAGE-INTEGRITY")
		}
		return m
	}
	c.t.Fatal("no answer after the challenge")
	return nil
}

func code(m *message) int {
	ec, ok := m.get(aErrorCode)
	if !ok {
		return 0
	}
	return int(ec[2])*100 + int(ec[3])
}

func exercise(t *testing.T, s *Server, c *tclient) {
	// Allocate.
	m := c.request(mAllocate, func(b *builder) { b.add(aRequestedTransport, []byte{17, 0, 0, 0}) })
	if m.class != cSuccess {
		t.Fatalf("allocate: %d", code(m))
	}
	rv, _ := m.get(aXorRelayedAddress)
	relayed, ok := parseXorAddress(rv, m.txid[:])
	if !ok || relayed.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("relayed %v", relayed)
	}
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	pa := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	// No permission yet: nothing gets through.
	ind := newMessage(mSend, cIndication, txid()).xorAddr(aXorPeerAddress, pa).add(aData, []byte("early")).finish(nil)
	c.write(ind)
	_ = peer.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 1500)
	if _, _, err := peer.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatal("data reached a peer without a permission")
	}
	// A private address outside the allowed ones is refused.
	if m := c.request(mCreatePermission, func(b *builder) { b.xorAddr(aXorPeerAddress, netip.MustParseAddrPort("10.1.2.3:5000")) }); code(m) != 403 {
		t.Fatalf("permission to 10.1.2.3: %d", code(m))
	}
	if m := c.request(mCreatePermission, func(b *builder) { b.xorAddr(aXorPeerAddress, pa) }); m.class != cSuccess {
		t.Fatalf("permission: %d", code(m))
	}
	// Send indication out, Data indication back.
	c.write(newMessage(mSend, cIndication, txid()).xorAddr(aXorPeerAddress, pa).add(aData, []byte("hello peer")).finish(nil))
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := peer.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "hello peer" || from.Port() != relayed.Port() {
		t.Fatalf("peer got %q from %v: %v", buf[:n], from, err)
	}
	if _, err := peer.WriteToUDPAddrPort([]byte("hello client"), relayed); err != nil {
		t.Fatal(err)
	}
	d, err := parse(c.read())
	if err != nil || d.method != mData || d.class != cIndication {
		t.Fatalf("data indication: %v", err)
	}
	if v, _ := d.get(aData); string(v) != "hello client" {
		t.Fatalf("data %q", v)
	}
	// A channel: ChannelData both ways.
	if m := c.request(mChannelBind, func(b *builder) {
		b.add(aChannelNumber, []byte{0x40, 0x01, 0, 0}).xorAddr(aXorPeerAddress, pa)
	}); m.class != cSuccess {
		t.Fatalf("channel bind: %d", code(m))
	}
	cd := []byte{0x40, 0x01, 0, 5, 'v', 'o', 'i', 'c', 'e'}
	c.write(cd)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := peer.ReadFromUDPAddrPort(buf); err != nil || string(buf[:n]) != "voice" {
		t.Fatalf("peer got %q over the channel: %v", buf[:n], err)
	}
	_, _ = peer.WriteToUDPAddrPort([]byte("media"), relayed)
	back := c.read()
	if binary.BigEndian.Uint16(back) != 0x4001 || string(back[4:4+binary.BigEndian.Uint16(back[2:])]) != "media" {
		t.Fatalf("channel data back % x", back)
	}
	if s.Allocations.Load() != 1 {
		t.Fatalf("%d allocations", s.Allocations.Load())
	}
	// Refresh with lifetime 0 ends it.
	if m := c.request(mRefresh, func(b *builder) { b.u32(aLifetime, 0) }); m.class != cSuccess {
		t.Fatalf("refresh: %d", code(m))
	}
	if s.Allocations.Load() != 0 {
		t.Fatal("the allocation outlived Refresh(0)")
	}
}

func TestTURN(t *testing.T) {
	s, err := New(Config{Listen: "127.0.0.1:0", Relay: netip.MustParseAddr("127.0.0.1"), PortMin: 29900, PortMax: 29999, Realm: "test",
		Secret: "s3cret", Users: map[string]string{"fixed": "pw"}, PeerRanges: []PeerRange{{Prefix: netip.MustParsePrefix("127.0.0.0/8"), Min: 1024, Max: 65535}}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	user, pass := RESTCredentials("s3cret", "alice", time.Hour)
	t.Run("udp", func(t *testing.T) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		exercise(t, s, &tclient{t: t, udp: conn, server: s.Addr(), user: user, pass: pass})
	})
	t.Run("tcp", func(t *testing.T) {
		conn, err := net.Dial("tcp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		exercise(t, s, &tclient{t: t, tcp: conn, user: "fixed", pass: "pw"})
	})
	t.Run("refused", func(t *testing.T) {
		conn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		defer conn.Close()
		bad := &tclient{t: t, udp: conn, server: s.Addr(), user: user, pass: "wrong"}
		if m := bad.request(mAllocate, func(b *builder) { b.add(aRequestedTransport, []byte{17, 0, 0, 0}) }); code(m) != 401 {
			t.Fatalf("a wrong password got %d", code(m))
		}
		old, oldPass := "1000:alice", RESTPassword("s3cret", "1000:alice")
		expired := &tclient{t: t, udp: conn, server: s.Addr(), user: old, pass: oldPass}
		if m := expired.request(mAllocate, func(b *builder) { b.add(aRequestedTransport, []byte{17, 0, 0, 0}) }); code(m) != 401 {
			t.Fatalf("an expired user name got %d", code(m))
		}
	})
	// STUN binding needs no credentials.
	conn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer conn.Close()
	id := txid()
	_, _ = conn.WriteToUDPAddrPort(newMessage(mBinding, cRequest, id).finish(nil), s.Addr())
	buf := make([]byte, 512)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := conn.ReadFromUDPAddrPort(buf)
	m, perr := parse(buf[:n])
	if err != nil || perr != nil || m.class != cSuccess {
		t.Fatalf("binding: %v %v", err, perr)
	}
	v, _ := m.get(aXorMappedAddress)
	if got, _ := parseXorAddress(v, id[:]); got != conn.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("mapped address %v", got)
	}
}
