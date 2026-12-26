package turn

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Config configures a server.
type Config struct {
	// Listen takes UDP and TCP (host:port, such as 0.0.0.0:3478);
	// TLSListen TLS over TCP (such as 0.0.0.0:5349 or :443) with TLS.
	Listen    string
	TLSListen string
	TLS       *tls.Config
	// Relay is the address relayed media uses; Advertise the address
	// clients are told (behind 1:1 NAT); ports come from PortMin-PortMax.
	Relay, Advertise netip.Addr
	PortMin, PortMax int
	Realm            string
	// Secret derives passwords for time-limited user names
	// ("<expiry unix time>:<name>"): base64(HMAC-SHA1(secret, name)).
	Secret string
	// Users are fixed user names and passwords.
	Users map[string]string
	// AllowedPeers may be relayed to, on any port, although private;
	// other private, loopback, link-local and special addresses are
	// refused so the server cannot reach into the network.
	AllowedPeers []netip.Prefix
	// MaxAllocations in all and per user; MaxLifetime caps allocations.
	MaxAllocations, MaxPerUser int
	MaxLifetime                time.Duration
	Log                        *slog.Logger
	// PeerRanges may be relayed to although private or this node's own
	// address, on their ports only (the media relay's and the
	// application server's media). This node's addresses (Relay,
	// Advertise, Own, its interfaces' and loopback) are refused on any
	// other port, and DeniedPeers always (core networks, carriers' SBCs).
	PeerRanges  []PeerRange
	DeniedPeers []netip.Prefix
	Own         []netip.Addr
	// MaxPending caps TCP and TLS connections that hold no allocation
	// yet, in all and per source address (per /64 for IPv6): 1024 and
	// 32 unless set.
	MaxPending, MaxPendingPerSource int
}

// Server is a running TURN server.
type Server struct {
	cfg      Config
	udp      *net.UDPConn
	tcp, tls net.Listener
	nonceKey []byte

	mu      sync.Mutex
	allocs  map[string]*allocation // by 5-tuple
	ports   map[int]bool
	perUser map[string]int
	closed  atomic.Bool
	done    chan struct{}
	// Stream connections without an allocation, in all and by source,
	// and how long they may wait.
	pending     int
	pendingFrom map[netip.Prefix]int
	connectWait time.Duration

	ownCfg map[netip.Addr]bool
	ifMu   sync.Mutex
	ifaces atomic.Pointer[addrSet]

	Allocations atomic.Int64
	Relayed     atomic.Uint64 // packets relayed both ways
	Refused     atomic.Uint64 // stream connections over MaxPending
}

// client is how the server answers one client: over UDP or a stream.
type client struct {
	addr   netip.AddrPort // the client's address as seen
	local  netip.AddrPort
	proto  string // udp, tcp or tls
	stream net.Conn
	wmu    *sync.Mutex
	srv    *Server
}

func (c *client) key() string { return c.proto + "|" + c.addr.String() + "|" + c.local.String() }

func (c *client) send(b []byte) {
	if c.stream == nil {
		_, _ = c.srv.udp.WriteToUDPAddrPort(b, c.addr)
		return
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if len(b)%4 != 0 { // ChannelData over a stream is padded (RFC 8656 §12.5)
		b = append(b, make([]byte, 4-len(b)%4)...)
	}
	_ = c.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.stream.Write(b)
}

type allocation struct {
	srv      *Server
	c        *client
	user     string
	key      []byte // long-term key of the user
	relay    *net.UDPConn
	port     int
	mu       sync.Mutex
	expires  time.Time
	perms    map[netip.Addr]time.Time
	chans    map[uint16]netip.AddrPort
	chanOf   map[netip.AddrPort]uint16
	chanExp  map[uint16]time.Time
	lastTxID [12]byte
	closed   atomic.Bool
}

// New starts a server.
func New(cfg Config) (*Server, error) {
	if cfg.PortMin <= 0 {
		cfg.PortMin = 49160
	}
	if cfg.PortMax < cfg.PortMin {
		cfg.PortMax = cfg.PortMin + 999
	}
	if cfg.MaxAllocations <= 0 {
		cfg.MaxAllocations = 10000
	}
	if cfg.MaxPerUser <= 0 {
		cfg.MaxPerUser = 20
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = time.Hour
	}
	if cfg.Realm == "" {
		cfg.Realm = "hyperion"
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 1024
	}
	if cfg.MaxPendingPerSource <= 0 {
		cfg.MaxPendingPerSource = 32
	}
	s := &Server{cfg: cfg, allocs: map[string]*allocation{}, ports: map[int]bool{}, perUser: map[string]int{}, done: make(chan struct{}),
		pendingFrom: map[netip.Prefix]int{}, connectWait: connectDeadline, ownCfg: ownAddrs(cfg)}
	s.nonceKey = make([]byte, 32)
	_, _ = rand.Read(s.nonceKey)
	if cfg.Listen != "" {
		ua, err := net.ResolveUDPAddr("udp", cfg.Listen)
		if err != nil {
			return nil, err
		}
		if s.udp, err = net.ListenUDP("udp", ua); err != nil {
			return nil, err
		}
		// TCP on the same port as UDP (which may have been chosen).
		tcpAddr := net.JoinHostPort(ua.IP.String(), strconv.Itoa(s.udp.LocalAddr().(*net.UDPAddr).Port))
		if s.tcp, err = net.Listen("tcp", tcpAddr); err != nil {
			s.udp.Close()
			return nil, err
		}
		go s.serveUDP()
		go s.accept(s.tcp, "tcp")
	}
	if cfg.TLSListen != "" && cfg.TLS != nil {
		l, err := tls.Listen("tcp", cfg.TLSListen, cfg.TLS)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.tls = l
		go s.accept(l, "tls")
	}
	if !cfg.Relay.IsValid() {
		s.Close()
		return nil, errors.New("turn: no relay address")
	}
	go s.sweep()
	return s, nil
}

// Close stops the server and every allocation.
func (s *Server) Close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	close(s.done)
	if s.udp != nil {
		s.udp.Close()
	}
	if s.tcp != nil {
		s.tcp.Close()
	}
	if s.tls != nil {
		s.tls.Close()
	}
	s.mu.Lock()
	list := make([]*allocation, 0, len(s.allocs))
	for _, a := range s.allocs {
		list = append(list, a)
	}
	s.mu.Unlock()
	for _, a := range list {
		s.end(a)
	}
}

// Addr is the UDP listening address.
func (s *Server) Addr() netip.AddrPort {
	if s.udp == nil {
		return netip.AddrPort{}
	}
	return s.udp.LocalAddr().(*net.UDPAddr).AddrPort()
}

// TLSAddr is the TLS listening address.
func (s *Server) TLSAddr() string {
	if s.tls == nil {
		return ""
	}
	return s.tls.Addr().String()
}

func (s *Server) serveUDP() {
	buf := make([]byte, 65536)
	local := s.udp.LocalAddr().(*net.UDPAddr).AddrPort()
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		c := &client{addr: netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), local: local, proto: "udp", srv: s}
		msg := append([]byte(nil), buf[:n]...)
		safe.Run(s.cfg.Log, "turn datagram", func() { s.handle(c, msg) })
	}
}

func (s *Server) accept(l net.Listener, proto string) {
	for {
		conn, err := l.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		go s.serveStream(conn, proto)
	}
}

// A stream connection without an allocation is a stranger's: it counts
// against MaxPending, has connectDeadline for the TLS handshake and for
// each message, and a message must fit in maxUnauthenticated bytes.
const (
	idleDeadline       = 15 * time.Minute
	maxUnauthenticated = 4096
	maxStreamMessage   = 20 + 0xFFFC // the longest STUN message
)

var connectDeadline = 10 * time.Second // a variable for tests

// serveStream reads STUN messages and ChannelData from a TCP or TLS
// connection; its allocation ends with it, and it with its allocation.
func (s *Server) serveStream(conn net.Conn, proto string) {
	defer safe.Recover(s.cfg.Log, "turn connection")
	defer conn.Close()
	ra := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	la := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	c := &client{addr: netip.AddrPortFrom(ra.Addr().Unmap(), ra.Port()), local: la, proto: proto, stream: conn, wmu: &sync.Mutex{}, srv: s}
	src := source(c.addr.Addr())
	if !s.admit(src) {
		s.Refused.Add(1)
		return
	}
	pending := true
	defer func() {
		if pending {
			s.settle(src)
		}
		if a := s.allocationOf(c); a != nil {
			s.release(a)
		}
	}()
	if tc, ok := conn.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(s.connectWait))
		if err := tc.Handshake(); err != nil {
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	buf := make([]byte, maxUnauthenticated)
	for {
		allocated := s.allocationOf(c) != nil
		if allocated && pending {
			s.settle(src)
			pending = false
			buf = make([]byte, maxStreamMessage)
		}
		if !allocated && !pending {
			return // its allocation has ended
		}
		wait := s.connectWait
		if allocated {
			wait = idleDeadline
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		msg, err := readStream(conn, buf, allocated)
		if err != nil {
			return
		}
		s.handle(c, msg)
	}
}

// readStream reads one STUN message or, once the connection has an
// allocation, one ChannelData message (padded to four bytes over a
// stream: RFC 8656 §12.5) into buf. A STUN header is checked before its
// body is read.
func readStream(r io.Reader, buf []byte, allocated bool) ([]byte, error) {
	if _, err := io.ReadFull(r, buf[:4]); err != nil {
		return nil, err
	}
	if buf[0] >= 0x40 && buf[0] <= 0x4F {
		if !allocated {
			return nil, errSTUN // a channel needs an allocation
		}
		n := int(binary.BigEndian.Uint16(buf[2:]))
		padded := (n + 3) &^ 3
		if 4+padded > len(buf) {
			return nil, errSTUN
		}
		if _, err := io.ReadFull(r, buf[4:4+padded]); err != nil {
			return nil, err
		}
		return buf[:4+n], nil
	}
	if _, err := io.ReadFull(r, buf[4:20]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(buf[2:]))
	if !isSTUN(buf[:20]) || n%4 != 0 || 20+n > len(buf) {
		return nil, errSTUN
	}
	if _, err := io.ReadFull(r, buf[20:20+n]); err != nil {
		return nil, err
	}
	return buf[:20+n], nil
}

// source groups a client with its neighbours: an IPv6 host usually has a
// whole /64.
func source(a netip.Addr) netip.Prefix {
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}

// admit counts a stream connection without an allocation, refusing one
// over MaxPending in all or MaxPendingPerSource from its source.
func (s *Server) admit(src netip.Prefix) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending >= s.cfg.MaxPending || s.pendingFrom[src] >= s.cfg.MaxPendingPerSource {
		return false
	}
	s.pending++
	s.pendingFrom[src]++
	return true
}

// settle stops counting a connection that has an allocation or has ended.
func (s *Server) settle(src netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending--
	if s.pendingFrom[src]--; s.pendingFrom[src] <= 0 {
		delete(s.pendingFrom, src)
	}
}

// handle processes one datagram or stream message from a client.
func (s *Server) handle(c *client, b []byte) {
	if len(b) >= 4 && b[0] >= 0x40 && b[0] <= 0x4F {
		s.channelData(c, b)
		return
	}
	m, err := parse(b)
	if err != nil {
		return
	}
	switch {
	case m.class == cRequest && m.method == mBinding:
		c.send(newMessage(mBinding, cSuccess, m.txid).xorAddr(aXorMappedAddress, c.addr).finish(nil))
	case m.class == cIndication && m.method == mSend:
		s.sendIndication(c, m)
	case m.class == cRequest:
		key, user, ok := s.authenticate(c, m)
		if !ok {
			return
		}
		switch m.method {
		case mAllocate:
			s.allocate(c, m, key, user)
		case mRefresh:
			s.refresh(c, m, key)
		case mCreatePermission:
			s.createPermission(c, m, key)
		case mChannelBind:
			s.channelBind(c, m, key)
		default:
			c.send(newMessage(m.method, cError, m.txid).errorCode(400, "Bad Request").finish(key))
		}
	}
}

// ---------------------------------------------------------------- authentication

func (s *Server) nonce(c *client) string {
	ts := strconv.FormatInt(time.Now().Unix(), 16)
	h := hmac.New(sha1.New, s.nonceKey)
	h.Write([]byte(ts + "|" + c.addr.Addr().String()))
	return ts + hex.EncodeToString(h.Sum(nil))[:16]
}

func (s *Server) nonceValid(c *client, n string) (valid, stale bool) {
	if len(n) < 17 {
		return false, false
	}
	ts, mac := n[:len(n)-16], n[len(n)-16:]
	h := hmac.New(sha1.New, s.nonceKey)
	h.Write([]byte(ts + "|" + c.addr.Addr().String()))
	if !hmac.Equal([]byte(hex.EncodeToString(h.Sum(nil))[:16]), []byte(mac)) {
		return false, false
	}
	t, err := strconv.ParseInt(ts, 16, 64)
	if err != nil {
		return false, false
	}
	if time.Since(time.Unix(t, 0)) > time.Hour {
		return true, true
	}
	return true, false
}

// password finds a user's password: a fixed user, or a time-limited name
// derived from the shared secret.
func (s *Server) password(user string) (string, bool) {
	if p, ok := s.cfg.Users[user]; ok {
		return p, true
	}
	if s.cfg.Secret == "" {
		return "", false
	}
	exp, _, _ := strings.Cut(user, ":")
	t, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || time.Now().Unix() > t {
		return "", false
	}
	return RESTPassword(s.cfg.Secret, user), true
}

// RESTPassword is the password of a time-limited user name.
func RESTPassword(secret, user string) string {
	h := hmac.New(sha1.New, []byte(secret))
	h.Write([]byte(user))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// RESTCredentials makes a time-limited user name and password for name,
// valid for ttl.
func RESTCredentials(secret, name string, ttl time.Duration) (user, pass string) {
	user = strconv.FormatInt(time.Now().Add(ttl).Unix(), 10) + ":" + name
	return user, RESTPassword(secret, user)
}

// authenticate checks a request's long-term credentials, answering 401
// or 438 itself when they are missing or stale.
func (s *Server) authenticate(c *client, m *message) (key []byte, user string, ok bool) {
	challenge := func(code int, reason string) {
		c.send(newMessage(m.method, cError, m.txid).errorCode(code, reason).add(aRealm, []byte(s.cfg.Realm)).
			add(aNonce, []byte(s.nonce(c))).finish(nil))
	}
	u, hasU := m.get(aUsername)
	n, hasN := m.get(aNonce)
	if !hasU || !hasN || m.miAt < 0 {
		challenge(401, "Unauthorized")
		return nil, "", false
	}
	valid, stale := s.nonceValid(c, string(n))
	if !valid {
		challenge(401, "Unauthorized")
		return nil, "", false
	}
	pass, known := s.password(string(u))
	if !known {
		challenge(401, "Unauthorized")
		return nil, "", false
	}
	key = longTermKey(string(u), s.cfg.Realm, pass)
	if !m.check(key) {
		challenge(401, "Unauthorized")
		return nil, "", false
	}
	if stale {
		challenge(438, "Stale Nonce")
		return nil, "", false
	}
	return key, string(u), true
}

// ---------------------------------------------------------------- allocations

func (s *Server) allocate(c *client, m *message, key []byte, user string) {
	fail := func(code int, reason string) {
		c.send(newMessage(mAllocate, cError, m.txid).errorCode(code, reason).finish(key))
	}
	s.mu.Lock()
	if a := s.allocs[c.key()]; a != nil {
		s.mu.Unlock()
		if a.lastTxID == m.txid {
			s.allocateOK(c, m, a, key)
			return
		}
		fail(437, "Allocation Mismatch")
		return
	}
	s.mu.Unlock()
	tr, ok := m.get(aRequestedTransport)
	if !ok || len(tr) < 1 {
		fail(400, "Bad Request")
		return
	}
	if tr[0] != 17 {
		fail(442, "Unsupported Transport Protocol")
		return
	}
	if _, ok := m.get(aReservationToken); ok {
		fail(508, "Insufficient Capacity")
		return
	}
	if fam, ok := m.get(aRequestedFamily); ok && len(fam) > 0 {
		if (fam[0] == 1) != s.cfg.Relay.Is4() {
			fail(440, "Address Family not Supported")
			return
		}
	}
	s.mu.Lock()
	if len(s.allocs) >= s.cfg.MaxAllocations || s.perUser[user] >= s.cfg.MaxPerUser {
		s.mu.Unlock()
		fail(486, "Allocation Quota Reached")
		return
	}
	conn, port := s.relayPortLocked()
	if conn == nil {
		s.mu.Unlock()
		fail(508, "Insufficient Capacity")
		return
	}
	a := &allocation{srv: s, c: c, user: user, key: key, relay: conn, port: port, lastTxID: m.txid,
		perms: map[netip.Addr]time.Time{}, chans: map[uint16]netip.AddrPort{}, chanOf: map[netip.AddrPort]uint16{}, chanExp: map[uint16]time.Time{}}
	a.expires = time.Now().Add(s.lifetime(m))
	s.allocs[c.key()] = a
	s.perUser[user]++
	s.mu.Unlock()
	s.Allocations.Add(1)
	go a.pump()
	s.cfg.Log.Debug("TURN allocation", "client", c.addr, "proto", c.proto, "user", user, "relay", port)
	s.allocateOK(c, m, a, key)
}

func (s *Server) allocateOK(c *client, m *message, a *allocation, key []byte) {
	relayed := s.cfg.Advertise
	if !relayed.IsValid() {
		relayed = s.cfg.Relay
	}
	a.mu.Lock()
	left := uint32(time.Until(a.expires).Seconds())
	a.mu.Unlock()
	c.send(newMessage(mAllocate, cSuccess, m.txid).xorAddr(aXorRelayedAddress, netip.AddrPortFrom(relayed, uint16(a.port))).
		u32(aLifetime, left).xorAddr(aXorMappedAddress, c.addr).add(aSoftware, []byte("Hyperion IMS")).finish(key))
}

func (s *Server) lifetime(m *message) time.Duration {
	d := 10 * time.Minute
	if v, ok := m.get(aLifetime); ok && len(v) == 4 {
		d = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
	}
	if d > s.cfg.MaxLifetime {
		d = s.cfg.MaxLifetime
	}
	if d < 10*time.Minute && d != 0 {
		d = 10 * time.Minute
	}
	return d
}

// relayPortLocked opens a relay socket on a free port.
func (s *Server) relayPortLocked() (*net.UDPConn, int) {
	span := s.cfg.PortMax - s.cfg.PortMin + 1
	var r [2]byte
	_, _ = rand.Read(r[:])
	start := int(binary.BigEndian.Uint16(r[:])) % span
	for i := 0; i < span; i++ {
		p := s.cfg.PortMin + (start+i)%span
		if s.ports[p] {
			continue
		}
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.cfg.Relay, uint16(p))))
		if err != nil {
			continue
		}
		s.ports[p] = true
		return conn, p
	}
	return nil, 0
}

func (s *Server) release(a *allocation) {
	if !a.closed.CompareAndSwap(false, true) {
		return
	}
	s.mu.Lock()
	if s.allocs[a.c.key()] == a {
		delete(s.allocs, a.c.key())
	}
	delete(s.ports, a.port)
	if s.perUser[a.user]--; s.perUser[a.user] <= 0 {
		delete(s.perUser, a.user)
	}
	s.mu.Unlock()
	a.relay.Close()
	s.Allocations.Add(-1)
}

// end releases an allocation and closes the connection it came over.
func (s *Server) end(a *allocation) {
	s.release(a)
	if a.c.stream != nil {
		a.c.stream.Close()
	}
}

func (s *Server) allocationOf(c *client) *allocation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allocs[c.key()]
}

func (s *Server) refresh(c *client, m *message, key []byte) {
	a := s.allocationOf(c)
	if a == nil {
		c.send(newMessage(mRefresh, cError, m.txid).errorCode(437, "Allocation Mismatch").finish(key))
		return
	}
	d := s.lifetime(m)
	if v, ok := m.get(aLifetime); ok && len(v) == 4 && binary.BigEndian.Uint32(v) == 0 {
		d = 0
	}
	if d == 0 {
		s.release(a)
	} else {
		a.mu.Lock()
		a.expires = time.Now().Add(d)
		a.mu.Unlock()
	}
	c.send(newMessage(mRefresh, cSuccess, m.txid).u32(aLifetime, uint32(d.Seconds())).finish(key))
}

func (s *Server) createPermission(c *client, m *message, key []byte) {
	a := s.allocationOf(c)
	if a == nil {
		c.send(newMessage(mCreatePermission, cError, m.txid).errorCode(437, "Allocation Mismatch").finish(key))
		return
	}
	peers := m.all(aXorPeerAddress)
	if len(peers) == 0 {
		c.send(newMessage(mCreatePermission, cError, m.txid).errorCode(400, "Bad Request").finish(key))
		return
	}
	var addrs []netip.Addr
	for _, v := range peers {
		ap, ok := parseXorAddress(v, m.txid[:])
		if !ok {
			c.send(newMessage(mCreatePermission, cError, m.txid).errorCode(400, "Bad Request").finish(key))
			return
		}
		if !s.permissionAllowed(ap.Addr()) {
			c.send(newMessage(mCreatePermission, cError, m.txid).errorCode(403, "Forbidden").finish(key))
			return
		}
		addrs = append(addrs, ap.Addr().Unmap())
	}
	a.mu.Lock()
	for _, p := range addrs {
		a.perms[p] = time.Now().Add(5 * time.Minute)
	}
	a.mu.Unlock()
	c.send(newMessage(mCreatePermission, cSuccess, m.txid).finish(key))
}

func (s *Server) channelBind(c *client, m *message, key []byte) {
	fail := func(code int, reason string) {
		c.send(newMessage(mChannelBind, cError, m.txid).errorCode(code, reason).finish(key))
	}
	a := s.allocationOf(c)
	if a == nil {
		fail(437, "Allocation Mismatch")
		return
	}
	cn, ok1 := m.get(aChannelNumber)
	pv, ok2 := m.get(aXorPeerAddress)
	if !ok1 || !ok2 || len(cn) < 2 {
		fail(400, "Bad Request")
		return
	}
	ch := binary.BigEndian.Uint16(cn)
	peer, ok := parseXorAddress(pv, m.txid[:])
	if !ok || ch < 0x4000 || ch > 0x4FFF {
		fail(400, "Bad Request")
		return
	}
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	if !s.peerAllowed(peer) {
		fail(403, "Forbidden")
		return
	}
	a.mu.Lock()
	if cur, used := a.chans[ch]; used && cur != peer {
		a.mu.Unlock()
		fail(400, "Bad Request")
		return
	}
	if cur, bound := a.chanOf[peer]; bound && cur != ch {
		a.mu.Unlock()
		fail(400, "Bad Request")
		return
	}
	a.chans[ch], a.chanOf[peer] = peer, ch
	a.chanExp[ch] = time.Now().Add(10 * time.Minute)
	a.perms[peer.Addr()] = time.Now().Add(5 * time.Minute)
	a.mu.Unlock()
	c.send(newMessage(mChannelBind, cSuccess, m.txid).finish(key))
}

// sendIndication relays a Send indication's data to its peer.
func (s *Server) sendIndication(c *client, m *message) {
	a := s.allocationOf(c)
	if a == nil {
		return
	}
	pv, ok1 := m.get(aXorPeerAddress)
	data, ok2 := m.get(aData)
	if !ok1 || !ok2 {
		return
	}
	peer, ok := parseXorAddress(pv, m.txid[:])
	if !ok {
		return
	}
	a.toPeer(netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port()), data)
}

func (s *Server) channelData(c *client, b []byte) {
	a := s.allocationOf(c)
	if a == nil || len(b) < 4 {
		return
	}
	ch := binary.BigEndian.Uint16(b)
	n := int(binary.BigEndian.Uint16(b[2:]))
	if 4+n > len(b) {
		return
	}
	a.mu.Lock()
	peer, ok := a.chans[ch]
	a.mu.Unlock()
	if ok {
		a.toPeer(peer, b[4:4+n])
	}
}

func (a *allocation) permitted(ip netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.perms[ip.Unmap()]
	return ok && time.Now().Before(exp)
}

func (a *allocation) toPeer(peer netip.AddrPort, data []byte) {
	if !a.permitted(peer.Addr()) || !a.srv.peerAllowed(peer) {
		return
	}
	if _, err := a.relay.WriteToUDPAddrPort(data, peer); err == nil {
		a.srv.Relayed.Add(1)
	}
}

// pump relays what peers send to the client, as ChannelData when the
// peer has a channel, else as Data indications.
func (a *allocation) pump() {
	defer safe.Handle(a.srv.cfg.Log, "turn relay", func(any) { a.srv.end(a) })
	buf := make([]byte, 65536)
	for {
		n, from, err := a.relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			if a.closed.Load() {
				return
			}
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if !a.permitted(from.Addr()) || !a.srv.peerAllowed(from) {
			continue
		}
		a.mu.Lock()
		ch, bound := a.chanOf[from]
		a.mu.Unlock()
		if bound {
			out := make([]byte, 4+n)
			binary.BigEndian.PutUint16(out, ch)
			binary.BigEndian.PutUint16(out[2:], uint16(n))
			copy(out[4:], buf[:n])
			a.c.send(out)
		} else {
			var txid [12]byte
			_, _ = rand.Read(txid[:])
			a.c.send(newMessage(mData, cIndication, txid).xorAddr(aXorPeerAddress, from).add(aData, buf[:n]).finish(nil))
		}
		a.srv.Relayed.Add(1)
	}
}

// sweep ends expired allocations and forgets expired permissions and
// channels.
func (s *Server) sweep() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.mu.Lock()
			var expired []*allocation
			for _, a := range s.allocs {
				a.mu.Lock()
				if now.After(a.expires) {
					expired = append(expired, a)
				}
				for p, e := range a.perms {
					if now.After(e) {
						delete(a.perms, p)
					}
				}
				for ch, e := range a.chanExp {
					if now.After(e) {
						delete(a.chanOf, a.chans[ch])
						delete(a.chans, ch)
						delete(a.chanExp, ch)
					}
				}
				a.mu.Unlock()
			}
			s.mu.Unlock()
			for _, a := range expired {
				s.end(a)
			}
		}
	}
}

// Status summarises the server.
type Status struct {
	Listen      string `json:"listen"`
	TLSListen   string `json:"tls_listen,omitempty"`
	Relay       string `json:"relay"`
	Allocations int64  `json:"allocations"`
	Relayed     uint64 `json:"relayed_packets"`
	Refused     uint64 `json:"refused_connections,omitempty"`
}

// Status reports the server's state.
func (s *Server) Status() Status {
	st := Status{Allocations: s.Allocations.Load(), Relayed: s.Relayed.Load(), Refused: s.Refused.Load(), Relay: s.cfg.Relay.String(), TLSListen: s.TLSAddr()}
	if s.udp != nil {
		st.Listen = s.udp.LocalAddr().String()
	}
	return st
}

var _ = fmt.Sprintf
