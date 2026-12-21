package transport

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Conn is a stream connection (TCP, TLS or WebSocket).
type Conn struct {
	mgr      *Manager
	l        *Listener
	nc       net.Conn
	proto    string
	local    netip.AddrPort
	remote   netip.AddrPort
	inbound  bool
	ws       bool
	opened   time.Time
	lastUsed atomic.Int64
	rx, tx   atomic.Uint64
	wmu      sync.Mutex
	closed   atomic.Bool
	done     chan struct{}
}

// Remote returns the peer address.
func (c *Conn) Remote() netip.AddrPort { return c.remote }

// Proto returns the transport name.
func (c *Conn) Proto() string { return c.proto }

// Done closes when this specific flow closes, even if the peer has reconnected.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Closed reports whether this flow can still carry a message.
func (c *Conn) Closed() bool { return c.closed.Load() }

// Close closes the connection.
func (c *Conn) Close() {
	if c.closed.CompareAndSwap(false, true) {
		c.nc.Close()
		c.mgr.conns.CompareAndDelete(streamCacheKey(c.l, c.proto, c.remote), c)
		if c.done != nil {
			close(c.done)
		}
	}
}

func (c *Conn) write(b []byte) error {
	if c.closed.Load() {
		return ErrClosed
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.nc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var err error
	if c.ws {
		err = writeWSFrame(c.nc, 0x1, b)
	} else {
		_, err = c.nc.Write(b)
	}
	if err != nil {
		c.Close()
		return err
	}
	c.tx.Add(1)
	c.lastUsed.Store(time.Now().UnixNano())
	return nil
}

func addrPortOf(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case *net.TCPAddr:
		ap := v.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	case *net.UDPAddr:
		ap := v.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

func (m *Manager) newConn(l *Listener, nc net.Conn, proto string, inbound bool) *Conn {
	c := &Conn{mgr: m, done: make(chan struct{}), l: l, nc: nc, proto: proto, local: addrPortOf(nc.LocalAddr()), remote: addrPortOf(nc.RemoteAddr()),
		inbound: inbound, opened: time.Now()}
	c.lastUsed.Store(time.Now().UnixNano())
	if old, loaded := m.conns.Swap(streamCacheKey(c.l, c.proto, c.remote), c); loaded && old.(*Conn) != c {
		// A new connection from the same address replaces the old one; the
		// old one stays usable until it closes but is no longer preferred.
		_ = old
	}
	return c
}

// A protected client socket is part of the negotiated IPsec selectors.
// Old and new TCP flows to the same UE server may exist simultaneously.
type streamKey struct {
	proto  string
	local  netip.AddrPort
	remote netip.AddrPort
}

func streamCacheKey(l *Listener, proto string, remote netip.AddrPort) streamKey {
	k := streamKey{proto: proto, remote: remote}
	if l != nil && l.Cfg.DialFromPort {
		k.local = l.Cfg.Addr
	}
	return k
}

func (m *Manager) connFor(l *Listener, t Target) *Conn {
	if v, found := m.conns.Load(streamCacheKey(l, t.Proto, t.Addr)); found {
		if c := v.(*Conn); !c.closed.Load() {
			return c
		}
	}
	return nil
}

// ConnTo returns an open stream connection to an address, if any.
func (m *Manager) ConnTo(a netip.AddrPort) *Conn {
	var found *Conn
	m.conns.Range(func(_, v any) bool {
		c := v.(*Conn)
		if c.remote == a && !c.closed.Load() {
			found = c
			return false
		}
		return true
	})
	return found
}

func (m *Manager) acceptLoop(l *Listener) {
	defer m.wg.Done()
	for {
		nc, err := l.stream.Accept()
		if err != nil {
			if l.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			m.log.Warn("accept", "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if tc, ok := nc.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
			_ = tc.SetNoDelay(true)
		}
		c := m.newConn(l, nc, l.Cfg.Proto, true)
		m.wg.Add(1)
		go m.serveConn(c)
	}
}

func (m *Manager) dial(l *Listener, t Target) (*Conn, error) {
	if t.Proto == "SCTP" {
		nc, err := dialSCTP(m.ctx, l.Cfg.Addr.Addr(), t.Addr, 3*time.Second)
		if err != nil {
			return nil, err
		}
		return m.adopt(l, t, nc)
	}
	d := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	if la := l.Cfg.Addr.Addr(); la.IsValid() && !la.IsUnspecified() {
		d.LocalAddr = &net.TCPAddr{IP: la.AsSlice()}
		if l.Cfg.DialFromPort {
			d.LocalAddr = &net.TCPAddr{IP: la.AsSlice(), Port: int(l.Cfg.Addr.Port())}
			d.Control = reusePortControl(l.Cfg.DSCP)
		}
	}
	nc, err := d.DialContext(m.ctx, "tcp", t.Addr.String())
	if err != nil {
		return nil, err
	}
	if t.Proto == "TLS" {
		conf := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // peers are identified at the SIP layer
		if l.Cfg.TLS != nil {
			conf = l.Cfg.TLS.Clone()
			conf.InsecureSkipVerify = true
		}
		tc := tls.Client(nc, conf)
		if err := tc.HandshakeContext(m.ctx); err != nil {
			nc.Close()
			return nil, err
		}
		nc = tc
	}
	if tc, ok := nc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return m.adopt(l, t, nc)
}

// adopt makes a dialled connection the one used for its destination.
func (m *Manager) adopt(l *Listener, t Target, nc net.Conn) (*Conn, error) {
	c := &Conn{mgr: m, done: make(chan struct{}), l: l, nc: nc, proto: t.Proto, local: addrPortOf(nc.LocalAddr()), remote: t.Addr, opened: time.Now()}
	c.lastUsed.Store(time.Now().UnixNano())
	key := streamCacheKey(l, t.Proto, t.Addr)
	if v, loaded := m.conns.LoadOrStore(key, c); loaded {
		if old := v.(*Conn); !old.closed.Load() {
			nc.Close()
			return old, nil
		}
		m.conns.Store(key, c)
	}
	m.wg.Add(1)
	go m.serveConn(c)
	return c, nil
}

const maxStreamHeader = 64 << 10

var errTooLarge = errors.New("transport: message too large")

// readStreamMessage reads one Content-Length framed message. It answers
// RFC 5626 double-CRLF pings with a single CRLF pong.
func (c *Conn) readStreamMessage(r *bufio.Reader) ([]byte, error) {
	var hdr bytes.Buffer
	cl := -1
	pendingCRLF := false
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return nil, errTooLarge
			}
			return nil, err
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if hdr.Len() == 0 {
				// A keepalive ping can span multiple reads or TLS records.
				if !bytes.Equal(line, []byte("\r\n")) {
					pendingCRLF = false
					continue
				}
				if pendingCRLF {
					if err := c.writeRaw([]byte("\r\n")); err != nil {
						return nil, err
					}
				}
				pendingCRLF = !pendingCRLF
				continue
			}
			hdr.Write(line)
			break
		}
		if hdr.Len()+len(line) > maxStreamHeader {
			return nil, errTooLarge
		}
		hdr.Write(line)
		if cl < 0 {
			if v, ok := headerValue(trimmed, "content-length"); ok {
				cl, _ = strconv.Atoi(v)
			} else if v, ok := headerValue(trimmed, "l"); ok {
				cl, _ = strconv.Atoi(v)
			}
		}
	}
	if cl < 0 {
		cl = 0 // RFC 3261 §18.3 requires Content-Length on streams; be lenient for bodiless messages.
	}
	if cl > c.mgr.maxSize {
		return nil, errTooLarge
	}
	buf := make([]byte, hdr.Len()+cl)
	copy(buf, hdr.Bytes())
	if _, err := io.ReadFull(r, buf[hdr.Len():]); err != nil {
		return nil, err
	}
	return buf, nil
}

func headerValue(line []byte, name string) (string, bool) {
	colon := bytes.IndexByte(line, ':')
	if colon <= 0 {
		return "", false
	}
	k := bytes.TrimSpace(line[:colon])
	if len(k) != len(name) || !bytes.EqualFold(k, []byte(name)) {
		return "", false
	}
	return string(bytes.TrimSpace(line[colon+1:])), true
}

func (c *Conn) writeRaw(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.nc.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, err := c.nc.Write(b)
	return err
}

func (m *Manager) serveConn(c *Conn) {
	defer m.wg.Done()
	defer c.Close()
	r := bufio.NewReaderSize(c.nc, 64<<10)
	for {
		_ = c.nc.SetReadDeadline(time.Now().Add(m.idle))
		var data []byte
		var err error
		if c.ws {
			data, err = c.readWSMessage(r)
		} else {
			data, err = c.readStreamMessage(r)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !c.closed.Load() {
				m.log.Debug("stream closed", "remote", c.remote.String(), "err", err)
			}
			return
		}
		if len(data) == 0 || isKeepalive(data) {
			continue
		}
		c.rx.Add(1)
		c.lastUsed.Store(time.Now().UnixNano())
		m.Stats.RxMessages.Add(1)
		m.Stats.RxBytes.Add(uint64(len(data)))
		m.traceIt(false, c.proto, c.local, c.remote, data)
		msg, err := sip.ParseOwned(data)
		if err != nil {
			m.Stats.ParseErrors.Add(1)
			continue
		}
		msg.Recv = &sip.RecvInfo{Proto: c.proto, Src: c.remote, Local: c.local, Conn: c, Socket: c.l,
			Secure: c.proto == "TLS" || c.proto == "WSS"}
		if c.l != nil && c.l.Handler != nil {
			c.l.Handler(msg)
		}
	}
}

// ---------------------------------------------------------------- STUN

const stunMagic = 0x2112A442

// stunBindingResponse answers an RFC 5389 Binding request (used by UEs and
// RFC 5626 clients as a NAT keepalive) with XOR-MAPPED-ADDRESS.
func stunBindingResponse(req []byte, src netip.AddrPort) []byte {
	if len(req) < 20 || binary.BigEndian.Uint16(req[0:2]) != 0x0001 || binary.BigEndian.Uint32(req[4:8]) != stunMagic {
		return nil
	}
	ip := src.Addr().Unmap()
	var attr []byte
	port := src.Port() ^ uint16(stunMagic>>16)
	if ip.Is4() {
		a := ip.As4()
		x := binary.BigEndian.Uint32(a[:]) ^ stunMagic
		attr = make([]byte, 12)
		binary.BigEndian.PutUint16(attr[0:], 0x0020)
		binary.BigEndian.PutUint16(attr[2:], 8)
		attr[5] = 0x01
		binary.BigEndian.PutUint16(attr[6:], port)
		binary.BigEndian.PutUint32(attr[8:], x)
	} else {
		a := ip.As16()
		attr = make([]byte, 24)
		binary.BigEndian.PutUint16(attr[0:], 0x0020)
		binary.BigEndian.PutUint16(attr[2:], 20)
		attr[5] = 0x02
		binary.BigEndian.PutUint16(attr[6:], port)
		key := make([]byte, 16)
		binary.BigEndian.PutUint32(key, stunMagic)
		copy(key[4:], req[8:20])
		for i := 0; i < 16; i++ {
			attr[8+i] = a[i] ^ key[i]
		}
	}
	resp := make([]byte, 20+len(attr))
	binary.BigEndian.PutUint16(resp[0:], 0x0101)
	binary.BigEndian.PutUint16(resp[2:], uint16(len(attr)))
	copy(resp[4:20], req[4:20])
	copy(resp[20:], attr)
	return resp
}
