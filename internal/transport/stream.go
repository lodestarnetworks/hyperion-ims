package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// streamTimeouts are the time limits of stream connections. A sender waits
// at most dial for a connection to open, TLS handshake included: a peer
// that accepts TCP and then says nothing does not hold it longer. A
// connection a peer opens has handshake for its TLS handshake and then
// firstMessage (StreamLimits.FirstMessage) to deliver a complete first
// message. Between messages a connection may stay silent for the idle
// timeout; once a message has begun, it has message to arrive whole.
type streamTimeouts struct {
	dial, handshake, firstMessage, message time.Duration
}

var defaultTimeouts = streamTimeouts{
	dial:      5 * time.Second,
	handshake: 10 * time.Second,
	message:   30 * time.Second,
}

// timeouts returns the manager's stream time limits (tests shorten them).
func (m *Manager) timeouts() *streamTimeouts {
	if m.tmo != nil {
		return m.tmo
	}
	return &defaultTimeouts
}

// firstMessage returns how long a connection a peer opened has to deliver
// its first complete message.
func (m *Manager) firstMessage() time.Duration {
	if d := m.timeouts().firstMessage; d > 0 {
		return d
	}
	if l := m.limits.cfg.Load(); l != nil && l.FirstMessage > 0 {
		return l.FirstMessage
	}
	return DefaultFirstMessage
}

const writeTimeout = 5 * time.Second

// maxBacklog bounds what Post queues for one connection: a peer that reads
// nothing is sent nothing more.
const maxBacklog = 256 << 10

var (
	errBacklog    = errors.New("transport: peer is not reading; message dropped")
	errDialFailed = errors.New("transport: connection attempt failed")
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

	// What Post queued, written in order by one writer goroutine at a
	// time (flush).
	qmu      sync.Mutex
	queue    [][]byte
	queued   int
	flushing bool

	// limit is this inbound connection's place in connLimits.
	limit limitSlot
	// spoke is set once a message from the peer has been parsed.
	spoke atomic.Bool

	// onClose are the functions to run when the connection closes (OnClose).
	cmu     sync.Mutex
	onClose map[any]func()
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
		c.mgr.limits.release(c.limit)
		if c.done != nil {
			close(c.done)
		}
		c.cmu.Lock()
		waiting := c.onClose
		c.onClose = nil
		c.cmu.Unlock()
		for _, f := range waiting {
			gopool.Default.Go(f)
		}
	}
}

// OnClose has f run, on a goroutine of its own, when the connection
// closes, unless Forget is called with the same key first. It reports
// false, and f does not run, when the connection has closed already.
func (c *Conn) OnClose(key any, f func()) bool {
	c.cmu.Lock()
	defer c.cmu.Unlock()
	// Close marks the connection before it takes what is in the map.
	if c.closed.Load() {
		return false
	}
	if c.onClose == nil {
		c.onClose = map[any]func(){}
	}
	c.onClose[key] = f
	return true
}

// Forget withdraws what OnClose was given for key.
func (c *Conn) Forget(key any) {
	c.cmu.Lock()
	defer c.cmu.Unlock()
	delete(c.onClose, key)
}

func (c *Conn) write(b []byte) error {
	if c.closed.Load() {
		return ErrClosed
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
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

// post queues b (copied) to be written by the connection's writer, and
// returns at once.
func (c *Conn) post(b []byte) error {
	if c.closed.Load() {
		return ErrClosed
	}
	c.qmu.Lock()
	if c.queued+len(b) > maxBacklog {
		c.qmu.Unlock()
		return errBacklog
	}
	c.queue = append(c.queue, append([]byte(nil), b...))
	c.queued += len(b)
	start := !c.flushing
	c.flushing = true
	c.qmu.Unlock()
	if start {
		go c.flush()
	}
	return nil
}

// flush writes what post queued until the queue is empty or the
// connection has closed.
func (c *Conn) flush() {
	defer safe.Handle(c.mgr.log, "sip stream writer", func(any) {
		c.Close()
		c.dequeue() // empties the queue of a closed connection
	})
	for {
		b, ok := c.dequeue()
		if !ok {
			return
		}
		_ = c.write(b) // a failed write closes the connection
	}
}

// dequeue takes the next queued message; at the end (or once the
// connection has closed) it ends the writer's turn.
func (c *Conn) dequeue() ([]byte, bool) {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	if len(c.queue) == 0 || c.closed.Load() {
		c.queue, c.queued, c.flushing = nil, 0, false
		return nil, false
	}
	b := c.queue[0]
	c.queue[0] = nil
	c.queue = c.queue[1:]
	c.queued -= len(b)
	return b, true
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

// newConn makes an accepted connection the one used for its peer. Every
// field is set before the connection is published, since senders may
// pick it up at once.
func (m *Manager) newConn(l *Listener, nc net.Conn, proto string, ws bool, lim limitSlot) *Conn {
	c := &Conn{mgr: m, done: make(chan struct{}), l: l, nc: nc, proto: proto, local: addrPortOf(nc.LocalAddr()), remote: addrPortOf(nc.RemoteAddr()),
		inbound: true, ws: ws, opened: time.Now(), limit: lim}
	c.lastUsed.Store(time.Now().UnixNano())
	// A new connection from the same address replaces the old one; the old
	// one stays usable until it closes but is no longer preferred.
	m.conns.Store(streamCacheKey(c.l, c.proto, c.remote), c)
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
	var backoff acceptBackoff
	for {
		nc, err := l.stream.Accept()
		if err != nil {
			if l.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			backoff.wait(m.log, l.Cfg.Name, err)
			continue
		}
		backoff.reset()
		m.accepted(l, nc)
	}
}

// accepted starts serving a connection a peer opened, if the limits allow.
func (m *Manager) accepted(l *Listener, nc net.Conn) {
	defer safe.Handle(m.log, "sip stream accept", func(any) { nc.Close() })
	lim := m.limits.admit(m.log, addrPortOf(nc.RemoteAddr()).Addr())
	if !lim.ok {
		nc.Close()
		return
	}
	raw := nc
	if tc, ok := nc.(*tls.Conn); ok {
		raw = tc.NetConn()
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		_ = tc.SetNoDelay(true)
	}
	c := m.newConn(l, nc, l.Cfg.Proto, false, lim)
	m.wg.Add(1)
	go m.serveConn(c)
}

// dialCall is a connection attempt that concurrent senders share.
type dialCall struct {
	done chan struct{}
	c    *Conn
	err  error
}

// dialShared opens a connection for t, or waits for the attempt another
// sender to the same destination has already started: a destination that
// does not answer costs one attempt, not one per message.
func (m *Manager) dialShared(l *Listener, t Target) (*Conn, error) {
	key := streamCacheKey(l, t.Proto, t.Addr)
	call := &dialCall{done: make(chan struct{}), err: errDialFailed}
	if v, busy := m.dials.LoadOrStore(key, call); busy {
		other := v.(*dialCall)
		select {
		case <-other.done:
		case <-m.ctx.Done():
			return nil, ErrClosed
		}
		if other.err != nil {
			return nil, other.err
		}
		return other.c, nil
	}
	defer func() {
		m.dials.Delete(key)
		close(call.done)
	}()
	c, err := m.dial(l, t)
	call.c, call.err = c, err
	return c, err
}

// portWait is how long a connection from a fixed port waits for the port to
// be free, trying every portRetry.
const (
	portWait  = time.Second
	portRetry = 25 * time.Millisecond
)

func (m *Manager) dial(l *Listener, t Target) (*Conn, error) {
	// One deadline for the whole attempt: connect and TLS handshake.
	ctx, cancel := context.WithTimeout(m.ctx, m.timeouts().dial)
	defer cancel()
	if t.Proto == "SCTP" {
		nc, err := dialSCTP(ctx, l.Cfg.Addr.Addr(), t.Addr, 3*time.Second)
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
	nc, err := d.DialContext(ctx, "tcp", t.Addr.String())
	// From a fixed port there can be one connection to a peer at a time. One
	// that the peer has just closed keeps the port until the peer has
	// acknowledged our end of it, a round trip later.
	for end := time.Now().Add(portWait); l.Cfg.DialFromPort && errors.Is(err, syscall.EADDRNOTAVAIL) && time.Now().Before(end); {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(portRetry):
		}
		nc, err = d.DialContext(ctx, "tcp", t.Addr.String())
	}
	if err != nil {
		return nil, err
	}
	if t.Proto == "TLS" {
		tc := tls.Client(nc, m.clientTLS(l, t))
		if err := tc.HandshakeContext(ctx); err != nil {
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

// firstPending reports whether this is a connection a peer opened that has
// not yet delivered a SIP message (its first-message limit runs). A WebSocket
// client, whose handshake had its own deadline, may connect long before it
// has anything to say.
func (c *Conn) firstPending() bool { return c.inbound && !c.ws && !c.spoke.Load() }

// begun notes that a message has started to arrive: it has the message
// timeout to arrive whole.
func (c *Conn) begun() {
	if !c.firstPending() {
		_ = c.nc.SetReadDeadline(time.Now().Add(c.mgr.timeouts().message))
	}
}

// kept notes a keepalive: the peer is there. Between messages it may stay
// silent for the idle timeout again. A connection a peer opened that has
// not yet delivered a message has the first-message time again: RFC 5626
// §3.5.1 keepalives keep a flow, and a peer (a liveness check, say) may
// send them before it has anything to say.
func (c *Conn) kept() {
	d := c.mgr.idleTimeout()
	if c.firstPending() {
		d = c.mgr.firstMessage()
	}
	_ = c.nc.SetReadDeadline(time.Now().Add(d))
}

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
					c.kept()
				}
				pendingCRLF = !pendingCRLF
				continue
			}
			hdr.Write(line)
			break
		}
		if hdr.Len() == 0 {
			c.begun()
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
	if err := c.nc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	_, err := c.nc.Write(b)
	return err
}

func (m *Manager) serveConn(c *Conn) {
	defer m.wg.Done()
	defer c.Close()
	defer safe.Recover(m.log, "sip stream reader")
	// Closing the manager closes the connection, even one published after
	// Close went through the table.
	stop := context.AfterFunc(m.ctx, c.Close)
	defer stop()
	if tc, ok := c.nc.(*tls.Conn); ok && c.inbound {
		// tls.Server would shake hands on the first read, under the idle
		// timeout; a peer that stalls it is let go sooner.
		ctx, cancel := context.WithTimeout(m.ctx, m.timeouts().handshake)
		err := tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			m.log.Debug("tls handshake failed", "remote", c.remote.String(), "err", err)
			return
		}
	}
	var r *bufio.Reader
	for {
		wait := m.idleTimeout()
		if c.firstPending() {
			wait = m.firstMessage()
		}
		_ = c.nc.SetReadDeadline(time.Now().Add(wait))
		if r == nil {
			// The read buffer is made once the peer has sent something: a
			// connection opened and left silent costs little.
			var first [1]byte
			n, err := c.nc.Read(first[:])
			if err != nil {
				c.readFailed(err)
				return
			}
			r = bufio.NewReaderSize(io.MultiReader(bytes.NewReader(first[:n]), c.nc), 64<<10)
		}
		var data []byte
		var err error
		if c.ws {
			data, err = c.readWSMessage(r)
		} else {
			data, err = c.readStreamMessage(r)
		}
		if err != nil {
			c.readFailed(err)
			return
		}
		if len(data) == 0 || isKeepalive(data) {
			continue
		}
		m.deliverStream(c, data)
	}
}

func (c *Conn) readFailed(err error) {
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !c.closed.Load() {
		c.mgr.log.Debug("stream closed", "remote", c.remote.String(), "err", err)
	}
}

// deliverStream parses and hands on one message read from c. A panic while
// doing so ends that message only.
func (m *Manager) deliverStream(c *Conn, data []byte) {
	defer safe.Recover(m.log, "sip stream message")
	if m.mobileAway(c.local.Addr()) {
		return
	}
	c.rx.Add(1)
	c.lastUsed.Store(time.Now().UnixNano())
	m.Stats.RxMessages.Add(1)
	m.Stats.RxBytes.Add(uint64(len(data)))
	m.traceIt(false, c.proto, c.local, c.remote, data)
	msg, err := sip.ParseOwned(data)
	if err != nil {
		m.Stats.ParseErrors.Add(1)
		return
	}
	c.spoke.Store(true)
	msg.Recv = &sip.RecvInfo{Proto: c.proto, Src: c.remote, Local: c.local, Conn: c, Socket: c.l,
		Secure: c.proto == "TLS" || c.proto == "WSS"}
	if c.l != nil && c.l.Handler != nil {
		c.l.Handler(msg)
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
