// Package transport moves SIP messages over UDP, TCP, TLS and WebSocket.
//
// UDP listeners open one socket per worker with SO_REUSEPORT and read with
// recvmmsg batches, so the kernel spreads load across cores without a shared
// queue. Stream transports keep a connection table keyed by the remote
// address so responses and later requests reuse the connection a UE opened
// (RFC 3261 §18, RFC 5923 style reuse). Messages addressed to a listener in
// this process are delivered in memory without touching the kernel.
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/stripe"
)

// Errors.
var (
	ErrNoListener = errors.New("transport: no listener for destination")
	ErrClosed     = errors.New("transport: closed")
	// ErrUnwanted is returned by SendOn for a message that was no longer
	// wanted once there was a connection to send it on.
	ErrUnwanted = errors.New("transport: message no longer wanted")
	// ErrNoConn is returned by Post when no stream connection to the
	// destination is open: Post never opens one.
	ErrNoConn = errors.New("transport: no open connection to destination")
)

// Handler receives every parsed inbound message. It runs on the reader
// goroutine and must not block: whatever it sends goes out with Post, or
// from another goroutine.
type Handler func(m *sip.Message)

// TraceFunc observes raw traffic when tracing is enabled.
type TraceFunc func(out bool, proto string, local, remote netip.AddrPort, data []byte)

// ListenerConfig describes one listening socket group.
type ListenerConfig struct {
	Name      string         // label for metrics and the console
	Proto     string         // "UDP", "TCP", "TLS", "WS", "WSS"
	Addr      netip.AddrPort // bind address
	Advertise string         // host written into Via/Record-Route/Contact (default: bind IP)
	AdvPort   int            // advertised port (default: bind port)
	Workers   int            // UDP sockets sharing the port (SO_REUSEPORT)
	TLS       *tls.Config
	DSCP      int
	// DialFromPort makes outgoing TCP connections use the listener's own
	// port: a P-CSCF's protected client port (TS 33.203), or its SIP port
	// when the firewall towards the handsets only lets traffic to that
	// port back in.
	DialFromPort bool
	// ReplyToSource identifies negotiated UDP flows whose replies must use
	// the observed peer port even when the Via advertises a different one.
	ReplyToSource func(local, peer netip.AddrPort) bool
	// Answers, when set, reports whether a response can be the answer to a
	// request that went from here to peer, by the way that it has come.
	Answers func(peer netip.AddrPort, resp *sip.Message) bool
}

// Listener is an open socket group.
type Listener struct {
	Cfg     ListenerConfig
	Handler Handler

	mgr    *Manager
	udp    []*net.UDPConn
	stream net.Listener
	rr     atomic.Uint32
	closed atomic.Bool
}

// Proto returns the upper-case transport.
func (l *Listener) Proto() string { return l.Cfg.Proto }

// Host returns the advertised host (IPv6 literals bracketed).
func (l *Listener) Host() string {
	if l.Cfg.Advertise != "" {
		return sip.BracketHost(l.Cfg.Advertise)
	}
	return sip.BracketHost(l.Cfg.Addr.Addr().Unmap().String())
}

// Port returns the advertised port.
func (l *Listener) Port() int {
	if l.Cfg.AdvPort != 0 {
		return l.Cfg.AdvPort
	}
	return int(l.Cfg.Addr.Port())
}

// LocalAddr returns the bind address.
func (l *Listener) LocalAddr() netip.AddrPort { return l.Cfg.Addr }

// URI returns a sip: URI for this listener with ;transport when not UDP.
func (l *Listener) URI(user string, lr bool) string {
	var b strings.Builder
	b.WriteString("sip:")
	if user != "" {
		b.WriteString(user)
		b.WriteByte('@')
	}
	b.WriteString(sip.HostPort(l.Host(), l.Port()))
	if p := l.Cfg.Proto; p != "UDP" {
		b.WriteString(";transport=")
		b.WriteString(strings.ToLower(p))
	}
	if lr {
		b.WriteString(";lr")
	}
	return b.String()
}

// Target is where a message is sent.
type Target struct {
	Proto     string // "UDP", "TCP", "TLS", "WS", "WSS"
	Addr      netip.AddrPort
	Conn      *Conn // stream connection to reuse, optional
	ExactConn bool  // send only on Conn (a registered phone flow), even when its address is reused
	Loopback  bool  // the peer is a co-located function (delivery is reliable)
	// Here says that the address means this process's own function even while
	// another node holds it (SetAway): the function still has the call.
	Here bool
	// ServerName is the host name Addr was resolved from, if any: the
	// name a TLS server's certificate is checked against (SetTLSClient).
	ServerName string
}

// IsReliable reports whether delivery to the target cannot lose messages.
func (t Target) IsReliable() bool { return t.Loopback || Reliable(t.Proto) }

func (t Target) String() string { return strings.ToLower(t.Proto) + ":" + t.Addr.String() }

// Reliable reports whether the transport is reliable.
func Reliable(proto string) bool { return proto != "UDP" }

// Stats are transport counters (striped: every core updates them).
type Stats struct {
	RxMessages, TxMessages, RxBytes, TxBytes, ParseErrors, SendErrors, Loopback stripe.Counter
}

// Manager owns every listener and stream connection.
type Manager struct {
	mobilePair [2]netip.Addr // immutable after startup, see GuardMobilePair
	log        *slog.Logger
	mu         sync.RWMutex
	listeners  []*Listener
	local      map[localKey]*Listener
	localRO    atomic.Pointer[map[localKey]*Listener] // read without locking
	away       atomic.Pointer[[]netip.Addr]           // SetAway
	conns      sync.Map                               // streamKey -> *Conn (outbound + inbound)
	Stats      Stats

	trace   atomic.Pointer[TraceFunc]
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	idle    atomic.Int64 // nanoseconds an idle stream connection is kept
	maxSize int

	// dials are the stream connections being opened, so that concurrent
	// senders to one destination share one attempt (streamKey -> *dialCall).
	dials sync.Map
	// tlsClient decides how a TLS server this node connects to is checked.
	tlsClient atomic.Pointer[TLSClientFunc]
	// limits bounds the stream connections peers open (SetStreamLimits).
	limits connLimits
	// origins says which web pages may open a WebSocket (SetWebOrigins).
	origins atomic.Pointer[func(listener string) []string]
	// tmo, when set, replaces defaultTimeouts.
	tmo *streamTimeouts
}

type localKey struct {
	proto string
	addr  netip.AddrPort
}

// DefaultIdleTimeout is how long an idle stream connection is kept unless
// SetIdleTimeout says otherwise. A registered phone's connection carries
// its calls, so it is kept for as long as a registration usually lasts.
const DefaultIdleTimeout = time.Hour

// NewManager creates a transport manager.
func NewManager(log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{log: log.With("component", "transport"), local: map[localKey]*Listener{}, ctx: ctx, cancel: cancel,
		maxSize: 65535}
	m.idle.Store(int64(DefaultIdleTimeout))
	m.limits.init()
	return m
}

// SetIdleTimeout sets how long an idle stream connection is kept (0 or
// less: DefaultIdleTimeout). It applies from each connection's next read.
func (m *Manager) SetIdleTimeout(d time.Duration) {
	if d <= 0 {
		d = DefaultIdleTimeout
	}
	m.idle.Store(int64(d))
}

func (m *Manager) idleTimeout() time.Duration {
	if d := time.Duration(m.idle.Load()); d > 0 {
		return d
	}
	return DefaultIdleTimeout
}

// SetTrace installs (or with nil removes) the raw traffic observer.
func (m *Manager) SetTrace(f TraceFunc) {
	if f == nil {
		m.trace.Store(nil)
		return
	}
	m.trace.Store(&f)
}

func (m *Manager) traceIt(out bool, proto string, local, remote netip.AddrPort, data []byte) {
	if p := m.trace.Load(); p != nil {
		(*p)(out, proto, local, remote, data)
	}
}

// Listeners returns the open listeners.
func (m *Manager) Listeners() []*Listener {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]*Listener(nil), m.listeners...)
}

// IsLocal returns the listener of this process at an address, if there is
// one and the address is here (SetAway).
func (m *Manager) IsLocal(proto string, addr netip.AddrPort) *Listener {
	if m.isAway(addr.Addr()) {
		return nil
	}
	return m.listenerAt(proto, addr)
}

// AwayListener returns the listener of this process at an address that another
// node holds now, if there is one.
func (m *Manager) AwayListener(proto string, addr netip.AddrPort) *Listener {
	if !m.isAway(addr.Addr()) {
		return nil
	}
	return m.listenerAt(proto, addr)
}

// IsAway reports whether another node holds an address now (SetAway).
func (m *Manager) IsAway(ip netip.Addr) bool { return m.isAway(ip) }

func (m *Manager) isAway(ip netip.Addr) bool {
	away := m.away.Load()
	return away != nil && slices.Contains(*away, ip.Unmap())
}

func (m *Manager) listenerAt(proto string, addr netip.AddrPort) *Listener {
	if p := m.localRO.Load(); p != nil {
		return (*p)[localKey{proto, addr}]
	}
	return nil
}

// function returns the co-located function's listener that a target names, or
// nil when the message goes over the network.
func (m *Manager) function(t Target) *Listener {
	if t.ExactConn || t.Conn != nil || !t.Here && m.isAway(t.Addr.Addr()) {
		return nil
	}
	if l := m.listenerAt(t.Proto, t.Addr); l != nil && l.Handler != nil {
		return l
	}
	return nil
}

// SetAway names the addresses that this process listens on but another node
// holds now: floating addresses it stands by for (package failover). What it
// sends there goes over the network to that node, not to its own functions,
// which know nothing of the calls and phones of the address.
func (m *Manager) SetAway(addrs []netip.Addr) {
	away := slices.Clone(addrs)
	m.away.Store(&away)
}

// GuardMobilePair binds incoming network traffic to the same ownership
// decision as local routing. Set before opening any listener. An address
// can already be on the interface while the second one is being acquired.
func (m *Manager) GuardMobilePair(v4, v6 netip.Addr) {
	m.mobilePair = [2]netip.Addr{v4.Unmap(), v6.Unmap()}
}

func (m *Manager) mobileAway(ip netip.Addr) bool {
	pair := m.mobilePair
	if !pair[0].IsValid() || ip.Unmap() != pair[0] && ip.Unmap() != pair[1] {
		return false
	}
	away := m.away.Load()
	return away != nil && (slices.Contains(*away, pair[0]) || slices.Contains(*away, pair[1]))
}

// publishLocal snapshots the local address map (caller holds mu).
func (m *Manager) publishLocal() {
	cp := make(map[localKey]*Listener, len(m.local))
	for k, v := range m.local {
		cp[k] = v
	}
	m.localRO.Store(&cp)
}

// Listen opens a listener; h receives its messages.
func (m *Manager) Listen(cfg ListenerConfig, h Handler) (*Listener, error) {
	cfg.Proto = strings.ToUpper(cfg.Proto)
	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}
	l := &Listener{Cfg: cfg, Handler: h, mgr: m}
	switch cfg.Proto {
	case "UDP":
		lc := net.ListenConfig{Control: reusePortControl(cfg.DSCP)}
		for i := 0; i < cfg.Workers; i++ {
			pc, err := lc.ListenPacket(m.ctx, udpNet(cfg.Addr), cfg.Addr.String())
			if err != nil {
				l.close()
				return nil, fmt.Errorf("listen udp %s: %w", cfg.Addr, err)
			}
			c := pc.(*net.UDPConn)
			_ = c.SetReadBuffer(8 << 20)
			_ = c.SetWriteBuffer(8 << 20)
			l.udp = append(l.udp, c)
			if cfg.Addr.Port() == 0 && i == 0 {
				// An ephemeral port: pin the rest of the group to it.
				cfg.Addr = c.LocalAddr().(*net.UDPAddr).AddrPort()
				l.Cfg.Addr = netip.AddrPortFrom(cfg.Addr.Addr(), cfg.Addr.Port())
			}
		}
		for _, c := range l.udp {
			m.wg.Add(1)
			go m.readUDP(l, c)
		}
	case "TCP", "TLS":
		lc := net.ListenConfig{Control: reuseAddrControl(cfg.DSCP)}
		if cfg.DialFromPort {
			// Connections dialled from this port bind it again, which a
			// listening socket only allows when it shares the port too.
			lc.Control = reusePortControl(cfg.DSCP)
		}
		ln, err := lc.Listen(m.ctx, tcpNet(cfg.Addr), cfg.Addr.String())
		if err != nil {
			return nil, fmt.Errorf("listen %s %s: %w", strings.ToLower(cfg.Proto), cfg.Addr, err)
		}
		if cfg.Addr.Port() == 0 {
			l.Cfg.Addr = ln.Addr().(*net.TCPAddr).AddrPort()
		}
		if cfg.Proto == "TLS" {
			if cfg.TLS == nil {
				ln.Close()
				return nil, errors.New("tls listener without certificate")
			}
			ln = tls.NewListener(ln, cfg.TLS)
		}
		l.stream = ln
		m.wg.Add(1)
		go m.acceptLoop(l)
	case "WS", "WSS":
		ln, err := m.listenWS(l)
		if err != nil {
			return nil, err
		}
		l.stream = ln
	case "SCTP":
		ln, err := listenSCTP(cfg.Addr)
		if err != nil {
			return nil, fmt.Errorf("listen sctp %s: %w", cfg.Addr, err)
		}
		if cfg.Addr.Port() == 0 {
			if ta, ok := ln.Addr().(*net.TCPAddr); ok {
				l.Cfg.Addr = netip.AddrPortFrom(cfg.Addr.Addr(), uint16(ta.Port))
			}
		}
		l.stream = ln
		m.wg.Add(1)
		go m.acceptLoop(l)
	default:
		return nil, fmt.Errorf("unsupported transport %q", cfg.Proto)
	}
	m.mu.Lock()
	m.listeners = append(m.listeners, l)
	m.local[localKey{cfg.Proto, l.Cfg.Addr}] = l
	if l.Cfg.Addr.Addr().IsUnspecified() {
		// Reachable through loopback as well.
		lo := netip.MustParseAddr("127.0.0.1")
		if l.Cfg.Addr.Addr().Is6() && !l.Cfg.Addr.Addr().Is4In6() {
			lo = netip.IPv6Loopback()
		}
		m.local[localKey{cfg.Proto, netip.AddrPortFrom(lo, l.Cfg.Addr.Port())}] = l
	}
	m.publishLocal()
	m.mu.Unlock()
	m.log.Info("listening", "name", cfg.Name, "proto", cfg.Proto, "addr", l.Cfg.Addr.String(), "workers", len(l.udp))
	return l, nil
}

func udpNet(a netip.AddrPort) string {
	if a.Addr().Is4() || a.Addr().Is4In6() {
		return "udp4"
	}
	if a.Addr().IsUnspecified() {
		return "udp"
	}
	return "udp6"
}

func tcpNet(a netip.AddrPort) string {
	if a.Addr().Is4() || a.Addr().Is4In6() {
		return "tcp4"
	}
	if a.Addr().IsUnspecified() {
		return "tcp"
	}
	return "tcp6"
}

func reusePortControl(dscp int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			if serr == nil {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			}
			if dscp > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, dscp<<2)
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, dscp<<2)
			}
		})
		if err != nil {
			return err
		}
		if serr != nil {
			return serr
		}
		return failover.BindControl(network, address, c)
	}
}

func reuseAddrControl(dscp int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			if dscp > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, dscp<<2)
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, dscp<<2)
			}
		})
		if err != nil {
			return err
		}
		if serr != nil {
			return serr
		}
		return failover.BindControl(network, address, c)
	}
}

// batchReader abstracts ipv4/ipv6 ReadBatch.
type batchReader interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

type v6reader struct{ *ipv6.PacketConn }

func (r v6reader) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	return r.PacketConn.ReadBatch(ms, flags)
}

const batchSize = 32

// Reserve the descriptors up front, but start each reader with just one
// full-size datagram. Each full read doubles the next batch up to 32.
// Keep those buffers for later bursts without resizing any live slot.
func growUDPBatch(msgs []ipv4.Message) []ipv4.Message {
	old := len(msgs)
	msgs = msgs[:min(cap(msgs), max(1, 2*old))]
	for i := old; i < len(msgs); i++ {
		msgs[i].Buffers = [][]byte{make([]byte, 1<<16)}
	}
	return msgs
}

func (m *Manager) readUDP(l *Listener, c *net.UDPConn) {
	defer m.wg.Done()
	local := l.Cfg.Addr
	var br batchReader
	if local.Addr().Is4() || local.Addr().Is4In6() {
		br = ipv4.NewPacketConn(c)
	} else {
		br = v6reader{ipv6.NewPacketConn(c)}
	}
	m.readDatagrams(l, c, br)
}

func (m *Manager) readDatagrams(l *Listener, c *net.UDPConn, br batchReader) {
	local := l.Cfg.Addr
	msgs := growUDPBatch(make([]ipv4.Message, 0, batchSize))
	for {
		n, err := br.ReadBatch(msgs, 0)
		if err != nil {
			if l.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			m.log.Warn("udp read", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		for i := 0; i < n; i++ {
			msg := &msgs[i]
			ua, ok := msg.Addr.(*net.UDPAddr)
			if !ok || msg.N == 0 {
				continue
			}
			src := ua.AddrPort()
			m.deliverDatagram(l, local, netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), msg.Buffers[0][:msg.N], c)
		}
		if n == len(msgs) && n < batchSize {
			msgs = growUDPBatch(msgs)
		}
	}
}

func isKeepalive(b []byte) bool {
	for _, c := range b {
		if c != '\r' && c != '\n' && c != ' ' && c != 0 {
			return false
		}
	}
	return true
}

func (m *Manager) deliverDatagram(l *Listener, local, src netip.AddrPort, data []byte, sock *net.UDPConn) {
	// A panic while parsing or handling one datagram ends that datagram
	// only: the reader serves every peer of the listener.
	defer safe.Recover(m.log, "sip udp message")
	if m.mobileAway(local.Addr()) || isKeepalive(data) {
		return
	}
	if data[0] < 'A' { // STUN (RFC 5389) and other binary traffic
		if len(data) >= 20 && data[0] == 0 && data[1] == 1 {
			if resp := stunBindingResponse(data, src); resp != nil {
				_, _ = sock.WriteToUDPAddrPort(resp, src)
			}
		}
		return
	}
	m.Stats.RxMessages.Add(1)
	m.Stats.RxBytes.Add(uint64(len(data)))
	m.traceIt(false, "UDP", local, src, data)
	buf := make([]byte, len(data))
	copy(buf, data)
	msg, err := sip.ParseOwned(buf)
	if err != nil {
		m.Stats.ParseErrors.Add(1)
		m.log.Debug("unparseable datagram", "src", src.String(), "err", err)
		return
	}
	msg.Recv = &sip.RecvInfo{Proto: "UDP", Src: src, Local: local, Socket: l}
	l.Handler(msg)
}

// IsLoopback reports whether a target is a function in this process.
func (m *Manager) IsLoopback(t Target) bool {
	return m.function(t) != nil
}

// Send serialises and sends a message from listener l. It reports whether
// delivery is reliable (stream or in-process), which tells the transaction
// layer whether to retransmit.
func (m *Manager) Send(l *Listener, msg *sip.Message, t Target) (bool, error) {
	if l == nil {
		return false, ErrNoListener
	}
	if t.Proto == "" {
		t.Proto = l.Cfg.Proto
	}
	// In-process delivery to a co-located function. A message bound to a
	// connection (a response to a request that came over one) belongs on
	// that connection, even when the address it would be re-sent to after
	// the connection closes names a listener of this process.
	if dst := m.function(t); dst != nil {
		m.Stats.Loopback.Add(1)
		m.Stats.TxMessages.Add(1)
		c := msg.Clone()
		c.Recv = &sip.RecvInfo{Proto: t.Proto, Src: netip.AddrPortFrom(l.Cfg.Addr.Addr(), l.Cfg.Addr.Port()), Local: dst.Cfg.Addr, Socket: dst, Loopback: true}
		if m.trace.Load() != nil {
			data := c.Bytes()
			m.traceIt(true, t.Proto, l.Cfg.Addr, t.Addr, data)
			m.traceIt(false, t.Proto, dst.Cfg.Addr, l.Cfg.Addr, data)
		}
		if c.Method == sip.MethodAck {
			// It is only noted here, before anything can come that is sent
			// after it, and dealt with elsewhere (txn.Layer.Receive).
			safe.Run(m.log, "sip ACK in process", func() { dst.Handler(c) })
			return true, nil
		}
		gopool.Default.Go(func() { dst.Handler(c) })
		return true, nil
	}
	buf := getBuf()
	b := msg.AppendTo((*buf)[:0])
	err := m.SendBytes(l, b, t)
	*buf = b
	putBuf(buf)
	return Reliable(t.Proto), err
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 0, 4096); return &b }}

func getBuf() *[]byte { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) {
	if cap(*b) <= 64<<10 {
		bufPool.Put(b)
	}
}

// SendBytes sends a serialised message.
func (m *Manager) SendBytes(l *Listener, b []byte, t Target) error {
	_, err := m.SendOn(l, b, t, nil)
	return err
}

// SendOn is SendBytes that also returns the stream connection the message
// went on, nil for a datagram. A stream takes a message that its peer never
// reads: Conn.OnClose tells when the connection has gone. Opening a
// connection can take seconds: wanted, if set, is asked once there is one,
// before anything is written.
func (m *Manager) SendOn(l *Listener, b []byte, t Target, wanted func() bool) (*Conn, error) {
	m.Stats.TxMessages.Add(1)
	m.Stats.TxBytes.Add(uint64(len(b)))
	switch t.Proto {
	case "UDP":
		if len(l.udp) == 0 {
			return nil, ErrNoListener
		}
		c := l.udp[int(l.rr.Add(1))%len(l.udp)]
		dst := t.Addr
		if l.Cfg.Addr.Addr().Is6() && dst.Addr().Is4() && !l.Cfg.Addr.Addr().Is4In6() {
			dst = netip.AddrPortFrom(netip.AddrFrom16(dst.Addr().As16()), dst.Port())
		}
		m.traceIt(true, "UDP", l.Cfg.Addr, t.Addr, b)
		if _, err := c.WriteToUDPAddrPort(b, dst); err != nil {
			m.Stats.SendErrors.Add(1)
			return nil, err
		}
		return nil, nil
	case "TCP", "TLS", "WS", "WSS", "SCTP":
		conn := t.Conn
		if t.ExactConn && (conn == nil || conn.Closed()) {
			m.Stats.SendErrors.Add(1)
			return nil, ErrClosed
		}
		if !t.ExactConn && (conn == nil || conn.closed.Load()) {
			conn = m.connFor(l, t)
		}
		if conn != nil {
			m.traceIt(true, t.Proto, conn.local, conn.remote, b)
			err := conn.write(b)
			if err == nil {
				return conn, nil
			}
			if t.ExactConn || errors.Is(err, os.ErrDeadlineExceeded) {
				m.Stats.SendErrors.Add(1)
				return nil, err
			}
			// The peer had closed the connection while it was not in use,
			// which shows only now. The message goes on a new one.
		}
		if t.Proto == "WS" || t.Proto == "WSS" {
			m.Stats.SendErrors.Add(1)
			return nil, fmt.Errorf("transport: no websocket connection to %s", t.Addr)
		}
		conn, err := m.dialShared(l, t)
		if err != nil {
			m.Stats.SendErrors.Add(1)
			return nil, err
		}
		if wanted != nil && !wanted() {
			return nil, ErrUnwanted
		}
		m.traceIt(true, t.Proto, conn.local, conn.remote, b)
		if err := conn.write(b); err != nil {
			m.Stats.SendErrors.Add(1)
			return nil, err
		}
		return conn, nil
	}
	return nil, fmt.Errorf("transport: unsupported protocol %q", t.Proto)
}

// Post sends a serialised message without making the caller wait on the
// network. The transport's readers, which serve every peer of a listener,
// send this way (an ACK, a repeated response), and so does anything they
// call: one peer that does not read, or a destination that does not
// answer a connection attempt, must not stop a reader. A datagram goes out
// at once. A stream message is queued on a connection to t that is already
// open and written by that connection's own writer; Post never opens a
// connection (ErrNoConn), so the message is lost as a datagram can be,
// and the transaction layer recovers from that as it does from a loss.
func (m *Manager) Post(l *Listener, b []byte, t Target) error {
	if l == nil {
		return ErrNoListener
	}
	if t.Proto == "" {
		t.Proto = l.Cfg.Proto
	}
	switch t.Proto {
	case "TCP", "TLS", "WS", "WSS", "SCTP":
	default:
		return m.SendBytes(l, b, t)
	}
	conn := t.Conn
	if t.ExactConn && (conn == nil || conn.Closed()) {
		m.Stats.SendErrors.Add(1)
		return ErrClosed
	}
	if !t.ExactConn && (conn == nil || conn.closed.Load()) {
		conn = m.connFor(l, t)
	}
	if conn == nil {
		m.Stats.SendErrors.Add(1)
		return ErrNoConn
	}
	m.Stats.TxMessages.Add(1)
	m.Stats.TxBytes.Add(uint64(len(b)))
	m.traceIt(true, t.Proto, conn.local, conn.remote, b)
	if err := conn.post(b); err != nil {
		m.Stats.SendErrors.Add(1)
		return err
	}
	return nil
}

// SelectListener picks a listener for a destination: the preferred one when
// it matches the protocol and address family, otherwise the first listener
// of that protocol in the given set.
func SelectListener(set []*Listener, proto string, dst netip.Addr) *Listener {
	proto = strings.ToUpper(proto)
	var fallback *Listener
	for _, l := range set {
		if l.Cfg.Proto != proto && !(proto == "WSS" && l.Cfg.Proto == "WS") {
			continue
		}
		la := l.Cfg.Addr.Addr()
		if !dst.IsValid() || la.IsUnspecified() && (la.Is6() == dst.Is6() || la.Is4In6() || la.Is6()) ||
			la.Unmap().Is4() == dst.Unmap().Is4() {
			return l
		}
		if fallback == nil {
			fallback = l
		}
	}
	return fallback
}

// Close stops every listener and connection.
func (m *Manager) Close() {
	m.cancel()
	m.mu.Lock()
	ls := m.listeners
	m.listeners = nil
	m.mu.Unlock()
	for _, l := range ls {
		l.close()
	}
	m.conns.Range(func(k, v any) bool { v.(*Conn).Close(); return true })
	m.wg.Wait()
}

// CloseListener closes one listener (used when configuration changes).
func (m *Manager) CloseListener(l *Listener) {
	m.mu.Lock()
	out := m.listeners[:0]
	for _, x := range m.listeners {
		if x != l {
			out = append(out, x)
		}
	}
	m.listeners = out
	for k, v := range m.local {
		if v == l {
			delete(m.local, k)
		}
	}
	m.publishLocal()
	m.mu.Unlock()
	l.close()
}

func (l *Listener) close() {
	l.closed.Store(true)
	for _, c := range l.udp {
		c.Close()
	}
	if l.stream != nil {
		l.stream.Close()
	}
}

// ConnInfo describes a stream connection for the console.
type ConnInfo struct {
	Proto    string    `json:"proto"`
	Local    string    `json:"local"`
	Remote   string    `json:"remote"`
	Inbound  bool      `json:"inbound"`
	Opened   time.Time `json:"opened"`
	LastUsed time.Time `json:"last_used"`
	RxMsgs   uint64    `json:"rx_messages"`
	TxMsgs   uint64    `json:"tx_messages"`
}

// Connections lists open stream connections.
func (m *Manager) Connections() []ConnInfo {
	var out []ConnInfo
	m.conns.Range(func(k, v any) bool {
		c := v.(*Conn)
		out = append(out, ConnInfo{Proto: c.proto, Local: c.local.String(), Remote: c.remote.String(), Inbound: c.inbound,
			Opened: c.opened, LastUsed: time.Unix(0, c.lastUsed.Load()), RxMsgs: c.rx.Load(), TxMsgs: c.tx.Load()})
		return true
	})
	return out
}
