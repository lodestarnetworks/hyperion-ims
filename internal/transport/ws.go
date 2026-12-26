package transport

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// SIP over WebSocket (RFC 7118) for WebRTC clients: an RFC 6455 server with
// the "sip" subprotocol, one SIP message per WebSocket message.

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// maxWSHandshake bounds the HTTP request that opens a WebSocket: a
// browser's is well under 2 KB.
const maxWSHandshake = 16 << 10

// RFC 6455 §7.4.1 status codes this server closes with.
const (
	wsProtocolError = 1002
	wsTooBig        = 1009
)

var errWSProtocol = errors.New("websocket: protocol error")

func (m *Manager) listenWS(l *Listener) (net.Listener, error) {
	lc := net.ListenConfig{Control: reuseAddrControl(l.Cfg.DSCP)}
	ln, err := lc.Listen(m.ctx, tcpNet(l.Cfg.Addr), l.Cfg.Addr.String())
	if err != nil {
		return nil, err
	}
	if l.Cfg.Addr.Port() == 0 {
		l.Cfg.Addr = ln.Addr().(*net.TCPAddr).AddrPort()
	}
	if l.Cfg.Proto == "WSS" {
		if l.Cfg.TLS == nil {
			ln.Close()
			return nil, errors.New("wss listener without certificate")
		}
		ln = tls.NewListener(ln, l.Cfg.TLS)
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		var backoff acceptBackoff
		for {
			nc, err := ln.Accept()
			if err != nil {
				if l.closed.Load() || errors.Is(err, net.ErrClosed) {
					return
				}
				backoff.wait(m.log, l.Cfg.Name, err)
				continue
			}
			backoff.reset()
			lim := m.limits.admit(m.log, addrPortOf(nc.RemoteAddr()).Addr())
			if !lim.ok {
				nc.Close()
				continue
			}
			m.wg.Add(1)
			go m.wsHandshake(l, nc, lim)
		}
	}()
	return ln, nil
}

func (m *Manager) wsHandshake(l *Listener, nc net.Conn, lim limitSlot) {
	defer m.wg.Done()
	upgraded := false
	defer func() {
		if !upgraded {
			nc.Close()
			m.limits.release(lim)
		}
	}()
	defer safe.Recover(m.log, "websocket handshake")
	stop := context.AfterFunc(m.ctx, func() { nc.Close() })
	defer stop()
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	// The request is read through a limit: a client that sends more
	// headers than any browser does is let go.
	r := bufio.NewReaderSize(&io.LimitedReader{R: nc, N: maxWSHandshake}, 4096)
	req, err := http.ReadRequest(r)
	if err != nil {
		return
	}
	fail := func(status, extra string) {
		_, _ = io.WriteString(nc, "HTTP/1.1 "+status+"\r\n"+extra+"Connection: close\r\nContent-Length: 0\r\n\r\n")
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || req.Header.Get("Sec-WebSocket-Key") == "" {
		fail("426 Upgrade Required", "")
		return
	}
	if req.Header.Get("Sec-WebSocket-Version") != "13" {
		// The one version there is (RFC 6455 §4.2.2, §4.4).
		fail("426 Upgrade Required", "Sec-WebSocket-Version: 13\r\n")
		return
	}
	if o := req.Header.Get("Origin"); o != "" && !originAllowed(m.webOrigins(l.Cfg.Name), o) {
		// A page from another site, opened in a user's browser (RFC 6455
		// §10.2).
		fail("403 Forbidden", "")
		return
	}
	sipProto := false
	for _, v := range req.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), "sip") {
				sipProto = true
			}
		}
	}
	if !sipProto {
		fail("400 Bad Request", "")
		return
	}
	sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID))
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\nSec-WebSocket-Protocol: sip\r\n\r\n"
	if _, err := io.WriteString(nc, resp); err != nil {
		return
	}
	_ = nc.SetDeadline(time.Time{})
	// What the client sent after its request was read with it: it comes
	// first, then the connection itself (no longer limited).
	early, _ := r.Peek(r.Buffered())
	pc := &prefixConn{Conn: nc, early: append([]byte(nil), early...)}
	c := m.newConn(l, pc, l.Cfg.Proto, true, lim)
	upgraded = true
	m.wg.Add(1)
	go m.serveConn(c)
}

// SetWebOrigins installs what says, for each WebSocket listener by name,
// which web sites' pages may connect: their origins, such as
// "https://phone.example.com" (RFC 6454). An empty list, or no function,
// lets pages from any site connect. Clients other than browsers send no
// Origin and are not affected (RFC 6455 §10.2).
func (m *Manager) SetWebOrigins(f func(listener string) []string) {
	if f == nil {
		m.origins.Store(nil)
		return
	}
	m.origins.Store(&f)
}

func (m *Manager) webOrigins(listener string) []string {
	if f := m.origins.Load(); f != nil {
		return (*f)(listener)
	}
	return nil
}

// originAllowed reports whether a page from origin may connect: any when
// no origins are configured.
func originAllowed(allowed []string, origin string) bool {
	if len(allowed) == 0 {
		return true
	}
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	for _, a := range allowed {
		a = strings.TrimSuffix(strings.TrimSpace(a), "/")
		if a == "*" || strings.EqualFold(a, origin) {
			return true
		}
	}
	return false
}

// prefixConn is a connection whose first bytes were read already.
type prefixConn struct {
	net.Conn
	early []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.early) > 0 {
		n := copy(b, p.early)
		p.early = p.early[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// readWSMessage reads one WebSocket message, answering the control frames
// that come before or within it. It enforces what RFC 6455 asks of a
// server: client frames are masked (§5.1), no extension was negotiated so
// the RSV bits are clear (§5.2), control frames are whole and at most 125
// bytes (§5.5), and a fragmented message starts with a text or binary
// frame and is not interleaved with another (§5.4). The message, all its
// fragments together, is at most the largest SIP message (§7.4.1: 1009).
func (c *Conn) readWSMessage(r *bufio.Reader) ([]byte, error) {
	var msg []byte
	started := false
	for {
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0f
		masked := h[1]&0x80 != 0
		control := op&0x8 != 0
		n := uint64(h[1] & 0x7f)
		if h[0]&0x70 != 0 || !masked || control && (!fin || n > 125) {
			return nil, c.wsFail(wsProtocolError, errWSProtocol)
		}
		if !control && !started {
			c.begun() // the whole message, every fragment, within the message limit
		}
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if !control && n > uint64(c.mgr.maxSize-len(msg)) {
			return nil, c.wsFail(wsTooBig, errTooLarge)
		}
		var mask [4]byte
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return nil, err
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
		switch op {
		case 0x8:
			c.control(0x8, payload)
			return nil, io.EOF
		case 0x9:
			c.control(0xA, payload)
			if !started {
				c.kept()
			}
			continue
		case 0xA:
			if !started {
				c.kept()
			}
			continue
		case 0x0:
			if !started {
				return nil, c.wsFail(wsProtocolError, errWSProtocol) // a continuation of nothing
			}
		case 0x1, 0x2:
			if started {
				return nil, c.wsFail(wsProtocolError, errWSProtocol) // a new message inside another
			}
			started = true
		default:
			return nil, c.wsFail(wsProtocolError, errWSProtocol)
		}
		msg = append(msg, payload...)
		if fin {
			return msg, nil
		}
	}
}

// control sends a control frame: the answer to a ping or a close.
func (c *Conn) control(op byte, payload []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = writeWSFrame(c.nc, op, payload)
}

// wsFail closes the WebSocket with a status code (RFC 6455 §7.1.5) and
// returns err, which ends the connection.
func (c *Conn) wsFail(code uint16, err error) error {
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], code)
	c.control(0x8, p[:])
	return err
}

func writeWSFrame(w io.Writer, op byte, payload []byte) error {
	var hdr [10]byte
	hdr[0] = 0x80 | op
	n := len(payload)
	hl := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 0xffff:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:], uint16(n))
		hl = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
		hl = 10
	}
	if _, err := w.Write(hdr[:hl]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
