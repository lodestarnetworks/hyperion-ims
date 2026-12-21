package transport

import (
	"bufio"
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
)

// SIP over WebSocket (RFC 7118) for WebRTC clients: an RFC 6455 server with
// the "sip" subprotocol, one SIP message per WebSocket message.

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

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
		for {
			nc, err := ln.Accept()
			if err != nil {
				if l.closed.Load() || errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go m.wsHandshake(l, nc)
		}
	}()
	return ln, nil
}

func (m *Manager) wsHandshake(l *Listener, nc net.Conn) {
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReaderSize(nc, 64<<10)
	req, err := http.ReadRequest(r)
	if err != nil {
		nc.Close()
		return
	}
	fail := func(code int, text string) {
		_, _ = io.WriteString(nc, "HTTP/1.1 "+text+"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		nc.Close()
		_ = code
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || req.Header.Get("Sec-WebSocket-Key") == "" {
		fail(426, "426 Upgrade Required")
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
		fail(400, "400 Bad Request")
		return
	}
	sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID))
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\nSec-WebSocket-Protocol: sip\r\n\r\n"
	if _, err := io.WriteString(nc, resp); err != nil {
		nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Time{})
	c := m.newConn(l, nc, l.Cfg.Proto, true)
	c.ws = true
	m.wg.Add(1)
	go m.serveWS(c, r)
}

func (m *Manager) serveWS(c *Conn, r *bufio.Reader) {
	// serveConn creates its own reader; hand over any bytes already buffered.
	c.nc = &prefixConn{Conn: c.nc, r: r}
	m.serveConn(c)
}

type prefixConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (c *Conn) readWSMessage(r *bufio.Reader) ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0f
		masked := h[1]&0x80 != 0
		n := uint64(h[1] & 0x7f)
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
		if n > uint64(c.mgr.maxSize) {
			return nil, errTooLarge
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(r, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
		switch op {
		case 0x8:
			c.wmu.Lock()
			_ = writeWSFrame(c.nc, 0x8, payload)
			c.wmu.Unlock()
			return nil, io.EOF
		case 0x9:
			c.wmu.Lock()
			_ = writeWSFrame(c.nc, 0xA, payload)
			c.wmu.Unlock()
			continue
		case 0xA:
			continue
		case 0x0, 0x1, 0x2:
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, errors.New("websocket: unknown opcode")
		}
	}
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
