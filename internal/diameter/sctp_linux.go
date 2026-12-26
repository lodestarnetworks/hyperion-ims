//go:build linux

package diameter

import (
	"errors"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ishidawataru/sctp"
)

// ppidDiameter is the SCTP payload protocol identifier for Diameter (RFC 6733 §2.1).
const ppidDiameter = 46

// sctpConn writes each Diameter message as one SCTP message with PPID 46.
//
// The library's socket is blocking and has no deadlines (its SetDeadline
// methods fail), so a peer that stopped reading held the writer, and every
// writer queued behind it, for good. A write deadline here becomes the
// socket's send timeout instead: a send still waiting for buffer space
// when it expires fails with EAGAIN, and the peer is closed.
type sctpConn struct{ *sctp.SCTPConn }

func (c sctpConn) Write(b []byte) (int, error) {
	return c.SCTPWrite(b, &sctp.SndRcvInfo{Stream: 0, PPID: ppidDiameter})
}

// SetWriteDeadline bounds each following send (SO_SNDTIMEO) by the time
// left until t; a zero t lets sends wait without limit.
func (c sctpConn) SetWriteDeadline(t time.Time) error {
	var tv syscall.Timeval
	if !t.IsZero() {
		tv = syscall.NsecToTimeval(max(time.Until(t), time.Microsecond).Nanoseconds())
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptTimeval(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)
	}); err != nil {
		return err
	}
	return serr
}

// sctpListener waits for associations in Go's network poller, so that
// Close ends a pending Accept. The library's Accept blocks in accept4 on a
// blocking socket, which for SCTP neither close nor shutdown interrupts: a
// closed listener went on accepting, and held its port and a thread, until
// another association arrived. Accepted associations are the library's
// connections, as before.
type sctpListener struct {
	f      *os.File // the listening socket, non-blocking
	rc     syscall.RawConn
	addr   net.Addr
	closed atomic.Bool
}

func (l *sctpListener) Accept() (net.Conn, error) {
	var fd int
	var err error
	rerr := l.rc.Read(func(s uintptr) bool {
		for {
			fd, _, err = syscall.Accept4(int(s), syscall.SOCK_CLOEXEC)
			switch err {
			case syscall.EINTR, syscall.ECONNABORTED:
				continue
			case syscall.EAGAIN:
				return false
			}
			return true
		}
	})
	if l.closed.Load() {
		if rerr == nil && err == nil {
			_ = syscall.Close(fd)
		}
		return nil, net.ErrClosed
	}
	if rerr == nil {
		rerr = err
	}
	if rerr != nil {
		return nil, &net.OpError{Op: "accept", Net: "sctp", Addr: l.addr, Err: rerr}
	}
	return sctpConn{sctp.NewSCTPConn(fd, nil)}, nil
}

func (l *sctpListener) Close() error {
	l.closed.Store(true)
	return l.f.Close()
}

func (l *sctpListener) Addr() net.Addr { return l.addr }

// listenSCTP accepts multi-homed addresses written as "ip1/ip2:port".
func listenSCTP(addr string) (net.Listener, error) {
	la, err := sctp.ResolveSCTPAddr("sctp", addr)
	if err != nil {
		return nil, err
	}
	// SO_REUSEADDR (on this socket and the associations it accepts) lets
	// a node that replaces this one listen on the port while associations
	// accepted here are still open, as TCP listeners do.
	sc := sctp.SocketConfig{InitMsg: sctp.InitMsg{NumOstreams: 10, MaxInstreams: 10},
		Control: func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return serr
		}}
	ln, err := sc.Listen("sctp", la)
	if err != nil {
		return nil, err
	}
	bound := ln.Addr()
	rc, err := ln.SyscallConn()
	if err != nil || bound == nil {
		_ = ln.Close()
		return nil, errors.Join(errors.New("diameter: the SCTP listener has no address"), err)
	}
	fd := -1
	_ = rc.Control(func(s uintptr) { fd = int(s) })
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = ln.Close()
		return nil, err
	}
	// From here the file owns the socket.
	f := os.NewFile(uintptr(fd), "sctp")
	frc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &sctpListener{f: f, rc: frc, addr: bound}, nil
}

// sctpInit sets up an association as the dialling side. The connect
// blocks a thread and takes no context, and with the kernel's defaults
// (eight retransmissions of the INIT, the timeout doubling up to a
// minute) dialling an unreachable peer goes on for minutes. Here the INIT
// is retransmitted at most four times, a second apart after the first
// timeout (the initial RTO, 3 s by default), so the attempt ends within
// about 7 s, close to the 5 s a TCP dial is given.
var sctpInit = sctp.InitMsg{NumOstreams: 10, MaxInstreams: 10, MaxAttempts: 4, MaxInitTimeout: 1000}

func dialSCTP(addr string) (net.Conn, error) {
	ra, err := sctp.ResolveSCTPAddr("sctp", addr)
	if err != nil {
		return nil, err
	}
	c, err := sctp.DialSCTPExt("sctp", nil, ra, sctpInit)
	if err != nil {
		return nil, err
	}
	return sctpConn{c}, nil
}
