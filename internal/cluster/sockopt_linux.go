//go:build linux

package cluster

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// userTimeout is how long what a link sends may go unacknowledged before
// the kernel gives up the connection (TCP_USER_TIMEOUT): a peer whose host
// died, or whose path was cut, is let go of even when nothing else would
// notice. It is never shorter than a write may take (writeWait).
const userTimeout = writeWait

// setUserTimeout sets userTimeout on an accepted connection.
func setUserTimeout(nc net.Conn) {
	sc, ok := nc.(syscall.Conn)
	if !ok {
		return
	}
	if rc, err := sc.SyscallConn(); err == nil {
		_ = dialControl("", "", rc)
	}
}

// dialControl sets userTimeout on a socket before it connects. A kernel
// without the option leaves the connection as it was.
func dialControl(_, _ string, rc syscall.RawConn) error {
	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(userTimeout/time.Millisecond))
	})
	return nil
}
