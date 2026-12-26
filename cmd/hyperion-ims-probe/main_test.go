package main

import (
	"context"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The responder takes a free port by default, and refuses a port another
// process shares with SO_REUSEPORT (as hyperion-ims shares its SIP ports)
// rather than join it.
func TestReuseGroupOwnsItsPort(t *testing.T) {
	conns, ap, err := reuseGroup("127.0.0.1:0", 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range conns {
		if got := c.LocalAddr().(*net.UDPAddr).AddrPort(); got != ap {
			t.Errorf("socket on %v, want %v", got, ap)
		}
		c.Close()
	}
	if ap.Port() == 0 {
		t.Fatal("no port chosen")
	}

	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		_ = c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			if serr == nil {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			}
		})
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if conns, _, err := reuseGroup(pc.LocalAddr().String(), 2); err == nil {
		for _, c := range conns {
			c.Close()
		}
		t.Fatal("joined a port another socket group holds")
	}
}
