//go:build linux

package media

import (
	"net"
	"syscall"
)

// markDSCP sets the DSCP of what a socket sends (IPv4 TOS and IPv6
// traffic class; whichever the socket's family has).
func markDSCP(c *net.UDPConn, dscp int) {
	if dscp <= 0 || dscp > 63 {
		return
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, dscp<<2)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, dscp<<2)
	})
}

// dscpOf reads a socket's mark back (tests).
func dscpOf(c *net.UDPConn) int {
	rc, err := c.SyscallConn()
	if err != nil {
		return -1
	}
	v := -1
	_ = rc.Control(func(fd uintptr) {
		if tos, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS); err == nil {
			v = tos >> 2
		}
	})
	return v
}
