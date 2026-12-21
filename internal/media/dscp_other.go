//go:build !linux

package media

import "net"

func markDSCP(c *net.UDPConn, dscp int) {}

func dscpOf(c *net.UDPConn) int { return -1 }
