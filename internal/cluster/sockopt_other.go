//go:build !linux

package cluster

import (
	"net"
	"syscall"
)

// Elsewhere a cut link is noticed by its heartbeats and write deadlines
// alone.
func setUserTimeout(net.Conn) {}

var dialControl func(network, address string, c syscall.RawConn) error
