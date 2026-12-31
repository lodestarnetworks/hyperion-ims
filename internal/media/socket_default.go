//go:build !linux || !hyperion_relay_lab

package media

import (
	"net"
	"net/netip"
)

// Empty and inlined away in ordinary builds. Only the isolated Linux
// relay experiment supplies bound sockets or delays a reader.
type relaySockets struct{}

func (relaySockets) take(netip.AddrPort) (*net.UDPConn, bool, error) { return nil, false, nil }
func (relaySockets) wait(*net.UDPConn)                               {}
