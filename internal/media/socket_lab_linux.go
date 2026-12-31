//go:build hyperion_relay_lab

package media

import (
	"net"
	"net/netip"
)

// Only the isolated test workers use these hooks. The producing worker
// supplies duplicates of already bound UDP sockets. The backup starts
// readers behind a gate. The queue remains in the kernel during handover.
type relaySockets struct {
	open  func(netip.AddrPort) (*net.UDPConn, bool, error)
	ready func(*net.UDPConn)
}

func (s relaySockets) take(at netip.AddrPort) (*net.UDPConn, bool, error) {
	if s.open == nil {
		return nil, false, nil
	}
	return s.open(at)
}
func (s relaySockets) wait(c *net.UDPConn) {
	if s.ready != nil {
		s.ready(c)
	}
}

// LabSockets must be called once, before the first session is created.
func (r *Relay) LabSockets(open func(netip.AddrPort) (*net.UDPConn, bool, error), ready func(*net.UDPConn)) {
	r.sockets = relaySockets{open: open, ready: ready}
}
