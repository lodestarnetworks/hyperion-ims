//go:build !linux

package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

var errNoSCTP = errors.New("transport: SIP over SCTP needs Linux")

func listenSCTP(netip.AddrPort) (net.Listener, error) { return nil, errNoSCTP }

func dialSCTP(context.Context, netip.Addr, netip.AddrPort, time.Duration) (net.Conn, error) {
	return nil, errNoSCTP
}
