//go:build !linux

package media

import (
	"errors"
	"net/netip"
)

func routeIndex(a netip.Addr) (int, error) { return 0, errors.New("no kernel forwarding here") }
