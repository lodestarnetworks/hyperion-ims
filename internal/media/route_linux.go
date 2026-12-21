//go:build linux

package media

import (
	"errors"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// routeIndex is the interface the kernel reaches an address through.
func routeIndex(a netip.Addr) (int, error) {
	routes, err := netlink.RouteGet(a.AsSlice())
	if err != nil {
		return 0, err
	}
	if len(routes) == 0 {
		return 0, errors.New("no route")
	}
	return routes[0].LinkIndex, nil
}
