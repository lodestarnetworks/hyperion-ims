//go:build linux

package app

import (
	"bytes"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// directLink is an alternate topology for the queued drill only. Both
// readers use sockets created in relay1's namespace. No route changes
// during handover. The SIP nodes and their floating address keep using
// the original bridge.
func (d *drillPlane) directLink(t *testing.T, backup *lossNode) {
	t.Helper()
	requireLossNamespace(t)
	if !d.queued || len(d.workers) != 2 || backup != d.workers[1] || backup.Name != "relay1" || d.bridge.Attrs().Name != "hxlab" {
		t.Fatal("direct media link requires the queued drill's standby")
	}
	// Close both handles before the drill starts. In particular, do not
	// extend the lifetime of a child namespace past the process's death.
	parent, err := netlink.NewHandle()
	lossCheck(t, err)
	defer parent.Close()
	ns, err := netns.GetFromPid(backup.cmd.Process.Pid)
	lossCheck(t, err)
	defer ns.Close()
	relay, err := netlink.NewHandleAt(ns)
	lossCheck(t, err)
	defer relay.Close()

	v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "hxphones"}, PeerName: "hxrelay"}
	lossCheck(t, parent.LinkAdd(v))
	// Registered after the worker cleanup, so this runs first. Removing
	// either end removes the pair and all routes and neighbours on it.
	t.Cleanup(func() {
		if err := netlink.LinkDel(v); err != nil {
			t.Errorf("removing direct media link: %v", err)
		}
	})
	peer, err := parent.LinkByName(v.PeerName)
	lossCheck(t, err)
	lossCheck(t, parent.LinkSetNsFd(peer, int(ns)))

	address := func(h *netlink.Handle, name, cidr string) netlink.Link {
		t.Helper()
		link, err := h.LinkByName(name)
		lossCheck(t, err)
		if link.Attrs().MasterIndex != 0 || len(link.Attrs().HardwareAddr) != 6 {
			t.Fatalf("unexpected media interface %s", name)
		}
		addr, err := netlink.ParseAddr(cidr)
		lossCheck(t, err)
		lossCheck(t, h.AddrAdd(link, addr))
		lossCheck(t, h.LinkSetUp(link))
		return link
	}
	const near, far = "203.0.113.1", "203.0.113.2"
	phones := address(parent, v.Name, near+"/30")
	worker := address(relay, v.PeerName, far+"/30")
	neighbour := func(h *netlink.Handle, link, other netlink.Link, gateway string) {
		t.Helper()
		n := netlink.Neigh{LinkIndex: link.Attrs().Index, IP: net.ParseIP(gateway).To4(),
			HardwareAddr: other.Attrs().HardwareAddr, State: netlink.NUD_PERMANENT}
		lossCheck(t, h.NeighAdd(&n))
		list, err := h.NeighList(n.LinkIndex, netlink.FAMILY_V4)
		lossCheck(t, err)
		for _, seen := range list {
			if seen.IP.Equal(n.IP) && seen.State == n.State && bytes.Equal(seen.HardwareAddr, n.HardwareAddr) {
				return
			}
		}
		t.Fatalf("missing fixed neighbour on %s", link.Attrs().Name)
	}
	neighbour(parent, phones, worker, far)
	neighbour(relay, worker, phones, near)
	route := func(h *netlink.Handle, link netlink.Link, gateway string, dst net.IP) {
		t.Helper()
		r := netlink.Route{LinkIndex: link.Attrs().Index, Gw: net.ParseIP(gateway).To4(),
			Dst: &net.IPNet{IP: dst, Mask: net.CIDRMask(32, 32)}}
		lossCheck(t, h.RouteAdd(&r))
		got, err := h.RouteGet(dst)
		lossCheck(t, err)
		if len(got) != 1 || got[0].LinkIndex != r.LinkIndex || !got[0].Gw.Equal(r.Gw) {
			t.Fatalf("incorrect media route to %s through %s", dst, link.Attrs().Name)
		}
	}
	route(parent, phones, far, net.ParseIP(drillMediaIP).To4())
	// The phone aliases are added to the bridge later. Restrict the
	// reverse routes to the drillPair address range, leaving the HSS
	// and every controller reachable through the worker's normal /24.
	for last := 60; last <= 184; last++ {
		route(relay, worker, near, net.IPv4(192, 0, 2, byte(last)).To4())
	}
	t.Logf("DIRECT media=%s phones=125 neighbours=2", drillMediaIP)
}
