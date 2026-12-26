//go:build linux

package failover

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func freeBind(fd uintptr) error {
	err4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1)
	err6 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
	if err4 != nil && err6 != nil {
		return err4
	}
	return nil
}

// Acquire adds a floating address to its interface, unless it is there
// already, and announces it. It is also how a holder announces the address
// again. An error wrapping ErrNotAnnounced means the interface has the
// address, but the announcement failed.
func Acquire(a Address) error {
	link, err := netlink.LinkByName(a.Interface)
	if err != nil {
		return err
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: a.Prefix.Addr().AsSlice(), Mask: net.CIDRMask(a.Prefix.Bits(), a.Prefix.Addr().BitLen())}}
	if a.Prefix.Addr().Is6() {
		addr.Flags = unix.IFA_F_NODAD // ours now: no duplicate detection delay
	}
	if err := netlink.AddrAdd(link, addr); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("failover: adding %v to %s: %w", a.Prefix, a.Interface, err)
	}
	if err := announce(a, link); err != nil {
		return fmt.Errorf("%w: %v on %s: %w", ErrNotAnnounced, a.Prefix, a.Interface, err)
	}
	return nil
}

// Release removes a floating address from its interface.
func Release(a Address) error {
	link, err := netlink.LinkByName(a.Interface)
	if err != nil {
		return err
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: a.Prefix.Addr().AsSlice(), Mask: net.CIDRMask(a.Prefix.Bits(), a.Prefix.Addr().BitLen())}}
	if err := netlink.AddrDel(link, addr); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("failover: removing %v from %s: %w", a.Prefix, a.Interface, err)
	}
	return nil
}

// Held reports whether the interface has the address now.
func Held(a Address) bool {
	ok, _ := Present(a)
	return ok
}

// Present reports whether the interface has the address now; an interface
// that does not exist (any more) has none. An error means it could not be
// told.
func Present(a Address) (bool, error) {
	link, err := netlink.LinkByName(a.Interface)
	if err != nil {
		var gone netlink.LinkNotFoundError
		if errors.As(err, &gone) {
			return false, nil
		}
		return false, err
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return false, err
	}
	for _, x := range addrs {
		if ip, ok := netip.AddrFromSlice(x.IP); ok && ip.Unmap() == a.Prefix.Addr() {
			return true, nil
		}
	}
	return false, nil
}

// announce tells the link the address moved here: three gratuitous ARP
// requests (IPv4) or unsolicited neighbour advertisements with the
// override flag (IPv6), the first at once and the others half a second
// apart. Interfaces without a link-layer address (tun devices, tunnels)
// need none. It reports the first one failing.
func announce(a Address, link netlink.Link) error {
	mac := link.Attrs().HardwareAddr
	if len(mac) != 6 {
		return nil
	}
	send := garp
	if a.Prefix.Addr().Is6() {
		send = unsolicitedNA
	}
	return announceWith(send, link.Attrs().Index, mac, a.Prefix.Addr(), 500*time.Millisecond)
}

// sender sends one announcement on fd (a new socket when -1, returned for
// the next ones, also when sending failed).
type sender func(fd, ifindex int, mac net.HardwareAddr, ip netip.Addr) (int, error)

func announceWith(send sender, ifindex int, mac net.HardwareAddr, ip netip.Addr, gap time.Duration) error {
	fd, err := send(-1, ifindex, mac, ip)
	if err != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return err
	}
	go func() {
		defer unix.Close(fd)
		for i := 0; i < 2; i++ {
			time.Sleep(gap)
			_, _ = send(fd, ifindex, mac, ip)
		}
	}()
	return nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// garp broadcasts an ARP request for the address from itself, on fd (a
// new socket when -1, returned for the next ones).
func garp(fd, ifindex int, mac net.HardwareAddr, ip netip.Addr) (int, error) {
	if fd < 0 {
		var err error
		if fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ARP))); err != nil {
			return -1, err
		}
	}
	p := make([]byte, 28)
	binary.BigEndian.PutUint16(p[0:], 1)      // Ethernet
	binary.BigEndian.PutUint16(p[2:], 0x0800) // IPv4
	p[4], p[5] = 6, 4
	binary.BigEndian.PutUint16(p[6:], 1) // request
	copy(p[8:14], mac)
	a4 := ip.As4()
	copy(p[14:18], a4[:])
	copy(p[24:28], a4[:]) // target: the same address
	to := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ARP), Ifindex: ifindex, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	return fd, unix.Sendto(fd, p, 0, to)
}

// unsolicitedNA sends a neighbour advertisement for the address to all
// nodes (RFC 4861 §7.2.6), with the override flag so caches update.
func unsolicitedNA(fd, ifindex int, mac net.HardwareAddr, ip netip.Addr) (int, error) {
	if fd < 0 {
		var err error
		if fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6); err != nil {
			return -1, err
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255); err != nil {
			unix.Close(fd)
			return -1, err
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, ifindex); err != nil {
			unix.Close(fd)
			return -1, err
		}
		_ = unix.Bind(fd, &unix.SockaddrInet6{Addr: ip.As16()}) // from the address itself where the kernel allows
	}
	p := make([]byte, 32)
	p[0] = 136                                    // neighbour advertisement (the kernel fills in the checksum)
	binary.BigEndian.PutUint32(p[4:], 0x20000000) // override
	t := ip.As16()
	copy(p[8:24], t[:])
	p[24], p[25] = 2, 1 // target link-layer address option, 8 bytes
	copy(p[26:32], mac)
	all := &unix.SockaddrInet6{Addr: [16]byte{0xff, 0x02, 15: 1}, ZoneId: uint32(ifindex)}
	return fd, unix.Sendto(fd, p, 0, all)
}
