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
// again (Renew keeps it there). An error wrapping ErrNotAnnounced means the
// interface has the address, but the announcement failed.
func Acquire(a Address) error {
	link, err := netlink.LinkByName(a.Interface)
	if err != nil {
		return err
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: a.Prefix.Addr().AsSlice(), Mask: net.CIDRMask(a.Prefix.Bits(), a.Prefix.Addr().BitLen())}}
	if a.Prefix.Addr().Is6() {
		addr.Flags = unix.IFA_F_NODAD // ours now: no duplicate detection delay
	}
	if a.Keep > 0 {
		addr.ValidLft, addr.PreferedLft = a.seconds(), a.seconds()
	}
	if a.late() {
		return fmt.Errorf("adding %v to %s: %w", a.Prefix, a.Interface, ErrLate)
	}
	if err := netlink.AddrAdd(link, addr); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("failover: adding %v to %s: %w", a.Prefix, a.Interface, err)
	}
	if a.late() {
		return errors.Join(fmt.Errorf("announcing %v on %s: %w", a.Prefix, a.Interface, ErrLate), Release(a))
	}
	if err := announce(a, link); err != nil {
		return fmt.Errorf("%w: %v on %s: %w", ErrNotAnnounced, a.Prefix, a.Interface, err)
	}
	return nil
}

// seconds is Keep as the kernel takes it.
func (a Address) seconds() int { return max(1, int(a.Keep/time.Second)) }

// entry finds the interface's entry for an address (nil: it has none).
func entry(a Address) (netlink.Link, *netlink.Addr, error) {
	link, err := netlink.LinkByName(a.Interface)
	if err != nil {
		var gone netlink.LinkNotFoundError
		if errors.As(err, &gone) {
			err = nil
		}
		return nil, nil, err
	}
	family := netlink.FAMILY_V4
	if a.Prefix.Addr().Is6() {
		family = netlink.FAMILY_V6
	}
	addrs, err := netlink.AddrList(link, family)
	for i, x := range addrs { // also of a listing that was interrupted
		bits, _ := x.Mask.Size()
		if ip, ok := netip.AddrFromSlice(x.IP); ok && ip.Unmap() == a.Prefix.Addr() && bits == a.Prefix.Bits() {
			return link, &addrs[i], nil
		}
	}
	return link, nil, err
}

// onLoan reports whether an interface's entry is one that Acquire made with
// Keep. One without a lifetime, or with more of it left than Keep, was put
// there by somebody else, by hand or with DHCP.
func (a Address) onLoan(x *netlink.Addr) bool {
	return a.Keep > 0 && x.Flags&unix.IFA_F_PERMANENT == 0 && x.ValidLft <= a.seconds()
}

// Renew has the interface keep an address for another a.Keep from now. It
// announces nothing, and leaves an entry that somebody else made as it is.
// An error wrapping ErrGone means that the interface does not have the
// address.
func Renew(a Address) error {
	link, x, err := entry(a)
	if err == nil && x == nil {
		err = ErrGone
	}
	if err == nil && a.onLoan(x) {
		// The kernel would put an address back that has run out since it was looked
		// for: it takes this for a new one.
		if x.ValidLft, x.PreferedLft = a.seconds(), a.seconds(); a.late() {
			err = ErrLate
		} else {
			err = netlink.AddrReplace(link, x)
		}
	}
	if err != nil {
		return fmt.Errorf("failover: renewing %v on %s: %w", a.Prefix, a.Interface, err)
	}
	return nil
}

// Watch calls lost for each address that an interface of this host loses,
// until stop is closed (nil) or the kernel's messages fail to come.
//
// Linux 6.8 can remove an IPv4 address on loan that was renewed in time: when
// another address runs out and the removal has to wait for a lock, it judges
// those renewed meanwhile by the time it began at. The holder puts it back.
func Watch(stop <-chan struct{}, lost func(netip.Addr)) error {
	var failed error
	updates, done := make(chan netlink.AddrUpdate, 64), make(chan struct{})
	defer close(done)
	if err := netlink.AddrSubscribeWithOptions(updates, done, netlink.AddrSubscribeOptions{ErrorCallback: func(err error) { failed = err }}); err != nil {
		return err
	}
	for {
		select {
		case <-stop:
			return nil
		case u, ok := <-updates:
			if !ok {
				return failed
			}
			if ip, ok := netip.AddrFromSlice(u.LinkAddress.IP); ok && !u.NewAddr {
				lost(ip.Unmap())
			}
		}
	}
}

// Reclaim removes an address that a process had on loan when it ended without
// giving it up, and reports whether it did. An entry that somebody else made
// stays.
func Reclaim(a Address) (bool, error) {
	_, x, err := entry(a)
	if err != nil || x == nil || !a.onLoan(x) {
		return false, err
	}
	err = Release(a)
	return err == nil, err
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

// Usable reports whether the address's interface can carry traffic: not when it
// is known to have no carrier, as with a dead cable or switch port, or is gone.
func Usable(a Address) bool {
	link, err := netlink.LinkByName(a.Interface)
	if err != nil {
		var gone netlink.LinkNotFoundError
		return !errors.As(err, &gone)
	}
	switch link.Attrs().OperState {
	case netlink.OperDown, netlink.OperLowerLayerDown, netlink.OperNotPresent:
		return false
	}
	return true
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
	return announceWith(func(fd, ifindex int, mac net.HardwareAddr, ip netip.Addr) (int, error) {
		if fd >= 0 { // one of the later ones: the address may have gone elsewhere since
			if a.late() { // and still be here, if this process has stood still
				return fd, nil
			}
			if ok, err := Present(a); !ok && err == nil {
				return fd, nil
			}
		}
		return send(fd, ifindex, mac, ip)
	}, link.Attrs().Index, mac, a.Prefix.Addr(), 500*time.Millisecond)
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
