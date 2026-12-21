//go:build linux

package ebpf

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// openTun makes a tun device whose packets this process reads and writes,
// as a packet core's user plane does with ogstun.
func openTun(t *testing.T, name string) int {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	return fd
}

// readTun returns the next packet the kernel sends out of the tun device
// that match accepts.
func readTun(t *testing.T, fd int, match func([]byte) bool) []byte {
	t.Helper()
	buf := make([]byte, 2048)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if n, _ := unix.Poll(pfd, 200); n <= 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			continue
		}
		if match(buf[:n]) {
			return append([]byte(nil), buf[:n]...)
		}
	}
	t.Fatal("nothing came out of the tun device")
	return nil
}

func sum16(b []byte, sum uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func finish(sum uint32) uint16 {
	for sum > 0xFFFF {
		sum = sum&0xFFFF + sum>>16
	}
	c := ^uint16(sum)
	if c == 0 {
		c = 0xFFFF
	}
	return c
}

// udp6Sum is the UDP checksum of an IPv6 packet (its own field zeroed).
func udp6Sum(ip []byte) uint16 {
	u := append([]byte(nil), ip[40:]...)
	u[6], u[7] = 0, 0
	pseudo := make([]byte, 40)
	copy(pseudo, ip[8:40])
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(u)))
	pseudo[39] = 17
	return finish(sum16(u, sum16(pseudo, 0)))
}

// udp6Packet is an IPv6/UDP packet with traffic class tc.
func udp6Packet(src, dst netip.AddrPort, tc byte, payload []byte) []byte {
	b := make([]byte, 48+len(payload))
	binary.BigEndian.PutUint32(b, 6<<28|uint32(tc)<<20)
	binary.BigEndian.PutUint16(b[4:], uint16(8+len(payload)))
	b[6], b[7] = 17, 64
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	binary.BigEndian.PutUint16(b[40:], src.Port())
	binary.BigEndian.PutUint16(b[42:], dst.Port())
	binary.BigEndian.PutUint16(b[44:], uint16(8+len(payload)))
	copy(b[48:], payload)
	binary.BigEndian.PutUint16(b[46:], udp6Sum(b))
	return b
}

// TestKernelForwardingTunnel needs root in a network namespace of its own,
// like TestKernelForwarding. Handsets behind a tun device (the test plays
// the packet core) speak IPv6; one carrier is reached over IPv4 and
// another over IPv6, each through a veth pair. The kernel translates
// between IPv6 and IPv4, adds and drops Ethernet headers, keeps the
// traffic class, and every checksum it leaves is right.
func TestKernelForwardingTunnel(t *testing.T) {
	if os.Getenv("HYPERION_BPF_NETNS") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a dedicated network namespace (HYPERION_BPF_NETNS=1)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	newNS := func() netns.NsHandle {
		ns, err := netns.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := netns.Set(home); err != nil {
			t.Fatal(err)
		}
		return ns
	}
	nsB, nsC := newNS(), newNS()
	defer nsB.Close()
	defer nsC.Close()
	nodad := func(s string) *netlink.Addr {
		a, err := netlink.ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		if a.IP.To4() == nil {
			a.Flags = unix.IFA_F_NODAD
		}
		return a
	}
	pair := func(ns netns.NsHandle, relay, peer, raddr, paddr string) {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: relay}, PeerName: peer}); err != nil {
			t.Fatal(err)
		}
		rl, _ := netlink.LinkByName(relay)
		pl, _ := netlink.LinkByName(peer)
		if err := netlink.AddrAdd(rl, nodad(raddr)); err != nil {
			t.Fatal(err)
		}
		_ = netlink.LinkSetUp(rl)
		if err := netlink.LinkSetNsFd(pl, int(ns)); err != nil {
			t.Fatal(err)
		}
		h, err := netlink.NewHandleAt(ns)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		pl, _ = h.LinkByName(peer)
		if err := h.AddrAdd(pl, nodad(paddr)); err != nil {
			t.Fatal(err)
		}
		_ = h.LinkSetUp(pl)
		lo, _ := h.LinkByName("lo")
		_ = h.LinkSetUp(lo)
	}
	pair(nsB, "hxtB", "hxtpB", "10.96.2.1/24", "10.96.2.2/24")
	pair(nsC, "hxtC", "hxtpC", "fd98:3::1/64", "fd98:3::2/64")
	tun := openTun(t, "hxtun")
	defer unix.Close(tun)
	tl, err := netlink.LinkByName("hxtun")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(tl, nodad("fd99::1/128")); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(tl); err != nil {
		t.Fatal(err)
	}
	_, pool, _ := net.ParseCIDR("fd99:1::/64")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: tl.Attrs().Index, Dst: pool}); err != nil {
		t.Fatal(err)
	}
	in := func(ns netns.NsHandle, f func()) {
		if err := netns.Set(ns); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = netns.Set(home) }()
		f()
	}

	handset1 := netip.MustParseAddrPort("[fd99:1::2]:5000")
	handset2 := netip.MustParseAddrPort("[fd99:1::2]:5002")
	relayA1 := netip.MustParseAddrPort("[fd99::1]:40000")
	relayA2 := netip.MustParseAddrPort("[fd99::1]:40004")
	relayB := netip.MustParseAddrPort("10.96.2.1:40002")
	relayC := netip.MustParseAddrPort("[fd98:3::1]:40006")
	carrierB := netip.MustParseAddrPort("10.96.2.2:6000")
	carrierC := netip.MustParseAddrPort("[fd98:3::2]:7000")
	var own []*net.UDPConn
	for _, ap := range []netip.AddrPort{relayA1, relayA2, relayB, relayC} {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		own = append(own, c)
	}
	var udpB, udpC *net.UDPConn
	var capB int
	in(nsB, func() {
		if udpB, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(carrierB)); err != nil {
			return
		}
		if capB, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(htons(unix.ETH_P_IP))); err != nil {
			return
		}
		ifi, e := net.InterfaceByName("hxtpB")
		if e != nil {
			err = e
			return
		}
		err = unix.Bind(capB, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: ifi.Index})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer udpB.Close()
	defer unix.Close(capB)
	in(nsC, func() { udpC, err = net.ListenUDP("udp6", net.UDPAddrFromAddrPort(carrierC)) })
	if err != nil {
		t.Fatal(err)
	}
	defer udpC.Close()

	fw, err := New([]string{"hxtun", "hxtB", "hxtC"})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	idx := fw.Interfaces()
	if !fw.Layer3(idx["hxtun"]) || fw.Layer3(idx["hxtB"]) {
		t.Fatalf("interface kinds: tun %v, veth %v", fw.Layer3(idx["hxtun"]), fw.Layer3(idx["hxtB"]))
	}
	rules := []struct {
		k Key
		r Rule
	}{
		{Key{Dst: relayA1, Src: handset1}, Rule{Src: relayB, Dst: carrierB, Ifindex: idx["hxtB"]}},
		{Key{Dst: relayB, Src: carrierB}, Rule{Src: relayA1, Dst: handset1, Ifindex: idx["hxtun"]}},
		{Key{Dst: relayA2, Src: handset2}, Rule{Src: relayC, Dst: carrierC, Ifindex: idx["hxtC"]}},
		{Key{Dst: relayC, Src: carrierC}, Rule{Src: relayA2, Dst: handset2, Ifindex: idx["hxtun"]}},
	}
	for _, x := range rules {
		if err := fw.Put(x.k, x.r); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 2048)

	// Handset (IPv6, tun) to the IPv4 carrier: translated, Ethernet added.
	for i := 0; i < 10; i++ {
		if _, err := unix.Write(tun, udp6Packet(handset1, relayA1, 0xB8, []byte{0x80, 8, 0, byte(i), 'v', '6', byte(i)})); err != nil {
			t.Fatal(err)
		}
	}
	for got := 0; got < 10; got++ {
		_ = udpB.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := udpB.ReadFromUDPAddrPort(buf)
		if err != nil || from != relayB || n != 7 || buf[4] != 'v' {
			t.Fatalf("the IPv4 carrier got %d of 10 (%d bytes from %v): %v", got, n, from, err)
		}
	}
	_ = unix.SetsockoptTimeval(capB, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	for checked := 0; checked < 3; {
		n, _, err := unix.Recvfrom(capB, buf, 0)
		if err != nil {
			t.Fatalf("capture: %v", err)
		}
		ip := buf[:n]
		if len(ip) < 28 || ip[9] != 17 || binary.BigEndian.Uint16(ip[22:]) != carrierB.Port() {
			continue
		}
		if csum(ip[:20], 0) != 0 || ip[1] != 0xB8 || ip[8] != 64 {
			t.Fatalf("IPv4 header % x (checksum, DSCP from the traffic class, TTL)", ip[:20])
		}
		want := binary.BigEndian.Uint16(ip[26:])
		binary.BigEndian.PutUint16(ip[26:], 0)
		if udpSum(ip) != want {
			t.Fatalf("bad UDP checksum %04x, want %04x", want, udpSum(ip))
		}
		checked++
	}
	// The carrier answers: IPv4 to IPv6, out of the tun device bare.
	in(nsB, func() { _, err = udpB.WriteToUDPAddrPort([]byte("from v4"), relayB) })
	if err != nil {
		t.Fatal(err)
	}
	p := readTun(t, tun, func(b []byte) bool { return len(b) > 48 && b[0]>>4 == 6 && b[6] == 17 })
	if src, dst := netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40])); src != relayA1.Addr() || dst != handset1.Addr() ||
		binary.BigEndian.Uint16(p[40:]) != relayA1.Port() || binary.BigEndian.Uint16(p[42:]) != handset1.Port() || string(p[48:]) != "from v4" {
		t.Fatalf("the handset got % x", p)
	}
	if got := binary.BigEndian.Uint16(p[46:]); got != udp6Sum(p) {
		t.Fatalf("bad UDP checksum after IPv4 to IPv6: %04x, want %04x", got, udp6Sum(p))
	}

	// Handset to the IPv6 carrier: Ethernet added, addresses rewritten.
	if _, err := unix.Write(tun, udp6Packet(handset2, relayA2, 0, []byte("to v6"))); err != nil {
		t.Fatal(err)
	}
	_ = udpC.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, from, err := udpC.ReadFromUDPAddrPort(buf); err != nil || from != relayC || string(buf[:n]) != "to v6" {
		t.Fatalf("the IPv6 carrier got %q from %v: %v", buf[:n], from, err)
	}
	in(nsC, func() { _, err = udpC.WriteToUDPAddrPort([]byte("from v6"), relayC) })
	if err != nil {
		t.Fatal(err)
	}
	p = readTun(t, tun, func(b []byte) bool {
		return len(b) > 48 && b[6] == 17 && binary.BigEndian.Uint16(b[42:]) == handset2.Port()
	})
	if string(p[48:]) != "from v6" || binary.BigEndian.Uint16(p[40:]) != relayA2.Port() || binary.BigEndian.Uint16(p[46:]) != udp6Sum(p) {
		t.Fatalf("the handset got % x", p)
	}

	// None of it reached the relay's own sockets; the counters saw it all.
	for _, c := range own {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, from, err := c.ReadFromUDPAddrPort(buf); err == nil {
			t.Fatalf("the relay socket %v got %d bytes from %v", c.LocalAddr(), n, from)
		}
	}
	for i, want := range []uint64{10, 1, 1, 1} {
		if c, ok := fw.Counters(rules[i].k); !ok || c.Packets != want {
			t.Fatalf("rule %d counted %+v, want %d packets", i, c, want)
		}
	}
	// Without its rule, a handset's packet goes to the relay's socket.
	fw.Delete(rules[0].k)
	if _, err := unix.Write(tun, udp6Packet(handset1, relayA1, 0, []byte("x"))); err != nil {
		t.Fatal(err)
	}
	_ = own[0].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, from, err := own[0].ReadFromUDPAddrPort(buf); err != nil || from != handset1 {
		t.Fatalf("after Delete the relay socket got nothing: %v %v", from, err)
	}
}
