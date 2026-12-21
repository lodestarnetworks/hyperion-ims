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

func TestParseObject(t *testing.T) {
	o, err := parse(forwardObj)
	if err != nil {
		t.Fatal(err)
	}
	if o.mapDef[0] != 1 || o.mapDef[1] != 36 || o.mapDef[2] != 64 {
		t.Fatalf("map %v", o.mapDef)
	}
	for _, sec := range []string{secEth, secIP} {
		p := o.progs[sec]
		if p == nil || len(p.insns)%8 != 0 || len(p.relocs) != 1 || p.license == "" {
			t.Fatalf("%s: %+v", sec, p)
		}
	}
}

func csum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = sum&0xFFFF + sum>>16
	}
	return ^uint16(sum)
}

// udpPacket is an IPv4/UDP packet with correct checksums.
func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[10:], csum(b[:20], 0))
	u := b[20:]
	binary.BigEndian.PutUint16(u[0:], src.Port())
	binary.BigEndian.PutUint16(u[2:], dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	copy(u[8:], payload)
	binary.BigEndian.PutUint16(u[6:], udpSum(b))
	return b
}

func udpSum(ip []byte) uint16 {
	u := ip[20:]
	pseudo := make([]byte, 12)
	copy(pseudo[0:8], ip[12:20])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(u)))
	var sum uint32
	for i := 0; i+1 < len(pseudo); i += 2 {
		sum += uint32(pseudo[i])<<8 | uint32(pseudo[i+1])
	}
	c := csum(u, sum)
	if c == 0 {
		c = 0xFFFF
	}
	return c
}

// TestKernelForwarding needs root in a network namespace of its own:
//
//	go test -c -o ebpf.test ./internal/ebpf
//	ip netns add hxbpf && ip netns exec hxbpf env HYPERION_BPF_NETNS=1 ./ebpf.test -test.run TestKernelForwarding -test.v; ip netns del hxbpf
//
// It makes two more namespaces for the parties, joined to this one by veth
// pairs, and forwards A's packets to B (and back) in the kernel: B sees
// them from the relay's B-side address with valid checksums, the relay's
// own socket never sees them, and the counters count them.
func TestKernelForwarding(t *testing.T) {
	if os.Getenv("HYPERION_BPF_NETNS") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a dedicated network namespace (HYPERION_BPF_NETNS=1)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	relayNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer relayNS.Close()
	mk := func() netns.NsHandle {
		ns, err := netns.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := netns.Set(relayNS); err != nil {
			t.Fatal(err)
		}
		return ns
	}
	nsA, nsB := mk(), mk()
	defer nsA.Close()
	defer nsB.Close()
	type side struct {
		ns           netns.NsHandle
		relay, peer  string
		rAddr, pAddr netip.Prefix
	}
	sides := []side{
		{nsA, "hxrA", "hxpA", netip.MustParsePrefix("10.98.1.1/24"), netip.MustParsePrefix("10.98.1.2/24")},
		{nsB, "hxrB", "hxpB", netip.MustParsePrefix("10.98.2.1/24"), netip.MustParsePrefix("10.98.2.2/24")},
	}
	for _, s := range sides {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: s.relay}, PeerName: s.peer}); err != nil {
			t.Fatal(err)
		}
		rl, _ := netlink.LinkByName(s.relay)
		pl, _ := netlink.LinkByName(s.peer)
		if err := netlink.AddrAdd(rl, &netlink.Addr{IPNet: prefixNet(s.rAddr)}); err != nil {
			t.Fatal(err)
		}
		_ = netlink.LinkSetUp(rl)
		if err := netlink.LinkSetNsFd(pl, int(s.ns)); err != nil {
			t.Fatal(err)
		}
		h, err := netlink.NewHandleAt(s.ns)
		if err != nil {
			t.Fatal(err)
		}
		pl, _ = h.LinkByName(s.peer)
		if err := h.AddrAdd(pl, &netlink.Addr{IPNet: prefixNet(s.pAddr)}); err != nil {
			t.Fatal(err)
		}
		_ = h.LinkSetUp(pl)
		lo, _ := h.LinkByName("lo")
		_ = h.LinkSetUp(lo)
		// Back to the relay through it.
		if err := h.RouteAdd(&netlink.Route{LinkIndex: pl.Attrs().Index, Gw: s.rAddr.Addr().AsSlice(), Dst: &net.IPNet{IP: net.IPv4(10, 98, 0, 0), Mask: net.CIDRMask(16, 32)}}); err != nil {
			t.Logf("route: %v", err)
		}
		h.Close()
	}
	in := func(ns netns.NsHandle, f func()) {
		if err := netns.Set(ns); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = netns.Set(relayNS) }()
		f()
	}
	relayA := netip.MustParseAddrPort("10.98.1.1:40000")
	relayB := netip.MustParseAddrPort("10.98.2.1:40002")
	peerA := netip.MustParseAddrPort("10.98.1.2:5000")
	peerB := netip.MustParseAddrPort("10.98.2.2:6000")
	legA, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(relayA))
	if err != nil {
		t.Fatal(err)
	}
	defer legA.Close()
	var udpB, udpA *net.UDPConn
	var rawA, capB int
	in(nsA, func() {
		udpA, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(peerA))
		if err == nil {
			rawA, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer udpA.Close()
	defer unix.Close(rawA)
	in(nsB, func() {
		udpB, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(peerB))
		if err != nil {
			return
		}
		capB, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(htons(unix.ETH_P_IP)))
		if err != nil {
			return
		}
		ifi, e := net.InterfaceByName("hxpB")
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

	fw, err := New([]string{"hxrA", "hxrB"})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	idx := fw.Interfaces()
	kA, kB := Key{Dst: relayA, Src: peerA}, Key{Dst: relayB, Src: peerB}
	if err := fw.Put(kA, Rule{Src: relayB, Dst: peerB, Ifindex: idx["hxrB"]}); err != nil {
		t.Fatal(err)
	}
	if err := fw.Put(kB, Rule{Src: relayA, Dst: peerA, Ifindex: idx["hxrA"]}); err != nil {
		t.Fatal(err)
	}
	// Packets with full checksums from A, as a NIC would deliver them.
	sendA := func(n int) {
		for i := 0; i < n; i++ {
			pkt := udpPacket(peerA, relayA, []byte{0x80, 0, 0, byte(i), 'h', 'x', byte(i)})
			if err := unix.Sendto(rawA, pkt, 0, &unix.SockaddrInet4{Addr: relayA.Addr().As4()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	sendA(20)
	// B: the socket receives them from the relay's B side...
	got := 0
	buf := make([]byte, 1500)
	for got < 20 {
		_ = udpB.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := udpB.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("B received %d of 20: %v", got, err)
		}
		if from != relayB || n != 7 || buf[4] != 'h' {
			t.Fatalf("B got %d bytes from %v", n, from)
		}
		got++
	}
	// ... and on the wire their checksums are right.
	_ = unix.SetsockoptTimeval(capB, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	checked := 0
	for checked < 5 {
		n, _, err := unix.Recvfrom(capB, buf, 0)
		if err != nil {
			t.Fatalf("capture: %v", err)
		}
		ip := buf[:n]
		if len(ip) < 28 || ip[9] != 17 || binary.BigEndian.Uint16(ip[22:]) != peerB.Port() {
			continue
		}
		if csum(ip[:20], 0) != 0 {
			t.Fatalf("bad IP checksum in % x", ip[:20])
		}
		want := binary.BigEndian.Uint16(ip[26:])
		binary.BigEndian.PutUint16(ip[26:], 0)
		if udpSum(ip) != want {
			t.Fatalf("bad UDP checksum %04x, want %04x", want, udpSum(ip))
		}
		checked++
	}
	// The relay's socket saw none of them.
	_ = legA.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, err := legA.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("the relay socket received %d bytes despite kernel forwarding", n)
	}
	if c, ok := fw.Counters(kA); !ok || c.Packets != 20 || c.Bytes == 0 {
		t.Fatalf("counters %+v %v", c, ok)
	}
	// B answers through the kernel to A.
	var e error
	in(nsB, func() {
		_, e = udpB.WriteToUDPAddrPort([]byte("back"), relayB)
	})
	if e != nil {
		t.Fatal(e)
	}
	_ = udpA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, from, err := udpA.ReadFromUDPAddrPort(buf); err != nil || from != relayA || string(buf[:n]) != "back" {
		t.Fatalf("A got %q from %v: %v", buf[:n], from, err)
	}
	// Without the rule the relay's own socket gets A's packets again.
	fw.Delete(kA)
	sendA(1)
	_ = legA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, from, err := legA.ReadFromUDPAddrPort(buf); err != nil || from != peerA {
		t.Fatalf("after Delete the relay socket got nothing: %v %v", from, err)
	}
}

func prefixNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), 32)}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
