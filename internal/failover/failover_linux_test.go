//go:build linux

package failover

import (
	"bytes"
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

// TestAcquireAnnounce needs root in a network namespace of its own:
//
//	go test -c -o failover.test ./internal/failover
//	ip netns add hxfail && ip netns exec hxfail env HYPERION_BPF_NETNS=1 ./failover.test -test.v; ip netns del hxfail
//
// Taking a floating address adds it to the interface and announces it on
// the link (a gratuitous ARP request for IPv4, an unsolicited neighbour
// advertisement with the override flag for IPv6), as a neighbour sees;
// giving it up removes it. A socket binds the address before the node
// holds it (IP_FREEBIND).
func TestAcquireAnnounce(t *testing.T) {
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
	peerNS, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer peerNS.Close()
	_ = netns.Set(home)
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "hxfa"}, PeerName: "hxfb"}); err != nil {
		t.Fatal(err)
	}
	la, _ := netlink.LinkByName("hxfa")
	lb, _ := netlink.LinkByName("hxfb")
	_ = netlink.LinkSetUp(la)
	_ = netlink.LinkSetNsFd(lb, int(peerNS))
	h, _ := netlink.NewHandleAt(peerNS)
	lb, _ = h.LinkByName("hxfb")
	_ = h.LinkSetUp(lb)
	h.Close()
	mac := la.Attrs().HardwareAddr

	// capture opens a packet socket on the peer's end.
	capture := func(proto uint16) int {
		var fd int
		if err := netns.Set(peerNS); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = netns.Set(home) }()
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(htons(proto)))
		if err != nil {
			t.Fatal(err)
		}
		ifi, _ := net.InterfaceByName("hxfb")
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifi.Index}); err != nil {
			t.Fatal(err)
		}
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
		return fd
	}
	arp, ip6 := capture(unix.ETH_P_ARP), capture(unix.ETH_P_IPV6)
	defer unix.Close(arp)
	defer unix.Close(ip6)

	v4 := Address{Prefix: netip.MustParsePrefix("10.93.0.10/24"), Interface: "hxfa", Priority: 100}
	v6 := Address{Prefix: netip.MustParsePrefix("fd93::10/64"), Interface: "hxfa", Priority: 100}
	SetFloating([]netip.Addr{v4.Prefix.Addr(), v6.Prefix.Addr()})
	defer SetFloating(nil)
	// A socket binds the address before this node holds it.
	lc := net.ListenConfig{Control: BindControl}
	early, err := lc.ListenPacket(t.Context(), "udp", "10.93.0.10:5060")
	if err != nil {
		t.Fatalf("binding a floating address not held yet: %v", err)
	}
	early.Close()

	if err := Acquire(v4); err != nil {
		t.Fatal(err)
	}
	if !Held(v4) {
		t.Fatal("the IPv4 address is not on the interface")
	}
	buf := make([]byte, 1500)
	for {
		n, _, err := unix.Recvfrom(arp, buf, 0)
		if err != nil {
			t.Fatalf("no gratuitous ARP: %v", err)
		}
		p := buf[:n]
		if len(p) >= 28 && binary.BigEndian.Uint16(p[6:]) == 1 && bytes.Equal(p[8:14], mac) &&
			bytes.Equal(p[14:18], []byte{10, 93, 0, 10}) && bytes.Equal(p[24:28], []byte{10, 93, 0, 10}) {
			break
		}
	}
	if err := Acquire(v6); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("no unsolicited neighbour advertisement")
		}
		n, _, err := unix.Recvfrom(ip6, buf, 0)
		if err != nil {
			continue
		}
		p := buf[:n]
		target := netip.MustParseAddr("fd93::10").As16()
		if len(p) >= 72 && p[6] == 58 && p[7] == 255 && p[40] == 136 && p[44]&0x20 != 0 &&
			bytes.Equal(p[48:64], target[:]) && p[64] == 2 && bytes.Equal(p[66:72], mac) && bytes.Equal(p[24:40], netip.MustParseAddr("ff02::1").AsSlice()) {
			break
		}
	}
	for _, a := range []Address{v4, v6} {
		if err := Release(a); err != nil {
			t.Fatal(err)
		}
		if Held(a) {
			t.Fatalf("%v is still on the interface", a.Prefix)
		}
		if err := Release(a); err != nil {
			t.Fatalf("releasing twice: %v", err)
		}
	}
}
