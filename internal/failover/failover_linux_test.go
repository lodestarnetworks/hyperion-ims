//go:build linux

package failover

import (
	"bytes"
	"encoding/binary"
	"errors"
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
	// Given up so soon it is not announced again: the later announcements
	// would draw the packets away from the next holder.
	_ = unix.SetsockoptTimeval(arp, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 10000})
	given := time.Now()
	for time.Since(given) < 1300*time.Millisecond {
		n, _, err := unix.Recvfrom(arp, buf, 0)
		if err == nil && n >= 28 && bytes.Equal(buf[14:18], []byte{10, 93, 0, 10}) && time.Since(given) > 100*time.Millisecond {
			t.Fatalf("announced %v after it was given up", time.Since(given))
		}
	}
	// Nor when the right to it has ended and it is still on the interface, as at
	// a node that stood still just after it had taken it, and wakes.
	v4.Until = time.Now().Add(250 * time.Millisecond)
	if err := Acquire(v4); err != nil {
		t.Fatal(err)
	}
	defer Release(v4)
	first := 0
	for taken := time.Now(); time.Since(taken) < 1300*time.Millisecond; {
		n, _, err := unix.Recvfrom(arp, buf, 0)
		if err != nil || n < 28 || !bytes.Equal(buf[14:18], []byte{10, 93, 0, 10}) {
			continue
		}
		if first++; time.Now().After(v4.Until) {
			t.Fatalf("announced %v after the right to it had ended", time.Since(v4.Until))
		}
	}
	if first != 1 || !Held(v4) {
		t.Fatalf("%d announcements while it had the right to the address, which is there: %v", first, Held(v4))
	}
}

// TestWatch needs root in a network namespace of its own, like
// TestAcquireAnnounce. The holder is told when its interface loses an address,
// whoever removed it, and not when it gets one or keeps it for longer.
func TestWatch(t *testing.T) {
	if os.Getenv("HYPERION_BPF_NETNS") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a dedicated network namespace (HYPERION_BPF_NETNS=1)")
	}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "hxwatch"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(link)
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	stop, ended, lost := make(chan struct{}), make(chan error, 1), make(chan netip.Addr, 16)
	go func() {
		ended <- Watch(stop, func(ip netip.Addr) {
			if !ip.IsLinkLocalUnicast() { // the kernel's own, which come and go with links
				lost <- ip
			}
		})
	}()
	time.Sleep(200 * time.Millisecond) // until it listens
	for _, prefix := range []string{"10.95.0.10/24", "fd95::10/64"} {
		a := Address{Prefix: netip.MustParsePrefix(prefix), Interface: "hxwatch", Keep: time.Minute}
		if err := Acquire(a); err != nil {
			t.Fatal(err)
		}
		if err := Renew(a); err != nil {
			t.Fatal(err)
		}
		removed := time.Now()
		if err := Release(a); err != nil {
			t.Fatal(err)
		}
		select {
		case ip := <-lost:
			if ip != a.Prefix.Addr() {
				t.Fatalf("told of %v, want %v", ip, a.Prefix.Addr())
			}
			t.Logf("told of %v %v after it went", ip, time.Since(removed).Round(time.Microsecond))
		case <-time.After(5 * time.Second):
			t.Fatalf("not told that %v has gone", a.Prefix)
		}
	}
	close(stop)
	if err := <-ended; err != nil || len(lost) != 0 {
		t.Fatalf("at the end: %v, told %d times more", err, len(lost))
	}
}

// TestNotPutOnLate: a process that was frozen between two system calls goes on when
// its right to the address has ended. It puts the address on no interface.
func TestNotPutOnLate(t *testing.T) {
	a := Address{Prefix: netip.MustParsePrefix("127.94.0.10/8"), Interface: "lo", Keep: time.Second, Until: time.Now().Add(-time.Millisecond)}
	if err := Acquire(a); !errors.Is(err, ErrLate) || Held(a) {
		t.Errorf("taking the address late: %v, it is there: %v", err, Held(a))
	}
}

// TestAddressOnLoan needs root in a network namespace of its own, like
// TestAcquireAnnounce. The kernel removes an address on loan that nobody
// renews, no more than a second late (KeepFor counts on that). One that an
// operator or DHCP put on the interface keeps the lifetime it has, and only
// Release removes it, as ever.
func TestAddressOnLoan(t *testing.T) {
	if os.Getenv("HYPERION_BPF_NETNS") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a dedicated network namespace (HYPERION_BPF_NETNS=1)")
	}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "hxloan"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(link)
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// lifetime is what the interface's entry has left, in seconds (-1: none).
	lifetime := func(t *testing.T, a Address) int {
		t.Helper()
		_, x, err := entry(a)
		check(t, err)
		if x == nil {
			return -1
		}
		return x.ValidLft
	}
	for _, prefix := range []string{"10.94.0.10/24", "fd94::10/64"} {
		t.Run(prefix, func(t *testing.T) {
			a := Address{Prefix: netip.MustParsePrefix(prefix), Interface: "hxloan"}
			on := func(d time.Duration) Address { b := a; b.Keep = d; return b }
			gone := func(from time.Time, keep time.Duration) {
				t.Helper()
				for Held(a) && time.Since(from) < keep+5*time.Second {
					time.Sleep(time.Millisecond)
				}
				took := time.Since(from)
				t.Logf("on loan for %v, gone after %v", keep, took.Round(time.Millisecond))
				if took < keep-50*time.Millisecond || took > keep+1500*time.Millisecond {
					t.Errorf("on loan for %v, gone after %v", keep, took)
				}
			}
			check(t, Acquire(on(700*time.Millisecond))) // a second is the least
			gone(time.Now(), time.Second)
			if err := Renew(on(time.Second)); !errors.Is(err, ErrGone) || Held(a) {
				t.Fatalf("renewing what is gone: %v, there %v", err, Held(a))
			}
			check(t, Acquire(on(2*time.Second)))
			var last time.Time
			for range 6 {
				time.Sleep(500 * time.Millisecond)
				last = time.Now()
				check(t, Renew(on(2*time.Second)))
			}
			late := on(4 * time.Second)
			late.Until = time.Now()
			if err := Renew(late); !errors.Is(err, ErrLate) || lifetime(t, a) > 2 {
				t.Errorf("renewed when the right to it has ended: %v, lifetime %d", err, lifetime(t, a))
			}
			// Told less than it has left, it keeps what it has.
			check(t, Renew(on(time.Second)))
			gone(last, 2*time.Second)

			for _, tc := range []struct {
				whose string
				left  int
			}{{"an operator's", 0}, {"DHCP's", 3600}} {
				ip, _ := netlink.ParseIPNet(prefix)
				check(t, netlink.AddrAdd(link, &netlink.Addr{IPNet: ip, ValidLft: tc.left, PreferedLft: tc.left}))
				before := lifetime(t, a)
				check(t, Acquire(on(time.Second)))
				check(t, Renew(on(time.Second)))
				removed, err := Reclaim(on(time.Second))
				check(t, err)
				if left := lifetime(t, a); removed || left < 3500 || left > before {
					t.Errorf("%s address: removed %v, lifetime %d, was %d", tc.whose, removed, left, before)
				}
				check(t, Release(a))
				if Held(a) {
					t.Errorf("%s address: not released", tc.whose)
				}
			}

			check(t, Acquire(on(time.Second)))
			for _, want := range []bool{true, false} {
				removed, err := Reclaim(on(time.Second))
				check(t, err)
				if removed != want || Held(a) {
					t.Errorf("reclaimed %v (want %v), still there %v", removed, want, Held(a))
				}
			}
			// The same address under another prefix length is another entry.
			host := a
			host.Prefix = netip.PrefixFrom(a.Prefix.Addr(), a.Prefix.Addr().BitLen())
			check(t, Acquire(host))
			if err := Renew(on(time.Second)); !errors.Is(err, ErrGone) {
				t.Errorf("renewed another entry: %v", err)
			}
			check(t, Release(host))
			a.Interface = "hxnone"
			if err := Renew(on(time.Second)); !errors.Is(err, ErrGone) {
				t.Errorf("an interface that is not there: %v", err)
			}
			if removed, err := Reclaim(on(time.Second)); removed || err != nil {
				t.Errorf("an interface that is not there: %v %v", removed, err)
			}
		})
	}
}
