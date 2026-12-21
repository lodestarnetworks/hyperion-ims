//go:build linux

package media

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// TestFailoverAddressMove needs root in a network namespace of its own,
// like TestRelayKernelForwarding. Two nodes and the parties of a call sit
// on one Ethernet segment (a bridge); the call's media runs through the
// first node on a floating address. The second keeps a copy of the
// session, its sockets bound to the address before it has it. The first
// node fails (its address goes); the second takes the address and
// announces it, the parties' ARP caches follow, and the call's media goes
// on through the second node.
func TestFailoverAddressMove(t *testing.T) {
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
		_ = netns.Set(home)
		t.Cleanup(func() { ns.Close() })
		return ns
	}
	node1, node2, parties := newNS(), newNS(), newNS()
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "hxfbr"}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatal(err)
	}
	_ = netlink.LinkSetUp(br)
	attach := func(ns netns.NsHandle, port, addr string) {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: port, MasterIndex: br.Attrs().Index}, PeerName: port + "x"}); err != nil {
			t.Fatal(err)
		}
		l, _ := netlink.LinkByName(port)
		_ = netlink.LinkSetUp(l)
		p, _ := netlink.LinkByName(port + "x")
		_ = netlink.LinkSetNsFd(p, int(ns))
		h, _ := netlink.NewHandleAt(ns)
		defer h.Close()
		p, _ = h.LinkByName(port + "x")
		_ = h.LinkSetName(p, "hxfe")
		a, _ := netlink.ParseAddr(addr)
		_ = h.AddrAdd(p, a)
		_ = h.LinkSetUp(p)
		lo, _ := h.LinkByName("lo")
		_ = h.LinkSetUp(lo)
	}
	attach(node1, "hxf1", "10.92.0.11/24")
	attach(node2, "hxf2", "10.92.0.12/24")
	attach(parties, "hxfp", "10.92.0.21/24")
	in := func(ns netns.NsHandle, f func()) {
		if err := netns.Set(ns); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = netns.Set(home) }()
		f()
	}
	vipAddr := netip.MustParseAddr("10.92.0.10")
	vip := failover.Address{Prefix: netip.MustParsePrefix("10.92.0.10/24"), Interface: "hxfe", Priority: 100}
	failover.SetFloating([]netip.Addr{vipAddr})
	defer failover.SetFloating(nil)

	var r1, r2 *Relay
	var caller, callee *net.UDPConn
	in(parties, func() {
		caller, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.92.0.21:5000")))
		if err == nil {
			callee, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.92.0.21:6000")))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer caller.Close()
	defer callee.Close()
	body := func(port int) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 10.92.0.21\r\ns=-\r\nc=IN IP4 10.92.0.21\r\nt=0 0\r\nm=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n", port))
	}
	var offer, answer []byte
	ctx := context.Background()
	in(node1, func() {
		if err = failover.Acquire(vip); err != nil {
			return
		}
		if r1, err = NewRelay([]Interface{{Bind: vipAddr}}, 43000, 43099, time.Minute, time.Hour); err != nil {
			return
		}
		if offer, err = r1.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: body(5000)}); err != nil {
			return
		}
		answer, err = r1.Answer(ctx, SDP{Key: "k", FromCaller: false, Body: body(6000)})
	})
	if err != nil {
		t.Fatal(err)
	}
	toA, toB := target(t, answer), target(t, offer)
	if toA.Addr() != vipAddr || toB.Addr() != vipAddr {
		t.Fatalf("the relay must write the floating address: %v %v", toA, toB)
	}
	seq := 0
	// exchange sends packets both ways until n arrive each way (the first
	// ones after a move may be lost while caches update).
	exchange := func(n int, within time.Duration) {
		t.Helper()
		got := [2]int{}
		buf := make([]byte, 1500)
		deadline := time.Now().Add(within)
		for (got[0] < n || got[1] < n) && time.Now().Before(deadline) {
			p := make([]byte, 172)
			p[0], p[1] = 0x80, 8
			binary.BigEndian.PutUint16(p[2:], uint16(seq))
			seq++
			_, _ = caller.WriteToUDPAddrPort(p, toA)
			_, _ = callee.WriteToUDPAddrPort(p, toB)
			for i, c := range []*net.UDPConn{callee, caller} {
				_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				if m, from, err := c.ReadFromUDPAddrPort(buf); err == nil && m == 172 && from.Addr() == vipAddr {
					got[i]++
				}
			}
		}
		if got[0] < n || got[1] < n {
			t.Fatalf("media did not flow: %d and %d packets", got[0], got[1])
		}
	}
	exchange(5, 2*time.Second)
	snap, ok := r1.Snapshot("k")
	if !ok {
		t.Fatal("no snapshot")
	}
	in(node2, func() {
		if r2, err = NewRelay([]Interface{{Bind: vipAddr}}, 43000, 43099, time.Minute, time.Hour); err != nil {
			return
		}
		err = r2.Restore(snap) // the address is not here yet
	})
	if err != nil {
		t.Fatal(err)
	}
	// Node 1 fails, its address with it; node 2 takes over.
	in(node1, func() { err = failover.Release(vip) })
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r1.Delete(ctx, "k")
	start := time.Now()
	in(node2, func() { err = failover.Acquire(vip) })
	if err != nil {
		t.Fatal(err)
	}
	r2.Activate(vipAddr)
	exchange(10, 3*time.Second)
	t.Logf("media flowed again through node 2 within %v of its taking the address", time.Since(start).Round(time.Millisecond))
	if s := r2.Sessions(); len(s) != 1 || s[0].Standby || s[0].Stats.FromCaller.Packets < 10 || s[0].Stats.FromCallee.Packets < 10 {
		t.Fatalf("node 2's session %+v", s)
	}
	_, _ = r2.Delete(ctx, "k")
}
