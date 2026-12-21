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
	"golang.org/x/sys/unix"
)

// packetCore is a tun device the test drives as a packet core's user plane
// does (ogstun): it writes the handsets' IPv6 packets into the kernel and
// reads what the kernel sends them.
type packetCore struct {
	t  *testing.T
	fd int
}

func newPacketCore(t *testing.T, name string) *packetCore {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, _ := unix.NewIfreq(name)
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatal(err)
	}
	_ = unix.SetNonblock(fd, true)
	t.Cleanup(func() { unix.Close(fd) })
	return &packetCore{t: t, fd: fd}
}

func onesSum(b []byte, sum uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func udp6Check(ip []byte) uint16 {
	u := append([]byte(nil), ip[40:]...)
	u[6], u[7] = 0, 0
	pseudo := make([]byte, 40)
	copy(pseudo, ip[8:40])
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(u)))
	pseudo[39] = 17
	sum := onesSum(u, onesSum(pseudo, 0))
	for sum > 0xFFFF {
		sum = sum&0xFFFF + sum>>16
	}
	c := ^uint16(sum)
	if c == 0 {
		c = 0xFFFF
	}
	return c
}

// send writes a handset's UDP packet into the kernel.
func (c *packetCore) send(src, dst netip.AddrPort, payload []byte) {
	b := make([]byte, 48+len(payload))
	binary.BigEndian.PutUint32(b, 6<<28)
	binary.BigEndian.PutUint16(b[4:], uint16(8+len(payload)))
	b[6], b[7] = 17, 64
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	binary.BigEndian.PutUint16(b[40:], src.Port())
	binary.BigEndian.PutUint16(b[42:], dst.Port())
	binary.BigEndian.PutUint16(b[44:], uint16(8+len(payload)))
	copy(b[48:], payload)
	binary.BigEndian.PutUint16(b[46:], udp6Check(b))
	if _, err := unix.Write(c.fd, b); err != nil {
		c.t.Fatal(err)
	}
}

// recv returns the next UDP packet for a handset: its source and payload.
func (c *packetCore) recv(to netip.AddrPort) (netip.AddrPort, []byte) {
	buf := make([]byte, 2048)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pfd := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
		if n, _ := unix.Poll(pfd, 100); n <= 0 {
			continue
		}
		n, err := unix.Read(c.fd, buf)
		if err != nil || n < 48 || buf[0]>>4 != 6 || buf[6] != 17 {
			continue
		}
		p := buf[:n]
		dst := netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[24:40])), binary.BigEndian.Uint16(p[42:]))
		if dst != to {
			continue
		}
		if binary.BigEndian.Uint16(p[46:]) != udp6Check(p) {
			c.t.Fatalf("bad UDP checksum in a packet for the handset: % x", p[:48])
		}
		src := netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[8:24])), binary.BigEndian.Uint16(p[40:]))
		return src, append([]byte(nil), p[48:]...)
	}
	c.t.Fatal("the handset got nothing")
	return netip.AddrPort{}, nil
}

// TestRelayKernelForwardingTunnel needs root in a network namespace of its
// own, like TestRelayKernelForwarding. Handsets behind a packet core's tun
// device speak IPv6 to the relay; the carrier is on IPv4 over Ethernet.
// First a call anchored once, then one anchored twice by the relay (a
// P-CSCF's and a trunk's anchoring on one node): in both the kernel
// forwards between the handset and the carrier, translating between IPv6
// and IPv4, and the twice-anchored call skips the hop between its two
// anchorings. Statistics stay right; a recording takes the call back.
func TestRelayKernelForwardingTunnel(t *testing.T) {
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
	nsB, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer nsB.Close()
	_ = netns.Set(home)
	addr := func(s string) *netlink.Addr {
		a, _ := netlink.ParseAddr(s)
		if a.IP.To4() == nil {
			a.Flags = unix.IFA_F_NODAD
		}
		return a
	}
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "hxuB"}, PeerName: "hxupB"}); err != nil {
		t.Fatal(err)
	}
	rl, _ := netlink.LinkByName("hxuB")
	pl, _ := netlink.LinkByName("hxupB")
	_ = netlink.AddrAdd(rl, addr("10.95.2.1/24"))
	_ = netlink.LinkSetUp(rl)
	_ = netlink.LinkSetNsFd(pl, int(nsB))
	h, _ := netlink.NewHandleAt(nsB)
	pl, _ = h.LinkByName("hxupB")
	_ = h.AddrAdd(pl, addr("10.95.2.2/24"))
	_ = h.LinkSetUp(pl)
	h.Close()
	// The two anchorings of one call talk over the loopback device.
	if lo, err := netlink.LinkByName("lo"); err == nil {
		_ = netlink.LinkSetUp(lo)
	}
	core := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "hxucore"}}
	if err := netlink.LinkAdd(core); err != nil {
		t.Fatal(err)
	}
	cl, _ := netlink.LinkByName("hxucore")
	_ = netlink.AddrAdd(cl, addr("10.95.9.1/32"))
	_ = netlink.LinkSetUp(cl)
	pc := newPacketCore(t, "hxutun")
	tl, _ := netlink.LinkByName("hxutun")
	if err := netlink.AddrAdd(tl, addr("fd99::1/128")); err != nil {
		t.Fatal(err)
	}
	_ = netlink.LinkSetUp(tl)
	_, pool, _ := net.ParseCIDR("fd99:1::/64")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: tl.Attrs().Index, Dst: pool}); err != nil {
		t.Fatal(err)
	}
	if err := SetKernel([]string{"hxutun", "hxuB"}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = SetKernel(nil) }()
	r, err := NewRelay([]Interface{{Bind: netip.MustParseAddr("fd99::1")}, {Name: "core", Bind: netip.MustParseAddr("10.95.9.1")},
		{Name: "external", Bind: netip.MustParseAddr("10.95.2.1")}}, 29800, 29899, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_ = netns.Set(nsB)
	carrier, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.95.2.2:6000")))
	_ = netns.Set(home)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	handset := netip.MustParseAddrPort("[fd99:1::2]:5000")
	sdp4 := func(ip string, port int) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n", ip, ip, port))
	}
	sdp6 := []byte("v=0\r\no=- 1 1 IN IP6 fd99:1::2\r\ns=-\r\nc=IN IP6 fd99:1::2\r\nt=0 0\r\nm=audio 5000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n")
	rtp := func(seq int) []byte {
		p := make([]byte, 172)
		p[0], p[1] = 0x80, 8
		binary.BigEndian.PutUint16(p[2:], uint16(seq))
		binary.BigEndian.PutUint32(p[8:], 0xAAAA)
		return p
	}
	ctx := context.Background()
	buf := make([]byte, 2048)
	// exchange sends n packets each way and checks where they come from.
	exchange := func(toRelayA, toRelayB netip.AddrPort, n, from int) {
		t.Helper()
		for i := 0; i < n; i++ {
			pc.send(handset, toRelayA, rtp(from+i))
			_ = carrier.SetReadDeadline(time.Now().Add(2 * time.Second))
			m, src, err := carrier.ReadFromUDPAddrPort(buf)
			if err != nil || src != toRelayB || m != 172 {
				t.Fatalf("packet %d to %v: the carrier got %d bytes from %v: %v; legs %s", i, toRelayA, m, src, err, dumpLegs(r))
			}
			if _, err := carrier.WriteToUDPAddrPort(rtp(from+i), toRelayB); err != nil {
				t.Fatal(err)
			}
			if src, p := pc.recv(handset); src != toRelayA || len(p) != 172 {
				t.Fatalf("packet %d: the handset got %d bytes from %v", i, len(p), src)
			}
		}
	}
	waitKernel := func(keys ...string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			on := 0
			for _, s := range r.Sessions() {
				for _, k := range keys {
					if s.Key == k && s.Kernel {
						on++
					}
				}
			}
			if on == len(keys) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("not handed to the kernel: %+v", r.Sessions())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	stats := func(key string) (uint64, uint64) {
		for _, s := range r.Sessions() {
			if s.Key == key {
				return s.Stats.FromCaller.Packets, s.Stats.FromCallee.Packets
			}
		}
		return 0, 0
	}
	kernelCount := func(key string) uint64 {
		r.mu.Lock()
		st := r.sessions[key].streams[0]
		r.mu.Unlock()
		st.kernelHarvest()
		st.kmu.Lock()
		defer st.kmu.Unlock()
		var n uint64
		for _, e := range st.kern.entries {
			n += e.last.Packets
		}
		return n
	}

	// Anchored once: IPv6 handset, IPv4 carrier.
	offer, err := r.Offer(ctx, SDP{Key: "one", FromCaller: true, CalleeIface: "external", Body: sdp6})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.Answer(ctx, SDP{Key: "one", FromCaller: false, CalleeIface: "external", Body: sdp4("10.95.2.2", 6000)})
	if err != nil {
		t.Fatal(err)
	}
	toA, toB := target(t, answer), target(t, offer)
	exchange(toA, toB, 3, 0)
	waitKernel("one")
	before := kernelCount("one")
	exchange(toA, toB, 40, 10)
	if got := kernelCount("one") - before; got != 80 {
		t.Fatalf("the kernel forwarded %d packets, want 80", got)
	}
	if a, b := stats("one"); a < 43 || b < 43 {
		t.Fatalf("statistics %d and %d", a, b)
	}
	_, _ = r.Delete(ctx, "one")

	// Anchored twice: handset - P-CSCF anchoring - trunk anchoring - carrier.
	offer1, err := r.Offer(ctx, SDP{Key: "p", FromCaller: true, CalleeIface: "core", Body: sdp6})
	if err != nil {
		t.Fatal(err)
	}
	offer2, err := r.Offer(ctx, SDP{Key: "s", FromCaller: true, CallerIface: "core", CalleeIface: "external", Body: offer1})
	if err != nil {
		t.Fatal(err)
	}
	answer2, err := r.Answer(ctx, SDP{Key: "s", FromCaller: false, CallerIface: "core", CalleeIface: "external", Body: sdp4("10.95.2.2", 6000)})
	if err != nil {
		t.Fatal(err)
	}
	answer1, err := r.Answer(ctx, SDP{Key: "p", FromCaller: false, CalleeIface: "core", Body: answer2})
	if err != nil {
		t.Fatal(err)
	}
	toA, toB = target(t, answer1), target(t, offer2)
	exchange(toA, toB, 3, 100)
	waitKernel("p", "s")
	kp, ks := kernelCount("p"), kernelCount("s")
	pa, pb := stats("p")
	sa, sb := stats("s")
	exchange(toA, toB, 40, 110)
	// Each anchoring forwards its own side's packets straight to the far
	// party; the hop between them carries nothing.
	if p, s := kernelCount("p")-kp, kernelCount("s")-ks; p != 40 || s != 40 {
		t.Fatalf("the kernel forwarded %d and %d packets, want 40 and 40", p, s)
	}
	pa2, pb2 := stats("p")
	sa2, sb2 := stats("s")
	if pa2-pa < 40 || pb2-pb < 40 || sa2-sa < 40 || sb2-sb < 40 {
		t.Fatalf("statistics did not follow: p %d→%d %d→%d, s %d→%d %d→%d", pa, pa2, pb, pb2, sa, sa2, sb, sb2)
	}
	// Recording at the trunk anchoring needs its packets: both anchorings
	// take the call back, and it still flows.
	r.SetRecording(t.TempDir(), 8000)
	if _, err := r.StartRecording("s"); err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Sessions() {
		if s.Kernel {
			t.Fatalf("%s is still in the kernel while the call is recorded", s.Key)
		}
	}
	exchange(toA, toB, 5, 200)
	_, _ = r.Delete(ctx, "p")
	_, _ = r.Delete(ctx, "s")
	if n := countLegs(r); n != 0 {
		t.Fatalf("%d legs still indexed", n)
	}
}

func countLegs(r *Relay) int {
	n := 0
	r.legs.Range(func(any, any) bool { n++; return true })
	return n
}

func dumpLegs(r *Relay) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := ""
	for k, sess := range r.sessions {
		for _, st := range sess.streams {
			for side := 0; side < 2; side++ {
				l := st.leg(side, 0)
				p := l.peer.Load()
				out += fmt.Sprintf("[%s side %d local %v peer %v latched %v] ", k, side, localAddr(l, st.iface(side)), p, l.latch.Load())
			}
		}
	}
	return out
}
