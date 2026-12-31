//go:build linux

package media

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ebpf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// TestRelayKernelForwarding needs root in a network namespace of its own:
//
//	go test -c -o media.test ./internal/media
//	ip netns add hxrelay && ip netns exec hxrelay env HYPERION_BPF_NETNS=1 ./media.test -test.run TestRelayKernelForwarding -test.v; ip netns del hxrelay
//
// A call through the relay between parties in two other namespaces: once
// both are latched the kernel forwards their RTP (the console shows it,
// the counters keep the statistics and media timeouts going); starting a
// recording brings the packets back to the relay.
func TestRelayKernelForwarding(t *testing.T) {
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
		return ns
	}
	nsA, nsB := newNS(), newNS()
	defer nsA.Close()
	defer nsB.Close()
	pair := func(ns netns.NsHandle, relay, peer, raddr, paddr string) {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: relay}, PeerName: peer}); err != nil {
			t.Fatal(err)
		}
		rl, _ := netlink.LinkByName(relay)
		pl, _ := netlink.LinkByName(peer)
		a, _ := netlink.ParseAddr(raddr)
		_ = netlink.AddrAdd(rl, a)
		_ = netlink.LinkSetUp(rl)
		_ = netlink.LinkSetNsFd(pl, int(ns))
		h, _ := netlink.NewHandleAt(ns)
		defer h.Close()
		pl, _ = h.LinkByName(peer)
		pa, _ := netlink.ParseAddr(paddr)
		_ = h.AddrAdd(pl, pa)
		_ = h.LinkSetUp(pl)
	}
	pair(nsA, "hxkA", "hxkpA", "10.97.1.1/24", "10.97.1.2/24")
	pair(nsB, "hxkB", "hxkpB", "10.97.2.1/24", "10.97.2.2/24")
	if err := SetKernel([]string{"hxkA", "hxkB"}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = SetKernel(nil) }()
	r, err := NewRelay([]Interface{{Bind: netip.MustParseAddr("10.97.1.1")}, {Name: "core", Bind: netip.MustParseAddr("10.97.2.1")}},
		29700, 29799, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	listen := func(ns netns.NsHandle, addr string) *net.UDPConn {
		_ = netns.Set(ns)
		defer func() { _ = netns.Set(home) }()
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	a := listen(nsA, "10.97.1.2:5000")
	b := listen(nsB, "10.97.2.2:6000")
	body := func(ip string, port int) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n", ip, ip, port))
	}
	ctx := context.Background()
	offer, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, CalleeIface: "core", Body: body("10.97.1.2", 5000)})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.Answer(ctx, SDP{Key: "k", FromCaller: false, CalleeIface: "core", Body: body("10.97.2.2", 6000)})
	if err != nil {
		t.Fatal(err)
	}
	toRelayA, toRelayB := target(t, answer), target(t, offer)
	rtp := func(seq int) []byte {
		p := make([]byte, 172)
		p[0], p[1] = 0x80, 8
		binary.BigEndian.PutUint16(p[2:], uint16(seq))
		binary.BigEndian.PutUint32(p[4:], uint32(seq*160))
		binary.BigEndian.PutUint32(p[8:], 0xAAAA)
		return p
	}
	send := func(c *net.UDPConn, to netip.AddrPort, from, n int) {
		for i := 0; i < n; i++ {
			if _, err := c.WriteToUDPAddrPort(rtp(from+i), to); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	recv := func(c *net.UDPConn, want int, from netip.AddrPort) {
		buf := make([]byte, 1500)
		for got := 0; got < want; got++ {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, src, err := c.ReadFromUDPAddrPort(buf)
			if err != nil || src != from || n != 172 {
				t.Fatalf("got %d of %d: %v from %v", got, want, err, src)
			}
		}
	}
	// Both parties speak: the relay latches them and hands the stream over.
	send(a, toRelayA, 0, 5)
	recv(b, 5, toRelayB)
	send(b, toRelayB, 100, 5)
	recv(a, 5, toRelayA)
	deadline := time.Now().Add(2 * time.Second)
	for !r.Sessions()[0].Kernel {
		if time.Now().After(deadline) {
			t.Fatal("the stream was not handed to the kernel")
		}
		time.Sleep(20 * time.Millisecond)
	}
	before := r.Sessions()[0].Stats.FromCaller.Packets
	send(a, toRelayA, 5, 50)
	recv(b, 50, toRelayB)
	send(b, toRelayB, 105, 20)
	recv(a, 20, toRelayA)
	s := r.Sessions()[0]
	if s.Stats.FromCaller.Packets < before+50 || s.Stats.FromCallee.Packets < 25 || time.Since(s.LastSeen) > time.Second {
		t.Fatalf("kernel counters not in the statistics: %+v", s.Stats)
	}
	// The BPF program itself counted them.
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	st.kmu.Lock()
	var inKernel uint64
	for _, e := range st.kern.entries {
		if e.from == 0 && e.key.Dst.Port()%2 == 0 {
			inKernel = e.last.Packets
		}
	}
	st.kmu.Unlock()
	if inKernel < 50 {
		t.Fatalf("the kernel forwarded %d of the caller's packets", inKernel)
	}
	traffic := r.Traffic()
	if traffic[0].KernelPackets < inKernel || traffic[0].KernelBytes == 0 {
		t.Fatalf("ingress pool missing kernel counters: %+v", traffic)
	}
	// Recording needs the packets: the stream comes back.
	r.SetRecording(t.TempDir(), 8000)
	if _, err := r.StartRecording("k"); err != nil {
		t.Fatal(err)
	}
	if r.Sessions()[0].Kernel {
		t.Fatal("still in the kernel while recording")
	}
	send(a, toRelayA, 55, 10)
	recv(b, 10, toRelayB)
	_, _ = r.Delete(ctx, "k")
	send(a, toRelayA, 65, 5)
	_ = b.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := b.ReadFromUDPAddrPort(make([]byte, 1500)); err == nil {
		t.Fatalf("%d bytes forwarded after the end of the call", n)
	}
}

func kernelBody(ip string, port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", ip, ip, port))
}

// kernelCall sets a call up that the kernel could forward. Its forwarder is an
// empty one, which panics when it is asked.
func kernelCall(t *testing.T) (*Relay, *stream) {
	t.Helper()
	saved := routeTo
	t.Cleanup(func() { routeTo = saved; kernelCur.Store(nil) })
	routeTo = func(netip.Addr) (int, error) { return 1, nil }
	r, err := NewRelay([]Interface{{Bind: netip.IPv4Unspecified(), Advertise: netip.MustParseAddr("192.0.2.1")}}, 41000, 41999, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Offer(t.Context(), SDP{Key: "k", CallID: "call", FromCaller: true, Body: kernelBody("198.51.100.1", 5000)}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Answer(t.Context(), SDP{Key: "k", CallID: "call", Body: kernelBody("203.0.113.1", 6000)}); err != nil {
		t.Fatal(err)
	}
	st := firstStream(r, "k")
	for side := range 2 {
		st.leg(side, 0).latch.Store(true) // both have been heard
	}
	kp := &kernelPath{fw: new(ebpf.Forwarder), ifaces: map[int]string{1: "eth0"}, names: "eth0"}
	if rules, _ := st.kernelRules(kp); len(rules) != 2 {
		t.Fatalf("the kernel could not forward the call: %v", rules)
	}
	kernelCur.Store(kp)
	return r, st
}

// TestKernelAfterEnd: the kernel could forward a call, and the call ends, or one
// of its lines, or a copy of it cannot be kept. Whatever has the rules looked at
// after that, the kernel is not asked to forward again: nobody would take that
// back.
func TestKernelAfterEnd(t *testing.T) {
	for what, end := range map[string]func(*Relay, *stream) error{
		"a hang-up": func(r *Relay, _ *stream) error { _, err := r.Delete(t.Context(), "k"); return err },
		"a hang-up while the rules are made": func(r *Relay, st *stream) (err error) {
			routeTo = func(netip.Addr) (int, error) { _, err = r.Delete(t.Context(), "k"); return 1, nil }
			st.kernelSync() // for a packet that has taught the relay where a party is
			return err
		},
		"an announcement ends after the hang-up": func(r *Relay, st *stream) error {
			g := &generator{st: st, kind: genHold, stop: make(chan struct{})}
			st.gen[0].Store(g)
			_, err := r.Delete(t.Context(), "k")
			g.finish()
			return err
		},
		"the line is refused later": func(r *Relay, _ *stream) error {
			_, err := r.Answer(t.Context(), SDP{Key: "k", CallID: "call", Body: kernelBody("203.0.113.1", 0)})
			return err
		},
		"a copy whose ports are taken": func(r *Relay, _ *stream) error {
			line := StreamSnapshot{Audio: true, Ports: [2]int{42100, 42102}, Latched: [2][2]bool{{true, true}, {true, true}},
				Peers: [2][2]string{{"198.51.100.1:5000", "198.51.100.1:5001"}, {"203.0.113.1:6000", "203.0.113.1:6001"}}}
			if r.Restore(Snapshot{Key: "copy", CallID: "copy", Streams: []StreamSnapshot{line, line}}) == nil {
				return errors.New("two lines on the same ports")
			}
			return nil
		},
	} {
		t.Run(what, func(t *testing.T) {
			r, st := kernelCall(t)
			var err error
			if !safe.Run(nil, what, func() { err = end(r, st) }) {
				t.Fatal("the kernel is asked to forward what has ended")
			}
			if err != nil {
				t.Error(err)
			}
			kernelCur.Store(nil)
			_, _ = r.Delete(t.Context(), "k")
		})
	}
}

// TestKernelAfterRecording: as long as a call is recorded, its packets are needed
// here. When the recording ends before the call does, because it is switched off
// or because there is no file for it, the kernel is asked to forward the call.
func TestKernelAfterRecording(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for what, dir := range map[string]string{"switched off": t.TempDir(), "no file": filepath.Join(file, "recordings")} {
		t.Run(what, func(t *testing.T) {
			r, _ := kernelCall(t)
			t.Cleanup(func() { r.StopRecordings(10 * time.Second) })
			r.SetRecording(dir, 8000)
			before := safe.Panics()
			safe.Run(nil, what, func() {
				if _, err := r.StartRecording("k"); err != nil {
					return
				}
				if safe.Panics() != before {
					t.Error("the kernel is asked to forward a call that is recorded")
				}
				r.SetRecording("", 8000)
			})
			for end := time.Now().Add(5 * time.Second); safe.Panics() == before; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("the kernel is not asked to forward the call")
				}
			}
		})
	}
}
