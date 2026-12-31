//go:build linux

package callset

import (
	"golang.org/x/sys/unix"
	"net"
	"runtime"
	"testing"
	"time"
)

func testReaderCPU(t *testing.T) int {
	t.Helper()
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Fatal(err)
	}
	for i := range 1024 {
		if set.IsSet(i) {
			return i
		}
	}
	t.Fatal("no current test CPU")
	return -1
}

func TestLabReadersRefuseInvalidLayout(t *testing.T) {
	r := &Run{calls: []*call{{}}}
	cpu := testReaderCPU(t)
	if _, err := r.LabReceiveOn([]int{cpu}); err == nil {
		t.Fatal("missing ingress mode accepted")
	}
	r.o.ObserveIngress = true
	for _, layout := range [][]int{nil, {-1}, {1024}, {cpu, cpu}, {1, 2, 3}} {
		if _, err := r.LabReceiveOn(layout); err == nil || r.readers != nil {
			t.Fatal("accepted", layout)
		}
	}
	g, err := r.LabReceiveOn([]int{cpu})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := r.LabReceiveOn([]int{cpu}); err == nil {
		t.Fatal("attached twice")
	}
	g.attach(2, nil)
	if _, _, _, err := g.Close(); err == nil {
		t.Fatal("invalid input not reported")
	}
}

func TestLabReadersPreserveEvidence(t *testing.T) {
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	set := func(c *net.UDPConn, value int) int {
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var inner error
		var current int
		err = raw.Control(func(fd uintptr) {
			if value >= 0 {
				inner = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, value)
				if inner != nil {
					return
				}
			}
			current, inner = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS)
		})
		if err != nil || inner != nil {
			t.Fatal(err, inner)
		}
		return current
	}
	a, b := open(), open()
	if set(a, 1) != 1 || set(b, -1) != 0 {
		t.Fatal("initial mode")
	}
	r := &Run{calls: []*call{{}}, clock: clock{time.Now()}, o: Options{ObserveIngress: true}}
	g, err := r.LabReceiveOn([]int{testReaderCPU(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	for i, pair := range [][2]*net.UDPConn{{a, b}, {b, a}} {
		from, to := pair[0], pair[1]
		f := &flow{id: uint32(123 + i), from: from, to: to, size: 160, source: from.LocalAddr().(*net.UDPAddr).AddrPort()}
		r.calls[0].flows[i] = f
		g.attach(i, f)
		if set(to, -1) != 1 {
			t.Fatal("no timestamps")
		}
		if err := from.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		send := func(packet []byte) {
			t.Helper()
			if _, err := from.WriteToUDPAddrPort(packet, to.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
				t.Fatal(err)
			}
		}
		packet := make([]byte, rtpHeader+160)
		f.write(packet, 0, r.clock.now(), 0)
		send(packet)
		send(packet)
		send([]byte{1})
		send(make([]byte, 3000))
		f.write(packet, 1, r.clock.now(), 0)
		send(packet)
	}
	until := time.Now().Add(2 * time.Second)
	for g.loops[0].reads.Load() != 10 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	for range 2 {
		inputs, closed, reads, err := g.Close()
		if err != nil || inputs != 2 || closed != 2 || reads != 10 {
			t.Fatalf("cleanup or count %d %d %d %v", inputs, closed, reads, err)
		}
	}
	for i, f := range r.calls[0].flows {
		p := f.rx.parts[0]
		if p.received != 2 || p.twice != 1 || p.wrong != 2 || p.ingress == nil || p.ingress.Samples != p.received || !f.rx.uncertain {
			t.Fatalf("direction %d evidence %+v", i, p)
		}
	}
	if set(a, -1) != 1 || set(b, -1) != 0 {
		t.Fatal("timestamp mode leaked")
	}
}

// A reused thread can be the parent of a live test node with Pdeathsig.
// Check the calling thread itself, even on an immediate exit without a read.
func TestLabReaderRestoresCallingThread(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var before, after unix.CPUSet
	if err := unix.SchedGetaffinity(0, &before); err != nil {
		t.Fatal(err)
	}
	g := &LabReaders{}
	g.stopping.Store(true)
	ready := make(chan error, 1)
	g.poll(&phoneLoop{cpu: testReaderCPU(t)}, ready)
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	if err := unix.SchedGetaffinity(0, &after); err != nil {
		t.Fatal(err)
	}
	if before != after || g.fault != nil {
		t.Fatalf("receiver changed the calling thread from %d CPUs to %d, error %v", before.Count(), after.Count(), g.fault)
	}
}
