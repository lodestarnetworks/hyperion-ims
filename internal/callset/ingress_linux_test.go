//go:build linux

package callset

import (
	"encoding/binary"
	"math"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Reproduce the native Linux header and timespec without unsafe casts.
func ingressRecord(sec, ns int64) []byte {
	const word = unix.SizeofLong
	b := make([]byte, unix.CmsgSpace(2*word))
	put := func(to []byte, n int64) {
		if word == 8 {
			binary.NativeEndian.PutUint64(to, uint64(n))
		} else {
			binary.NativeEndian.PutUint32(to, uint32(n))
		}
	}
	put(b, int64(unix.CmsgLen(2*word)))
	binary.NativeEndian.PutUint32(b[word:], unix.SOL_SOCKET)
	binary.NativeEndian.PutUint32(b[word+4:], unix.SCM_TIMESTAMPNS)
	put(b[unix.CmsgLen(0):], sec)
	put(b[unix.CmsgLen(0)+word:], ns)
	return b
}

func TestIngressAncillary(t *testing.T) {
	good := ingressRecord(1700000000, 42)
	if got := ingressStamp(good, len(good), 0); got != ingressOrigin+42 {
		t.Fatalf("valid timestamp gave %d", got)
	}
	for n := -1; n <= len(good)+1; n++ {
		if n != len(good) && ingressStamp(good, n, 0) != 0 {
			t.Fatalf("accepted length %d", n)
		}
	}
	for _, flags := range []int{unix.MSG_CTRUNC, unix.MSG_TRUNC} {
		if ingressStamp(good, len(good), flags) != 0 {
			t.Fatalf("accepted truncated sample with flags %d", flags)
		}
	}
	short := ingressRecord(1, 42)
	clear(short[:unix.SizeofLong])
	bad := [][]byte{nil, short, append(ingressRecord(1, 42), 0), append(ingressRecord(1, 42), good...),
		ingressRecord(-1, 0), ingressRecord(1, -1), ingressRecord(1, 1000000000), ingressRecord(0, 0)}
	if unix.SizeofLong == 8 {
		bad = append(bad, ingressRecord(math.MaxInt64, 1), ingressRecord(math.MaxInt64/1000000000, 999999999))
	}
	for i, b := range bad {
		if ingressStamp(b, len(b), 0) != 0 {
			t.Fatalf("accepted invalid record %d", i)
		}
	}
}

func FuzzIngressStamp(f *testing.F) {
	for _, b := range [][]byte{nil, {1, 2, 3}, ingressRecord(1700000000, 42), ingressRecord(-1, 0), ingressRecord(1, 1000000000)} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 128 {
			return
		}
		if ingressStamp(b, len(b), 0) < 0 || ingressStamp(b, len(b)+1, 0) != 0 || ingressStamp(b, len(b), unix.MSG_CTRUNC) != 0 {
			t.Fatal("invalid timestamp handling")
		}
	})
}

// Start reading after the valid datagrams have been queued. No assertion
// depends on a sleep producing a particular scheduling delay.
func TestIngressLinuxUDP(t *testing.T) {
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	from, to := open(), open()
	r := Run{clock: clock{zero: time.Now()}, o: Options{ObserveIngress: true}}
	f := &flow{id: 52, from: from, to: to, size: 160, source: from.LocalAddr().(*net.UDPAddr).AddrPort()}
	reader := r.timestampedReader(f)
	if reader == nil {
		t.Fatal("expected Linux socket timestamp support")
	}
	send := func(b []byte) {
		if _, err := from.WriteToUDPAddrPort(b, to.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
			t.Fatal(err)
		}
	}
	if err := from.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, rtpHeader+f.size)
	f.write(packet, 0, r.clock.now(), 0)
	send(packet)
	send(packet)
	send([]byte{1})
	if err := to.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	reader()
	if len(f.rx.parts) != 1 {
		t.Fatal("missing UDP arrival")
	}
	p := f.rx.parts[0]
	if p.received != 1 || p.twice != 1 || p.wrong != 1 || p.ingress == nil || p.ingress.Samples != 1 ||
		p.ingress.ClockErrors != 0 || p.ingress.Unavailable != 0 ||
		p.ingress.LateAfterArrival+p.ingress.AlreadyLate != p.late.Over60MS {
		t.Fatalf("UDP ingress %+v, receive %+v", p.ingress, p)
	}
	raw, err := to.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var value int
	var getErr error
	err = raw.Control(func(fd uintptr) { value, getErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS) })
	if err != nil || getErr != nil || value != 0 {
		t.Fatalf("timestamp option after run = %d, %v %v", value, err, getErr)
	}
}
