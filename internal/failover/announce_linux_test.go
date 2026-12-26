//go:build linux

package failover

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestAnnounceFailureReported: a failed announcement is reported (it was
// ignored), and its socket closed; a working one is sent three times.
func TestAnnounceFailureReported(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	down := errors.New("network is down")
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	failing := func(int, int, net.HardwareAddr, netip.Addr) (int, error) { return fd, down }
	if err := announceWith(failing, 3, mac, ip, time.Millisecond); !errors.Is(err, down) {
		t.Fatalf("announcement failure not reported: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatal("the socket of a failed announcement is left open")
	}

	var sent atomic.Int32
	fd, err = unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	working := func(int, int, net.HardwareAddr, netip.Addr) (int, error) { sent.Add(1); return fd, nil }
	if err := announceWith(working, 3, mac, ip, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for sent.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := sent.Load(); n != 3 {
		t.Fatalf("%d announcements sent", n)
	}
}
