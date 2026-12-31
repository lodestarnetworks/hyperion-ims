//go:build linux

package app

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The only participant to change descriptor placement is the original
// independent worker. No injected action can release the lock on its behalf.
func trialLeaseMode(t *testing.T) string {
	mode := os.Getenv("HYPERION_TRIAL_LEASE")
	if mode == "" {
		return mode
	}
	root, _, _ := strings.Cut(t.Name(), "/")
	if (mode != "early" && mode != "ordinary") || root != "TestIndependentRelayPair" ||
		os.Getenv("HYPERION_INDEPENDENT_PAIR") == "" || os.Getenv("HYPERION_SPLIT_QUEUE") != "" {
		t.Fatal("lease placement requires an independent relay trial")
	}
	return mode
}

func prepareTrialLease(t *testing.T, n *lossNode) *os.File {
	if n.Role == nil || n.Role.Kind != "relay" || n.Name != "relay0" || trialLeaseMode(t) != "early" {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(n.Data, "running"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	lossCheck(t, err)
	return f
}

// Reserve descriptor 4 through exec, ahead of the runtime's poller. The
// child takes the same POSIX lock itself. The parent closes its unowned
// copy before configuring the child. Never assume any kernel close order.
func trialWorkerLease(t *testing.T, s lossSpec) *os.File {
	path := filepath.Join(s.Data, "running")
	if s.Name != "relay0" || os.Getenv("HYPERION_TRIAL_LEASE") != "early" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		lossCheck(t, err)
		return f
	}
	f := os.NewFile(4, "running")
	if f == nil {
		t.Fatal("missing inherited process lease")
	}
	unix.CloseOnExec(4)
	have, err := f.Stat()
	lossCheck(t, err)
	want, err := os.Lstat(path)
	lossCheck(t, err)
	if !want.Mode().IsRegular() || !os.SameFile(have, want) {
		t.Fatal("wrong inherited process lease")
	}
	return f
}

// Stop only the disposable relay before generating calls. Verify the real
// child retains its lock and route across a pause longer than a frame.
// The watcher must not interpret inactivity or loss of a heartbeat as exit.
func (d *drillPlane) proveTrialLease(t *testing.T, mode string, n *lossNode) {
	proc := n.cmd.Process
	lossCheck(t, proc.Signal(syscall.SIGSTOP))
	defer func() { lossCheck(t, proc.Signal(syscall.SIGCONT)) }()
	eventuallyApp(t, "stopped independent worker", func() bool {
		var st syscall.WaitStatus
		pid, err := syscall.Wait4(proc.Pid, &st, syscall.WUNTRACED|syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			return false
		}
		lossCheck(t, err)
		return pid == proc.Pid && st.Stopped() && st.StopSignal() == syscall.SIGSTOP
	})
	path := filepath.Join(n.Data, "running")
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	lossCheck(t, err)
	defer f.Close()
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", proc.Pid))
	lossCheck(t, err)
	fd := ""
	for _, entry := range entries {
		target, e := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", proc.Pid, entry.Name()))
		lossCheck(t, e)
		if target == path {
			if fd != "" {
				t.Fatal("worker has more than one lease descriptor")
			}
			fd = entry.Name()
		}
	}
	if fd == "" || mode == "early" && fd != "4" {
		t.Fatal("worker lease placement not confirmed")
	}
	select {
	case <-d.moved:
		t.Fatal("route move during stopped worker")
	case <-time.After(50 * time.Millisecond):
	}
	lock := unix.Flock_t{Type: unix.F_WRLCK}
	lossCheck(t, unix.FcntlFlock(f.Fd(), unix.F_GETLK, &lock))
	routes, err := netlink.RouteGet(net.ParseIP(drillMediaIP).To4())
	lossCheck(t, err)
	if lock.Type != unix.F_WRLCK || int(lock.Pid) != proc.Pid || len(routes) != 1 || routes[0].LinkIndex != d.bridge.Attrs().Index || !routes[0].Gw.Equal(net.ParseIP(n.IP)) {
		t.Fatal("paused worker lost exclusion or route")
	}
	t.Logf("LEASE mode=%s fd=%s stopped=true retained=true old_route=true", mode, fd)
}
