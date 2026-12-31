//go:build linux

package app

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// Duplicate while the descriptor is pinned. Calling UDPConn.File().Fd()
// would put the shared socket into blocking mode under a live reader.
func dupDrillSocket(s *net.UDPConn) (int, error) {
	raw, err := s.SyscallConn()
	if err != nil {
		return -1, err
	}
	var dup int
	var cause error
	if err := raw.Control(func(fd uintptr) {
		dup, cause = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); err != nil {
		return -1, err
	}
	return dup, cause
}

// One private sequenced packet per pair, in the order supplied by the
// controller. Only the two lab processes have the connected endpoints.
func sendDrillSockets(c *net.UnixConn, id string, sockets [8]*net.UDPConn) error {
	if c == nil || c.RemoteAddr() == nil || c.LocalAddr().Network() != "unixpacket" ||
		!(media.SessionToken{Incarnation: id}).ValidIncarnation() {
		return errors.New("invalid drill socket transfer")
	}
	var fds [8]int
	for i, s := range sockets {
		if s == nil || s.LocalAddr() == nil || s.RemoteAddr() != nil || s.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap() != netip.MustParseAddr(drillMediaIP) {
			return errors.New("invalid drill source socket")
		}
		fd, err := dupDrillSocket(s)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		fds[i] = fd
	}
	if err := c.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	defer c.SetWriteDeadline(time.Time{})
	oob := unix.UnixRights(fds[:]...)
	n, m, err := c.WriteMsgUnix([]byte(id), oob, nil)
	if err == nil && (n != len(id) || m != len(oob)) {
		return io.ErrShortWrite
	}
	return err
}

func recvDrillSockets(c *net.UnixConn, id string, ports [8]int) (_ [8]*net.UDPConn, err error) {
	var sockets, none [8]*net.UDPConn
	if c == nil || c.RemoteAddr() == nil || c.LocalAddr().Network() != "unixpacket" {
		return none, errors.New("invalid drill socket channel")
	}
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return none, err
	}
	defer c.SetReadDeadline(time.Time{})
	var data [32]byte
	oob := make([]byte, unix.CmsgSpace(4*len(sockets)))
	n, m, flags, _, readErr := c.ReadMsgUnix(data[:], oob)
	// ReadMsgUnix uses MSG_CMSG_CLOEXEC on Linux. Account for *all*
	// installed descriptors even on a truncated or misidentified packet.
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
		if err != nil {
			for _, s := range sockets {
				if s != nil {
					s.Close()
				}
			}
		}
	}()
	messages := 0
	for oob = oob[:m]; len(oob) != 0; messages++ {
		if len(oob) < unix.CmsgLen(0) {
			return none, errors.New("short drill control message")
		}
		h, body, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return none, err
		}
		oob = rest
		if h.Level != unix.SOL_SOCKET || h.Type != unix.SCM_RIGHTS {
			continue
		}
		fds, err := unix.ParseUnixRights(&unix.SocketControlMessage{Header: h, Data: body})
		if err != nil {
			return none, err
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "drill-udp"))
		}
	}
	if readErr != nil {
		return none, readErr
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n != len(data) || string(data[:]) != id ||
		!(media.SessionToken{Incarnation: id}).ValidIncarnation() || messages != 1 || len(files) != len(sockets) {
		return none, errors.New("unexpected drill socket packet")
	}
	ip := netip.MustParseAddr(drillMediaIP)
	seen := map[int]bool{}
	for i, f := range files {
		proto, err := unix.GetsockoptInt(int(f.Fd()), unix.SOL_SOCKET, unix.SO_PROTOCOL)
		if err != nil || proto != unix.IPPROTO_UDP {
			return none, errors.New("expected a UDP descriptor")
		}
		pc, err := net.FilePacketConn(f) // owns its own duplicate
		if err != nil {
			return none, err
		}
		s, ok := pc.(*net.UDPConn)
		if !ok {
			pc.Close()
			return none, errors.New("expected a UDP socket")
		}
		sockets[i] = s
		at := s.LocalAddr().(*net.UDPAddr).AddrPort()
		if s.RemoteAddr() != nil || at.Addr() != ip || at.Port() == 0 || int(at.Port()) != ports[i] || seen[ports[i]] {
			return none, errors.New("unexpected drill socket binding")
		}
		seen[ports[i]] = true
	}
	return sockets, nil
}

func TestDrillSocketRights(t *testing.T) {
	requireLossNamespace(t)
	if os.Getenv("HYPERION_DRILL_RIGHTS_CHILD") != "1" {
		exe, err := os.Executable()
		lossCheck(t, err)
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestDrillSocketRights$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "HYPERION_DRILL_RIGHTS_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated descriptor transfer: %v\n%s", err, output)
		}
		return
	}
	ifaces, err := net.Interfaces()
	lossCheck(t, err)
	if len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp != 0 {
		t.Fatal("expected a fresh network namespace")
	}
	lo, err := netlink.LinkByName("lo")
	lossCheck(t, err)
	lossCheck(t, netlink.LinkSetUp(lo))
	addr, err := netlink.ParseAddr(drillMediaIP + "/32")
	lossCheck(t, err)
	lossCheck(t, netlink.AddrAdd(lo, addr))

	ends, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	lossCheck(t, err)
	var channel [2]*net.UnixConn
	for i, fd := range ends {
		f := os.NewFile(uintptr(fd), "drill-pair")
		c, err := net.FileConn(f)
		lossCheck(t, f.Close())
		lossCheck(t, err)
		channel[i] = c.(*net.UnixConn)
		defer c.Close()
	}
	tx, rx := channel[0], channel[1]
	const id = "1234567890abcdef1234567890abcdef"
	var ports [8]int
	var src [8]*net.UDPConn
	bind := func(port int) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(drillMediaIP), Port: port})
	}
	for i := range src {
		ports[i] = 32000 + i
		src[i], err = bind(ports[i])
		lossCheck(t, err)
	}
	bad := src
	bad[7] = nil
	if sendDrillSockets(tx, id, bad) == nil || sendDrillSockets(tx, "A"+id[1:], src) == nil {
		t.Fatal("sent an incomplete or invalid transfer")
	}
	reject := func(want string, order [8]int) {
		t.Helper()
		if got, err := recvDrillSockets(rx, want, order); err == nil || got != [8]*net.UDPConn{} {
			t.Fatal("an invalid transfer returned sockets")
		}
	}
	lossCheck(t, sendDrillSockets(tx, id, src))
	reject("b"+id[1:], ports)
	reordered := ports
	reordered[6], reordered[7] = reordered[7], reordered[6]
	lossCheck(t, sendDrillSockets(tx, id, src))
	reject(id, reordered)

	// The kernel may already have installed some descriptors when it
	// reports a truncated message. All of these references must go away.
	for _, tc := range []struct {
		body  string
		count int
	}{{id, 7}, {id, 9}, {id + "x", 8}} {
		fd, err := dupDrillSocket(src[0])
		lossCheck(t, err)
		fds := make([]int, tc.count)
		for i := range fds {
			fds[i] = fd
		}
		_, _, err = tx.WriteMsgUnix([]byte(tc.body), unix.UnixRights(fds...), nil)
		lossCheck(t, unix.Close(fd))
		lossCheck(t, err)
		reject(id, ports)
	}

	lossCheck(t, sendDrillSockets(tx, id, src))
	got, err := recvDrillSockets(rx, id, ports)
	lossCheck(t, err)
	for i, s := range src {
		fd, err := dupDrillSocket(s)
		lossCheck(t, err)
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		lossCheck(t, unix.Close(fd))
		lossCheck(t, err)
		if flags&unix.O_NONBLOCK == 0 || got[i].LocalAddr().String() != s.LocalAddr().String() {
			t.Fatal("socket changed during transfer")
		}
		lossCheck(t, s.Close())
		if c, err := bind(ports[i]); !errors.Is(err, syscall.EADDRINUSE) {
			if c != nil {
				c.Close()
			}
			t.Fatal("receiver did not retain the original binding")
		}
		lossCheck(t, got[i].Close())
		// Rebinding detects a leaked original, ancillary or converted
		// descriptor from any of the valid and invalid transfers above.
		c, err := bind(ports[i])
		lossCheck(t, err)
		lossCheck(t, c.Close())
	}
}
