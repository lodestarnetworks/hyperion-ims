//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Only for the disposable independent relay test. The route writer owns
// the old worker's lock until the end of the trial. The sender can lose
// the first reply, but cannot infer a move from a timeout. Local kernel
// inspection is deliberately required, so this is not a two-host lease.
const (
	receiptOld   = "192.0.2.40"
	receiptNew   = "192.0.2.41"
	receiptWait  = 4 * time.Millisecond
	receiptLimit = 350 * time.Millisecond
)

type receiptKey struct {
	Run              uint64
	Link             int
	Target, From, To string
}
type routeMessage struct {
	Key                   receiptKey
	Seq                   int
	Op                    string
	Writes                int
	Began, Applied, Reply int64
}
type routeControl struct {
	mode                                      string
	key                                       receiptKey
	pid                                       int
	lease                                     *os.File
	conn                                      *net.UDPConn
	peer                                      netip.AddrPort
	used                                      bool
	observed, started, acknowledged, verified int64
	answer                                    routeMessage
	queried                                   bool
	ignored                                   int
}

func receiptNS() error {
	if os.Getenv("HYPERION_LOSS_NETNS") != "1" {
		return errors.New("requires private namespace")
	}
	iface, err := net.InterfaceByName("hxlab")
	if err != nil || iface.HardwareAddr.String() != "02:92:00:00:00:21" || iface.Flags&net.FlagUp == 0 {
		return errors.New("wrong lab bridge")
	}
	return nil
}
func receiptRoute(k receiptKey, via string) error {
	if err := receiptNS(); err != nil {
		return err
	}
	ip := net.ParseIP(drillMediaIP).To4()
	dest := &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
	exact, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Dst: dest, Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	routes, err := netlink.RouteGet(ip)
	if err != nil {
		return err
	}
	if len(exact) != 1 || len(routes) != 1 || exact[0].Dst == nil || exact[0].Dst.String() != dest.String() || exact[0].Table != unix.RT_TABLE_MAIN {
		return errors.New("no unique host route")
	}
	for _, r := range []netlink.Route{exact[0], routes[0]} {
		if r.LinkIndex != k.Link || !net.ParseIP(via).Equal(r.Gw) || len(r.MultiPath) != 0 || r.Type != unix.RTN_UNICAST {
			return fmt.Errorf("wrong media path via %s", r.Gw)
		}
	}
	return nil
}
func receiptStamp() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		panic(err)
	}
	return ts.Nano()
}
func routeSend(c *net.UDPConn, to netip.AddrPort, m routeMessage) error {
	b, e := json.Marshal(m)
	if e != nil {
		return e
	}
	n, e := c.WriteToUDPAddrPort(b, to)
	if e != nil {
		return e
	}
	if n != len(b) {
		return errors.New("short control send")
	}
	return nil
}
func routeRead(c *net.UDPConn, peer netip.AddrPort, until time.Time) (routeMessage, error) {
	var m routeMessage
	if err := c.SetReadDeadline(until); err != nil {
		return m, err
	}
	var data [1024]byte
	n, src, e := c.ReadFromUDPAddrPort(data[:])
	if e != nil {
		return m, e
	}
	if n == 0 || n == len(data) || src != peer || json.Unmarshal(data[:n], &m) != nil {
		return m, errors.New("invalid control packet")
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(data[:n], canonical) {
		return m, errors.New("noncanonical reply")
	}
	return m, nil
}

// Re-exec the test program with only this helper selected. It inherits
// one socket and one lease descriptor in the original test namespace.
func TestDrillRouteWriter(t *testing.T) {
	meta := os.Getenv("HYPERION_TEST_ROUTE_WRITER")
	if meta == "" {
		t.Skip("child of the isolated route trial")
	}
	lossCheck(t, receiptNS())
	var cfg routeWriterConfig
	lossCheck(t, json.Unmarshal([]byte(meta), &cfg))
	iface, err := net.InterfaceByName("hxlab")
	lossCheck(t, err)
	k := cfg.Key
	if k.Link != iface.Index || k.Run == 0 || k.Target != drillMediaIP || k.From != receiptOld || k.To != receiptNew || !cfg.Peer.Addr().IsLoopback() {
		t.Fatal("wrong namespace or target")
	}
	fd := os.NewFile(3, "receipt-control")
	lease := os.NewFile(4, "worker-lease")
	if fd == nil || lease == nil {
		t.Fatal("missing receipt descriptors")
	}
	defer lease.Close()
	pc, e := net.FilePacketConn(fd)
	lossCheck(t, e)
	lossCheck(t, fd.Close())
	c := pc.(*net.UDPConn)
	defer c.Close()
	if !c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().IsLoopback() {
		t.Fatal("non-local connection")
	}
	lossCheck(t, receiptRoute(k, k.From))
	for {
		err = unix.FcntlFlock(lease.Fd(), unix.F_SETLKW, &unix.Flock_t{Type: unix.F_WRLCK})
		if err != unix.EINTR {
			break
		}
	}
	lossCheck(t, err)
	send := func(m routeMessage) {
		m.Reply = receiptStamp()
		lossCheck(t, routeSend(c, cfg.Peer, m))
	}
	send(routeMessage{Key: k, Op: "locked"})
	var result routeMessage
	var held *routeMessage
	for {
		request, e := routeRead(c, cfg.Peer, time.Now().Add(10*time.Minute))
		lossCheck(t, e)
		if request.Key != k || request.Writes != 0 || request.Began != 0 || request.Applied != 0 || request.Reply != 0 {
			t.Fatal("unexpected route command")
		}
		switch request.Op {
		case "stop":
			return
		case "replace":
			if request.Seq != 1 || result.Op != "" {
				t.Fatal("repeated replacement")
			}
			lossCheck(t, receiptRoute(k, k.From))
			result = routeMessage{Key: k, Op: "applied", Seq: 1, Began: receiptStamp()}
			if cfg.Mode != "unchanged" {
				r := netlink.Route{LinkIndex: k.Link, Gw: net.ParseIP(k.To), Dst: &net.IPNet{IP: net.ParseIP(k.Target).To4(), Mask: net.CIDRMask(32, 32)}}
				lossCheck(t, netlink.RouteReplace(&r))
				result.Writes++
			}
			result.Applied = receiptStamp()
			if cfg.Mode != "unchanged" {
				lossCheck(t, receiptRoute(k, k.To))
			}
			switch cfg.Mode {
			case "unchanged":
				fake := result
				fake.Writes = 1
				send(fake)
			case "unlocked":
				lossCheck(t, unix.FcntlFlock(lease.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_UNLCK}))
				send(result)
			case "missing", "silent":
				// The route really moved. Suppress the first reply only.
			case "delayed":
				// Hold a copy until after a fresh status reply. It cannot
				// substitute for the required second transaction.
				copy := result
				held = &copy
			case "stale":
				wrong := result
				wrong.Key.Run++
				send(wrong)
				wrong = result
				wrong.Key.To = k.From
				send(wrong)
				send(result)
			case "duplicate":
				send(result)
				send(result)
			case "confirmed":
				send(result)
			default:
				t.Fatal("unknown reply policy")
			}
		case "status":
			if request.Seq != 2 || result.Op == "" {
				t.Fatal("status before move")
			}
			if cfg.Mode == "silent" {
				continue
			}
			if cfg.Mode != "unchanged" {
				lossCheck(t, receiptRoute(k, k.To))
			}
			reply := result
			reply.Op, reply.Seq = "status", 2
			if cfg.Mode == "unchanged" {
				reply.Writes = 1
			}
			send(reply)
			if held != nil {
				time.Sleep(20 * time.Millisecond)
				send(*held)
				held = nil
			}
		case "audit":
			if request.Seq != 3 || result.Writes != 1 {
				t.Fatal("premature audit")
			}
			lossCheck(t, receiptRoute(k, k.To))
			reply := result
			reply.Op, reply.Seq = "audit", 3
			send(reply)
		default:
			t.Fatal("invalid operation")
		}
	}
}

type routeWriterConfig struct {
	Key  receiptKey
	Mode string
	Peer netip.AddrPort
}

func receiptSocket(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	lossCheck(t, err)
	return c
}

func launchRouteControl(t *testing.T, link int, lease *os.File, mode string) *routeControl {
	t.Helper()
	lossCheck(t, receiptNS())
	client, server := receiptSocket(t), receiptSocket(t)
	defer server.Close()
	t.Cleanup(func() { client.Close() })
	file, err := server.File()
	lossCheck(t, err)
	defer file.Close()
	key := receiptKey{Run: rand.Uint64() | 1, Link: link, Target: drillMediaIP, From: receiptOld, To: receiptNew}
	lossCheck(t, receiptRoute(key, key.From))
	meta, err := json.Marshal(routeWriterConfig{Key: key, Mode: mode, Peer: client.LocalAddr().(*net.UDPAddr).AddrPort()})
	lossCheck(t, err)
	exe, err := os.Executable()
	lossCheck(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 11*time.Minute)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestDrillRouteWriter$", "-test.count=1", "-test.timeout=10m")
	cmd.Env = append(os.Environ(), "HYPERION_TEST_ROUTE_WRITER="+string(meta))
	cmd.ExtraFiles = []*os.File{file, lease}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	r := &routeControl{mode: mode, key: key, pid: cmd.Process.Pid, lease: lease, conn: client, peer: server.LocalAddr().(*net.UDPAddr).AddrPort()}
	t.Cleanup(func() {
		defer cancel()
		if err := r.request("stop", 4); err != nil {
			t.Error(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case e := <-done:
			if e != nil {
				t.Errorf("route writer failed: %v %s", e, output.String())
			}
		case <-time.After(3 * time.Second):
			cancel()
			<-done
			t.Errorf("route writer did not stop: %s", output.String())
		}
	})
	return r
}

func (r *routeControl) exclusion() error {
	var lk = unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(r.lease.Fd(), unix.F_GETLK, &lk); err != nil {
		return err
	}
	if lk.Type != unix.F_WRLCK || int(lk.Pid) != r.pid || lk.Start != 0 || lk.Len != 0 || lk.Whence != 0 {
		return errors.New("route writer lacks exclusive worker lease")
	}
	return nil
}

func (r *routeControl) request(op string, seq int) error {
	if err := r.conn.SetWriteDeadline(time.Now().Add(receiptLimit)); err != nil {
		return err
	}
	return routeSend(r.conn, r.peer, routeMessage{Key: r.key, Op: op, Seq: seq})
}
func (r *routeControl) response(op string, seq int, limit time.Duration) (routeMessage, error) {
	until := time.Now().Add(limit)
	for {
		m, e := routeRead(r.conn, r.peer, until)
		if e != nil {
			return routeMessage{}, e
		}
		if m.Key == r.key && m.Op == op && m.Seq == seq {
			return m, nil
		}
		r.ignored++
		if r.ignored > 8 {
			return routeMessage{}, errors.New("excess unrelated route receipts")
		}
	}
}
func (r *routeControl) acquired() error {
	m, err := r.response("locked", 0, 9*time.Minute)
	if err != nil {
		return err
	}
	r.observed = receiptStamp()
	if m.Reply <= 0 || m.Reply > r.observed || m.Writes != 0 || m.Began != 0 || m.Applied != 0 {
		return errors.New("invalid lock notification")
	}
	if err := r.exclusion(); err != nil {
		return err
	}
	return receiptRoute(r.key, r.key.From)
}

// Require fresh lock and route evidence after the reply, even on a clean
// round trip. A lost reply causes a new read, never a repeated mutation.
func (r *routeControl) replace() error {
	if r.used || r.observed == 0 {
		return errors.New("invalid route transfer")
	}
	r.used = true
	if err := r.exclusion(); err != nil {
		return err
	}
	r.started = receiptStamp()
	if err := r.request("replace", 1); err != nil {
		return err
	}
	m, err := r.response("applied", 1, receiptWait)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		r.queried = true
		if err := r.request("status", 2); err != nil {
			return err
		}
		m, err = r.response("status", 2, receiptLimit)
	}
	if err != nil {
		return err
	}
	r.acknowledged = receiptStamp()
	if m.Writes != 1 || m.Began < r.started || m.Applied < m.Began || m.Reply < m.Applied || m.Reply > r.acknowledged {
		return errors.New("invalid route chronology")
	}
	if err := receiptRoute(r.key, r.key.To); err != nil {
		return err
	}
	if err := r.exclusion(); err != nil {
		return err
	}
	r.answer = m
	r.verified = receiptStamp()
	return nil
}

func (r *routeControl) audit(t *testing.T) {
	t.Helper()
	if !r.used || r.verified == 0 {
		t.Fatal("audit before proof")
	}
	lossCheck(t, r.request("audit", 3))
	m, err := r.response("audit", 3, receiptLimit)
	lossCheck(t, err)
	if m.Writes != 1 || m.Began != r.answer.Began || m.Applied != r.answer.Applied || m.Reply < r.verified {
		t.Fatal("writer changed under sender")
	}
	if (r.mode == "missing" || r.mode == "delayed") && !r.queried || (r.mode == "delayed" || r.mode == "duplicate") && r.ignored < 1 || r.mode == "stale" && r.ignored < 2 {
		t.Fatal("reply fault not observed")
	}
	lossCheck(t, receiptRoute(r.key, r.key.To))
	lossCheck(t, r.exclusion())
	t.Logf("TRANSFER mode=%s query=%t ignored=%d writer_pid=%d sender_pid=%d writes=1 lock=true path=true observed_ns=%d start_ns=%d begin_ns=%d applied_ns=%d reply_ns=%d ack_ns=%d verified_ns=%d", r.mode, r.queried, r.ignored, r.pid, os.Getpid(), r.observed, r.started, m.Began, m.Applied, r.answer.Reply, r.acknowledged, r.verified)
}
func (d *drillPlane) initReceipt(t *testing.T, lease *os.File) {
	mode := os.Getenv("HYPERION_TRIAL_RECEIPT")
	if mode == "" {
		return
	}
	if !strings.HasPrefix(t.Name(), "TestIndependentRelayPair/joint/") || os.Getenv("HYPERION_INDEPENDENT_PAIR") == "" || trialLeaseMode(t) != "ordinary" || d.queued {
		t.Fatal("receipt requires joint independent test with ordinary lease")
	}
	switch mode {
	case "confirmed", "missing", "delayed", "stale", "duplicate":
	default:
		t.Fatal("unsupported route reply trial")
	}
	d.receipt = launchRouteControl(t, d.bridge.Attrs().Index, lease, mode)
}
func (d *drillPlane) acquireWorker(lease *os.File) error {
	if d.receipt != nil {
		return d.receipt.acquired()
	}
	return unix.FcntlFlock(lease.Fd(), unix.F_SETLKW, &unix.Flock_t{Type: unix.F_WRLCK})
}

func TestDrillRouteGuards(t *testing.T) {
	if os.Getenv("HYPERION_TEST_ROUTE_GUARDS") != "1" {
		t.Skip("isolated route validation only")
	}
	if os.Getenv("HYPERION_LOSS_NETNS") != "1" {
		t.Fatal("requires private namespace")
	}
	for _, mode := range []string{"confirmed", "missing", "delayed", "duplicate", "stale", "unchanged", "unlocked", "silent"} {
		t.Run(mode, func(t *testing.T) {
			bridge := lossBridge(t)
			(&lossGround{bridge: bridge}).address(t, groundHSS)
			idx := bridge.Attrs().Index
			lease, e := os.CreateTemp(t.TempDir(), "lease")
			lossCheck(t, e)
			t.Cleanup(func() { lease.Close() })
			d := &drillPlane{bridge: bridge}
			lossCheck(t, d.route(&lossNode{lossSpec: lossSpec{IP: receiptOld}}))
			r := launchRouteControl(t, idx, lease, mode)
			lossCheck(t, r.acquired())
			err := r.replace()
			switch mode {
			case "unchanged":
				if err == nil || !strings.Contains(err.Error(), "wrong media path") {
					t.Fatalf("accepted absent replacement: %v", err)
				}
				lossCheck(t, receiptRoute(r.key, r.key.From))
			case "unlocked":
				if err == nil || !strings.Contains(err.Error(), "exclusive worker lease") {
					t.Fatalf("accepted without exclusion: %v", err)
				}
				lossCheck(t, receiptRoute(r.key, r.key.To))
			case "silent":
				if !errors.Is(err, os.ErrDeadlineExceeded) || !r.queried {
					t.Fatalf("missing both receipts: %v", err)
				}
				lossCheck(t, receiptRoute(r.key, r.key.To))
				lossCheck(t, r.exclusion())
			default:
				lossCheck(t, err)
				r.audit(t)
			}
			if err != nil && r.verified != 0 {
				t.Fatal("failed proof opened the gate")
			}
			if r.replace() == nil {
				t.Fatal("repeated replacement")
			}
			t.Logf("GUARD mode=%s verified=%t repeat=false", mode, r.verified != 0)
		})
	}
}
