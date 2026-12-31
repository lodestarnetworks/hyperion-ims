//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const (
	lossVIP            = "10.92.0.10"
	lossClients        = "10.92.0.21"
	lossRegistrar      = lossVIP + ":28060"
	lossInitialPackets = 215
)

type lossReturnPhase int

const (
	noReturn lossReturnPhase = iota
	returnAfterRelease
	returnWhileLive
	brokenPath // nobody fails: the holder and its successor lose each other
)

type lossSpec struct {
	Name, IP, Dir, Seed, Data string
	Priority                  int
	RecoverDialogs, Returning bool
	Heartbeat, DeadAfter      time.Duration
	Role                      *groundRole // a node of the mobile trials (site_loss_ground_linux_test.go)
}

// lossHeartbeat is the nodes' heartbeat, 100ms unless HYPERION_LOSS_HEARTBEAT
// says otherwise (1s is the product's default), and lossDeadAfter their
// dead_after, seven of them unless HYPERION_LOSS_DEAD_AFTER does (5s).
func lossHeartbeat() time.Duration {
	return lossSetting("HYPERION_LOSS_HEARTBEAT", 100*time.Millisecond)
}

func lossDeadAfter() time.Duration {
	return lossSetting("HYPERION_LOSS_DEAD_AFTER", 7*lossHeartbeat())
}

func lossSetting(name string, otherwise time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(name)); err == nil && d > 0 {
		return d
	}
	return otherwise
}

type lossStatus struct {
	Held, Ready, PrimaryAlive, SurvivorAlive bool
	HasVIP                                   bool
	Bindings                                 int
	ActiveTokens                             int
	Withdrawn                                map[string]int64
	Sessions                                 []media.SessionInfo
	Live, Recent                             []calls.Call
	CoreDialogs                              int
	Dialogs                                  []string
	Published, Reserved, Media               int
	PrimaryHeardBy                           []string // the members that hear hx1 while this one does not
}
type lossNode struct {
	lossSpec
	cmd    *exec.Cmd
	ask    *json.Encoder
	reply  *json.Decoder
	stop   func()
	killed bool   // by the trial (kill)
	dying  func() // called just before
}

func lossCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The parent uses this pipe only to configure and inspect the nodes. It
// cannot steer an election, replicate a session or update an endpoint.
func lossChild(t *testing.T) {
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.NewFile(3, "status"))
	var s lossSpec
	lossCheck(t, in.Decode(&s))
	// Both lives of a node write to one file, which the parent reads when
	// the trial fails (nodeEvents).
	file, err := os.OpenFile(lossLog(s), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	lossCheck(t, err)
	defer file.Close()
	clusterNodeLog = slog.New(slog.NewTextHandler(file, nil))
	if s.Role != nil {
		groundChild(t, s, in, out)
		return
	}
	hss := &fakeHSS{}
	hss.start(t)
	a := clusterNode(t, hss, s.Name, s.Name, "full", 24710, nil, func(c *config.Config) {
		c.Data.Dir = s.Data
		c.Cluster.RecoverAccountDialogs = s.RecoverDialogs
		c.Cluster.Heartbeat, c.Cluster.DeadAfter = config.D(s.Heartbeat), config.D(s.DeadAfter)
		c.Cluster.Listen, c.Cluster.Dir = s.IP+":24844", s.Dir
		if s.Seed != "" {
			c.Cluster.Peers = []string{s.Seed}
		}
		c.Cluster.Floating = []config.FloatingAddress{{Address: lossVIP + "/24", Interface: s.Name, Priority: s.Priority}}
		c.Media.Builtin.Address = lossVIP
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 32000, 32099
		c.Media.Builtin.Timeout = config.D(10 * time.Second)
		for i, l := range c.Listeners {
			if l.Name == "acc" {
				c.Listeners[i].Address = lossRegistrar
			}
		}
		c.Accounts.Name = "sip:" + lossRegistrar
		c.Accounts.Media, c.Accounts.SRTP = "builtin", "always"
	})
	if s.Seed == "" && !s.Returning {
		for _, number := range []string{deskNumber, deskNoPSTN} {
			lossCheck(t, a.A.Users.Put(accounts.User{Username: number, Enabled: true, HA1: accounts.HA1(number, "lodestar", deskPass)}))
		}
	}
	var poll bool
	for in.Decode(&poll) == nil {
		_, alice := a.A.Users.Get(deskNumber)
		_, bob := a.A.Users.Get(deskNoPSTN)
		st := lossStatus{Held: a.float.holds(netip.MustParseAddr(lossVIP)), Ready: alice && bob,
			PrimaryAlive: a.Cluster.Alive("hx1"), SurvivorAlive: a.Cluster.Alive("hx2"),
			Sessions: a.relay.Load().Sessions(), Live: a.Calls.Live(), Recent: a.Calls.Recent(16, "")}
		st.Bindings = len(a.A.Bindings(""))
		for _, m := range a.Cluster.Members() {
			if m.Name == "hx1" {
				st.PrimaryHeardBy = m.HeardBy
			}
		}
		for _, session := range st.Sessions {
			if _, ok := a.relay.Load().ActiveToken(session.Key); ok {
				st.ActiveTokens++
			}
		}
		iface, err := net.InterfaceByName(s.Name)
		lossCheck(t, err)
		addrs, err := iface.Addrs()
		lossCheck(t, err)
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			lossCheck(t, err)
			st.HasVIP = st.HasVIP || p.Addr().String() == lossVIP
		}
		st.Withdrawn = map[string]int64{}
		note := func(it cluster.Item) {
			if it.Del {
				st.Withdrawn[it.NS+"|"+it.Node+"|"+it.Key] = it.Rev
			}
		}
		for _, it := range a.Cluster.Items(NSDlg) {
			note(it)
			if !it.Del {
				st.CoreDialogs++
			}
		}
		for _, it := range a.Cluster.Items(NSAccountDialog) {
			note(it)
			if !it.Del && !it.Expired(time.Now()) {
				st.Dialogs = append(st.Dialogs, it.Key)
			}
		}
		_, free, total, _ := a.relay.Load().Capacity()
		st.Reserved = total - free
		for _, it := range a.Cluster.Items(NSMedia) {
			note(it)
			if !it.Del {
				st.Media++
			}
			if !it.Del && it.Node == "hx2" {
				st.Published++
			}
		}
		lossCheck(t, out.Encode(st))
	}
}

func lossLog(s lossSpec) string { return filepath.Join(s.Data, "node.log") }

// nodeEvents are what a node logged about its links, the other members and
// the floating address. Nothing about calls or phones is among them.
func (n *lossNode) nodeEvents(t *testing.T) string {
	b, err := os.ReadFile(lossLog(n.lossSpec))
	if err != nil {
		return err.Error()
	}
	var out strings.Builder
	for line := range strings.Lines(string(b)) {
		if strings.Contains(line, "component=cluster") || strings.Contains(line, "floating address") {
			out.WriteString(line)
		}
	}
	return out.String()
}

// takeover reads from the successor's log when it noticed that the holder's
// link closed and when it had the address, as measured from the kill.
func (n *lossNode) takeover(t *testing.T, holder string, killed time.Time) string {
	t.Helper()
	var noticed, taken time.Duration
	for line := range strings.Lines(n.nodeEvents(t)) {
		stamp, rest, _ := strings.Cut(strings.TrimPrefix(line, "time="), " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || at.Before(killed.Truncate(time.Millisecond)) {
			continue
		}
		switch d := at.Sub(killed); {
		case noticed == 0 && strings.Contains(rest, "node="+holder+" ") && strings.Contains(rest, "state=dead"):
			noticed = max(d, 1)
		case taken == 0 && strings.Contains(rest, "floating address taken"):
			taken = d
		}
	}
	return fmt.Sprintf("noticed after %dms, address after %dms", noticed.Milliseconds(), taken.Milliseconds())
}

// tookAddress is when the node had the floating address on its interface, after
// a time, by its log.
func (n *lossNode) tookAddress(t *testing.T, after time.Time) time.Time {
	t.Helper()
	for line := range strings.Lines(n.nodeEvents(t)) {
		stamp, rest, _ := strings.Cut(strings.TrimPrefix(line, "time="), " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err == nil && at.After(after) && strings.Contains(rest, "floating address taken") {
			return at.Add(time.Millisecond) // what is less is not in the log
		}
	}
	t.Fatalf("%s has not taken the address", n.Name)
	panic("unreachable")
}

func (n *lossNode) read(t *testing.T) lossStatus {
	t.Helper()
	var st lossStatus
	lossCheck(t, n.ask.Encode(true))
	lossCheck(t, n.reply.Decode(&st))
	return st
}

// Do not keep a namespace handle after wiring. Killing the child must
// remove its interface without help from the parent.
func (n *lossNode) wire(t *testing.T, bridge netlink.Link) {
	t.Helper()
	ns, err := netns.GetFromPid(n.cmd.Process.Pid)
	lossCheck(t, err)
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	lossCheck(t, err)
	defer h.Close()
	v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: n.Name + "br"}, PeerName: n.Name}
	lossCheck(t, netlink.LinkAdd(v))
	lossCheck(t, netlink.LinkSetMaster(v, bridge))
	lossCheck(t, netlink.LinkSetUp(v))
	peer, err := netlink.LinkByName(n.Name)
	lossCheck(t, err)
	lossCheck(t, netlink.LinkSetNsFd(peer, int(ns)))
	link, err := h.LinkByName(n.Name)
	lossCheck(t, err)
	addr, err := netlink.ParseAddr(n.IP + "/24")
	lossCheck(t, err)
	lossCheck(t, h.AddrAdd(link, addr))
	lossCheck(t, h.LinkSetUp(link))
	lo, err := h.LinkByName("lo")
	lossCheck(t, err)
	lossCheck(t, h.LinkSetUp(lo))
	if n.Role != nil && n.Role.Routed {
		lossCheck(t, h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: routedLink}}))
		site, err := h.LinkByName(routedLink)
		lossCheck(t, err)
		lossCheck(t, h.LinkSetUp(site))
	}
}

func startLossNode(t *testing.T, bridge netlink.Link, i int, leader *lossNode, recoverDialogs bool) *lossNode {
	t.Helper()
	n := &lossNode{lossSpec: lossSpec{Heartbeat: lossHeartbeat(), DeadAfter: lossDeadAfter(), RecoverDialogs: recoverDialogs, Name: fmt.Sprintf("hx%d", i), IP: fmt.Sprintf("10.92.0.%d", i), Dir: t.TempDir(), Data: t.TempDir(), Priority: 240 - 50*i}}
	n.enrol(t, leader)
	return runLossNode(t, bridge, n)
}

// enrol gives a node its place in the leader's cluster, or a cluster of its
// own to lead.
func (n *lossNode) enrol(t *testing.T, leader *lossNode) {
	t.Helper()
	if leader == nil {
		lossCheck(t, cluster.Init(n.Dir, "loss", n.Name))
		return
	}
	n.Seed = leader.IP + ":24844"
	token, err := cluster.NewToken(leader.Dir, n.Seed, time.Minute)
	lossCheck(t, err)
	_, err = cluster.Join(n.Dir, n.Name, token, 5*time.Second)
	lossCheck(t, err)
}

// kill ends the node's process as a crash does: no goodbye, no last copy.
func (n *lossNode) kill(t *testing.T) {
	t.Helper()
	if !n.killed {
		n.killed = true
		if n.dying != nil {
			n.dying()
		}
		lossCheck(t, n.cmd.Process.Kill())
	}
}

func runLossNode(t *testing.T, bridge netlink.Link, n *lossNode) *lossNode {
	t.Helper()
	launchLossNode(t, bridge, n)
	n.read(t)
	return n
}

// launchLossNode starts the node's process and connects it, without waiting
// until it runs.
func launchLossNode(t *testing.T, bridge netlink.Link, n *lossNode) {
	t.Helper()
	launchLossNodeAt(t, bridge, n, nil)
}

// Passing a retained interface restarts only the process. Ordinary launches
// keep their previous semantics and always create a fresh network namespace.
func launchLossNodeAt(t *testing.T, bridge netlink.Link, n *lossNode, host *lossFace) {
	t.Helper()
	exe, err := os.Executable()
	lossCheck(t, err)
	limit := "90s"
	if n.Role != nil && n.Role.LongDrill {
		limit = "7m"
	}
	cmd := exec.Command(exe, "-test.run=^TestSiteLossProtectedMedia$", "-test.timeout="+limit)
	n.cmd = cmd
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	cmd.Env = append(os.Environ(), "HYPERION_LOSS_CHILD=1", "TMPDIR="+t.TempDir(), "GORACE="+os.Getenv("GORACE")+" halt_on_error=1")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	lossCheck(t, err)
	stdout, write, err := os.Pipe()
	lossCheck(t, err)
	t.Cleanup(func() { stdout.Close() })
	cmd.Stdout = os.Stderr
	cmd.ExtraFiles = []*os.File{write}
	trialLease := prepareTrialLease(t, n)
	if trialLease != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, trialLease)
	}
	n.ask, n.reply = json.NewEncoder(stdin), json.NewDecoder(stdout)
	if host == nil {
		err = cmd.Start()
	} else {
		err = host.startReplacement(t, cmd)
	}
	_ = write.Close()
	if trialLease != nil {
		_ = trialLease.Close()
	}
	lossCheck(t, err)
	n.stop = sync.OnceFunc(func() {
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil && !(n.killed && cmd.ProcessState != nil && cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL) {
			t.Errorf("%s failed: %v", n.Name, err)
		}
	})
	t.Cleanup(n.stop)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("%s (returning %t):\n%s", n.Name, n.Returning, n.nodeEvents(t))
		}
	})
	if host == nil {
		n.wire(t, bridge)
	}
	lossCheck(t, n.ask.Encode(n.lossSpec))
}

type lossPhone struct {
	*ua.UA
	sock    *net.UDPConn
	tx, rx  *media.SRTPSession
	target  netip.AddrPort
	ssrc    uint32
	byes    atomic.Int32
	lastBye atomic.Pointer[sip.Message]
	sent    [512]atomic.Int64 // when each packet of the stream went out (unix ns)
}

// say sends packet i of the phone's stream.
func (p *lossPhone) say(i int) error {
	wire, err := p.tx.ProtectRTP(nil, lossPacket(p.ssrc, i))
	if err != nil {
		return err
	}
	p.sent[i].Store(time.Now().UnixNano())
	_, err = p.sock.WriteToUDPAddrPort(wire, p.target)
	return err
}

func newLossPhone(t *testing.T, ctx context.Context, name string, ssrc uint32) *lossPhone {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(lossClients)})
	lossCheck(t, err)
	t.Cleanup(func() { sock.Close() })
	tr, err := ua.Listen(lossClients + ":0")
	lossCheck(t, err)
	t.Cleanup(tr.Close)
	u, err := ua.New(tr, ua.Config{IMSI: name, Username: name, Password: deskPass, Domain: voiceDomain, PCSCF: netip.MustParseAddrPort(lossRegistrar)})
	lossCheck(t, err)
	key, err := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
	lossCheck(t, err)
	u.MediaPort = portOf(sock)
	u.MediaSDP = func(port int) []byte {
		return bytes.ReplaceAll(savpSDP(port, "sendrecv", key), []byte("127.0.0.1"), []byte(lossClients))
	}
	tx, err := media.NewSRTPSession(key)
	lossCheck(t, err)
	lossCheck(t, u.Register(ctx, 600))
	p := &lossPhone{UA: u, sock: sock, tx: tx, ssrc: ssrc}
	u.SetHooks(nil, func(m *sip.Message) {
		p.lastBye.Store(m)
		p.byes.Add(1)
	})
	return p
}

func (p *lossPhone) negotiate(t *testing.T, body []byte) {
	t.Helper()
	proto, target, keys := mediaOf(t, body)
	if proto != "RTP/SAVP" || target.Addr().String() != lossVIP || target.Port() < 32000 || target.Port() > 32099 || len(keys) == 0 {
		t.Fatalf("expected protected floating endpoint, got %s %s (%d crypto lines)", proto, target, len(keys))
	}
	rx, err := media.NewSRTPSession(keys[0])
	lossCheck(t, err)
	p.target, p.rx = target, rx
}

// The sequence number crosses zero during the outage. Keep one SRTP context
// per direction for the whole call, with the timestamp advancing by 20 ms.
func lossPacket(ssrc uint32, i int) []byte {
	p := rtpPCMA(ssrc, uint16(65476+i), bytes.Repeat([]byte{byte(i)}, 160))
	binary.BigEndian.PutUint32(p[4:], uint32(i)*160)
	return p
}

type lossArrival struct {
	at  time.Time
	i   int
	err error
}

func (p *lossPhone) listen(peer uint32) <-chan lossArrival {
	out := make(chan lossArrival, 512)
	go func() {
		defer close(out)
		buf := make([]byte, 2048)
		for {
			size, source, err := p.sock.ReadFromUDPAddrPort(buf)
			now := time.Now()
			if err != nil {
				return
			}
			if source != p.target {
				out <- lossArrival{err: fmt.Errorf("source changed from %v to %v", p.target, source)}
				return
			}
			plain, err := p.rx.UnprotectRTP(buf[:size])
			if err != nil || len(plain) != 172 {
				out <- lossArrival{err: fmt.Errorf("received invalid protected audio packet: %v", err)}
				return
			}
			i := int(binary.BigEndian.Uint16(plain[2:4]) - uint16(65476))
			if !bytes.Equal(plain, lossPacket(peer, i)) {
				out <- lossArrival{err: fmt.Errorf("wrong packet contents at index %d", i)}
				return
			}
			out <- lossArrival{at: now, i: i}
		}
	}()
	return out
}

// checkLossStream checks what p received of peer's stream. The gaps between
// arrivals include any pause of this test's own sender, which shares a loaded
// host with the nodes, so an interruption is judged by the time each packet
// took from peer to p.
func checkLossStream(t *testing.T, p, peer *lossPhone, in <-chan lossArrival, kill, total int) {
	t.Helper()
	var prev time.Time
	var longest, duringReturn, slowest time.Duration
	returned := 0
	n, last, pre, post := 0, -1, 0, 0
	for a := range in {
		if a.err != nil {
			t.Errorf("original stream through %s after %d packets, last accepted index %d of %d: %v",
				p.target, n, last, total-1, a.err)
			return
		}
		if a.i <= last || a.i >= total {
			t.Errorf("out-of-order or unexpected packet %d after %d", a.i, last)
			return
		}
		if n != 0 {
			longest = max(longest, a.at.Sub(prev))
		}
		if a.i >= lossInitialPackets {
			duringReturn = max(duringReturn, a.at.Sub(prev))
			slowest = max(slowest, time.Duration(a.at.UnixNano()-peer.sent[a.i].Load()))
			returned++
		}
		n++
		last, prev = a.i, a.at
		if a.i < kill {
			pre++
		}
		if a.i >= kill+100 {
			post++
		}
	}
	t.Logf("%s received %d/%d, missing=%d, longest interval=%v, pre=%d, final=%d", p.target, n, total, total-n, longest, pre, post)
	if pre < kill-2 || post < total-kill-102 || last != total-1 || longest > 2*time.Second {
		t.Errorf("original protected stream through %s did not recover within budget", p.target)
	}
	if total > lossInitialPackets {
		t.Logf("%s original stream during return %d/%d, longest interval=%v, slowest delivery=%v", p.target, returned, total-lossInitialPackets, duringReturn, slowest)
		if returned != total-lossInitialPackets || slowest > 200*time.Millisecond {
			t.Error("interrupted protected media during owner return")
		}
	}
}

// TestSiteLossProtectedMedia needs a fresh loopback-only Linux network
// namespace. From the repository root with dependencies already cached:
//
//	unshare --user --map-root-user --net -- sh -c 'ip link set lo up && HYPERION_LOSS_NETNS=1 go test -count=1 -v -run "^TestSiteLossProtectedMedia$" ./internal/app'
//
// Three processes share one isolated Ethernet segment.
// This measures media recovery on an Accounts call, not geographic routing,
// mobile access or restoration of the lost process's SIP dialog.
func TestSiteLossProtectedMedia(t *testing.T) {
	requireLossNamespace(t)
	if os.Getenv("HYPERION_LOSS_CHILD") == "1" {
		lossChild(t)
		return
	}
	runProtectedLoss(t, "", noReturn)
}

// TestSiteLossProtectedDialog runs the same election and protected streams
// twice in the isolated lab. Each endpoint gets to release its original
// dialog after the process that handled the INVITE has been killed.
func TestSiteLossProtectedDialog(t *testing.T) {
	requireLossNamespace(t)
	for _, side := range []string{"caller", "callee"} {
		t.Run(side, func(t *testing.T) { runProtectedLoss(t, side, noReturn) })
	}
}

func requireLossNamespace(t *testing.T) {
	t.Helper()
	if os.Getenv("HYPERION_LOSS_NETNS") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a dedicated network namespace (HYPERION_LOSS_NETNS=1)")
	}
}

// lossBridge makes the Ethernet segment that joins the nodes and the phones,
// in a network namespace that must hold nothing else.
func lossBridge(t *testing.T) netlink.Link {
	t.Helper()
	links, err := net.Interfaces()
	lossCheck(t, err)
	if len(links) != 1 || links[0].Name != "lo" || links[0].Flags&net.FlagUp == 0 {
		t.Fatal("requires a fresh network namespace with only lo up")
	}
	// The simulated phones live on the bridge. Give them an address of
	// their own so removing a server port cannot move the phones' MAC.
	// The three IMS nodes still use independent interfaces, addresses,
	// and real neighbour announcements on every change of VIP owner.
	phonesMAC := net.HardwareAddr{0x02, 0x92, 0x00, 0x00, 0x00, 0x21}
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "hxlab", HardwareAddr: phonesMAC}}
	lossCheck(t, netlink.LinkAdd(br))
	t.Cleanup(func() {
		// All children have now exited. Linux can finish deleting their
		// peer interfaces after Wait returns. Leave a pristine namespace
		// for the next direction without deleting a failed node's link.
		if iface, err := net.InterfaceByName("hxlab"); err != nil || !bytes.Equal(iface.HardwareAddr, phonesMAC) {
			t.Error("phone bridge address changed")
		}
		if err := netlink.LinkDel(br); err != nil {
			t.Error(err)
		}
		until := time.Now().Add(20 * time.Second) // the kernel takes its time on a busy host
		for {
			remaining, err := net.Interfaces()
			if err == nil && len(remaining) == 1 && remaining[0].Name == "lo" {
				return
			}
			if time.Now().After(until) {
				t.Error("test network did not return to loopback only")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	addr, err := netlink.ParseAddr(lossClients + "/24")
	lossCheck(t, err)
	lossCheck(t, netlink.AddrAdd(br, addr))
	lossCheck(t, netlink.LinkSetUp(br))
	return br
}

// Empty side is the control with dialog recovery disabled.
func runProtectedLoss(t *testing.T, side string, phase lossReturnPhase) {
	recovery := side != ""
	br := lossBridge(t)
	if recovery {
		outsider, err := netlink.ParseAddr("10.92.0.22/24")
		lossCheck(t, err)
		lossCheck(t, netlink.AddrAdd(br, outsider))
	}
	primary := startLossNode(t, br, 1, nil, recovery)
	second := startLossNode(t, br, 2, primary, recovery)
	third := startLossNode(t, br, 3, primary, recovery)
	eventuallyApp(t, "single primary holder with two linked replicas", func() bool {
		a, b, c := primary.read(t), second.read(t), third.read(t)
		return a.Held && a.SurvivorAlive && !b.Held && !c.Held && b.Ready && c.Ready && b.PrimaryAlive && c.PrimaryAlive && c.SurvivorAlive
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	alice := newLossPhone(t, ctx, deskNumber, 0xa1)
	bob := newLossPhone(t, ctx, deskNoPSTN, 0xb2)
	var invites, refreshes atomic.Int32
	for _, p := range []*lossPhone{alice, bob} {
		p.SetOnReinvite(func(*sip.Message) { refreshes.Add(1) })
	}
	offer := make(chan []byte, 1)
	ack := make(chan struct{}, 1)
	bob.SetOnInvite(func(_ *ua.Dialog, m *sip.Message) (int, []byte) {
		if invites.Add(1) == 1 {
			offer <- bytes.Clone(m.Body)
		}
		return 200, bob.MediaSDP(bob.MediaPort)
	})
	bob.SetOnAck(func(*sip.Message) {
		select {
		case ack <- struct{}{}:
		default:
		}
	})
	dialog, res, err := alice.Call(ctx, "sip:"+deskNoPSTN+"@"+voiceDomain)
	lossCheck(t, err)
	if res == nil || res.StatusCode != 200 {
		t.Fatal("call did not connect")
	}
	select {
	case <-ack:
	case <-ctx.Done():
		t.Fatal("missing ACK")
	}
	alice.negotiate(t, res.Body)
	select {
	case body := <-offer:
		bob.negotiate(t, body)
	case <-ctx.Done():
		t.Fatal("missing SDP offer")
	}
	if alice.target == bob.target {
		t.Fatal("both endpoints received the same port")
	}
	initial := primary.read(t)
	if recovery {
		want := map[string]bool{"accounts/orig": true, "accounts/term": true, "scscf/term": true}
		for _, leg := range initial.Live {
			name := leg.Function + "/" + leg.Leg
			if !want[name] || leg.State != "answered" || leg.CallID != dialog.CallID || leg.FromTag != dialog.LocalTag || leg.ToTag != dialog.RemoteTag || leg.Answered.IsZero() {
				t.Fatalf("unexpected owner leg %s before failure", name)
			}
			delete(want, name)
		}
		if len(want) != 0 || len(initial.Recent) != 0 {
			t.Fatal("incomplete original call")
		}
	}
	if len(initial.Sessions) != 2 || !initial.Held || initial.Reserved != 4 {
		t.Fatalf("expected two active media legs using four port pairs, got %d legs/%d pairs", len(initial.Sessions), initial.Reserved)
	}
	for _, sess := range initial.Sessions {
		if sess.CallID != dialog.CallID || sess.SRTP == "" || sess.Standby {
			t.Fatal("expected two protected legs for the dialled call")
		}
	}
	replicas := func(s lossStatus, standby bool) bool {
		if len(s.Sessions) != len(initial.Sessions) || s.Reserved != initial.Reserved || s.Media != len(initial.Sessions) {
			return false
		}
		for _, sess := range s.Sessions {
			ok := false
			for _, src := range initial.Sessions {
				if sess.Key == src.Key && sess.CallID == src.CallID && sess.SRTP == src.SRTP && sess.Standby == standby {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	eventuallyApp(t, "protected media replicas", func() bool {
		return replicas(second.read(t), true) && replicas(third.read(t), true)
	})
	if recovery {
		eventuallyApp(t, "both standby nodes have the original account and serving dialogs", func() bool {
			for _, node := range []*lossNode{second, third} {
				st := node.read(t)
				if len(st.Dialogs) != 1 || st.Dialogs[0] != dialog.CallID || st.CoreDialogs != 1 || len(st.Live)+len(st.Recent) != 0 {
					return false
				}
			}
			return true
		})
	}
	if phase != noReturn {
		eventuallyApp(t, "live dialog, media and bindings on disk before SIGKILL", func() bool {
			return lossCheckpoint(t, primary, dialog.CallID)
		})
	}
	aIn, bIn := alice.listen(bob.ssrc), bob.listen(alice.ssrc)
	const kill = 60
	total := lossInitialPackets
	var killed time.Time
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for i := 0; i < total; i++ {
		<-ticker.C
		if i == kill {
			if phase == brokenPath {
				breakPath(t, primary, second, true)
			} else {
				killed = time.Now()
				primary.kill(t)
			}
		}
		for _, p := range []*lossPhone{alice, bob} {
			lossCheck(t, p.say(i))
		}
	}
	var returned *lossNode
	if phase == returnWhileLive {
		returned, total = liveOwnerReturn(t, br, primary, second, third, alice, bob, dialog.CallID, ticker, replicas)
	}
	// Drain both sockets before counting the final packets.
	end := time.Now().Add(150 * time.Millisecond)
	lossCheck(t, alice.sock.SetReadDeadline(end))
	lossCheck(t, bob.sock.SetReadDeadline(end))
	checkLossStream(t, alice, bob, aIn, kill, total)
	checkLossStream(t, bob, alice, bIn, kill, total)
	if phase == brokenPath {
		verifyBrokenPath(t, ctx, primary, second, third, alice, bob, dialog, replicas)
		return
	}
	t.Logf("takeover: %s", second.takeover(t, primary.Name, killed))
	if invites.Load() != 1 || refreshes.Load() != 0 {
		t.Errorf("got %d INVITEs and %d re-INVITEs", invites.Load(), refreshes.Load())
	}
	b, c := second.read(t), third.read(t)
	if !b.Held || c.Held || b.PrimaryAlive != (returned != nil) || c.PrimaryAlive != (returned != nil) || !replicas(b, false) || !replicas(c, true) || c.Published != len(initial.Sessions) {
		t.Errorf("expected one successor and a refreshed third replica: held %v/%v, published %d", b.Held, c.Held, c.Published)
	}
	for _, sess := range b.Sessions {
		if sess.Stats.FromCaller.Packets == 0 || sess.Stats.FromCallee.Packets == 0 {
			t.Error("successor did not relay both directions")
		}
	}
	if recovery {
		sender, peer := alice, bob
		if side == "callee" {
			sender, peer = bob, alice
		}
		var stale *sip.Message
		if phase == returnAfterRelease {
			stale = lossBye(dialog)
		}
		if returned != nil {
			releaseReturnedCall(t, ctx, side, sender, peer, dialog.CallID, initial.Live, returned, second, third)
		} else {
			releaseProtectedDialog(t, ctx, side, sender, peer, dialog.CallID, initial.Live, second, third, replicas)
		}
		if invites.Load() != 1 || refreshes.Load() != 0 {
			t.Fatal("unexpected INVITE while releasing the call")
		}
		if phase == returnAfterRelease {
			verifyLossReturn(t, ctx, br, primary, second, third, alice, bob, stale)
		}
		return
	}
	// The lost Accounts dialog cannot authenticate the sender any more.
	// Do not accept a forged route set or mistake media recovery for BYE delivery.
	bye, err := alice.Hangup(ctx, dialog)
	lossCheck(t, err)
	if bye == nil {
		t.Fatal("no BYE response")
	}
	if bye.StatusCode != 481 {
		t.Errorf("expected 481 for the missing dialog, got %d", bye.StatusCode)
	}
	if alice.byes.Load()+bob.byes.Load() != 0 || len(b.Dialogs)+len(c.Dialogs) != 0 {
		t.Fatal("media-only control delivered a BYE or copied release state")
	}
	t.Logf("post-loss BYE status %d", bye.StatusCode)
	// A 10s silence timeout is evaluated by the normal 5s media watch.
	for until := time.Now().Add(18 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		b, c = second.read(t), third.read(t)
		if len(b.Sessions) == 0 && len(c.Sessions) == 0 && b.Media == 0 && c.Media == 0 && b.Reserved == 0 && c.Reserved == 0 {
			t.Log("original calls=1, protected media resumed=1, redials=0, idle cleanup released all sessions and port pairs")
			return
		}
	}
	t.Fatalf("orphaned sessions %d/%d, records %d/%d, reserved pairs %d/%d", len(b.Sessions), len(c.Sessions), b.Media, c.Media, b.Reserved, c.Reserved)
}

// Use the established route set and the same CSeq as the real BYE. Each
// probe is a separate SIP transaction, so it cannot hit a cached response.
func lossBye(d *ua.Dialog) *sip.Message {
	m := &sip.Message{Method: sip.MethodBye, RequestURI: d.Target}
	m.Add(sip.HdrMaxForwards, "70")
	for _, route := range d.RouteSet {
		m.Add(sip.HdrRoute, route)
	}
	m.Add(sip.HdrFrom, d.Local)
	m.Add(sip.HdrTo, d.Remote)
	m.Add(sip.HdrCallID, d.CallID)
	m.Add(sip.HdrCSeq, fmt.Sprintf("%d BYE", d.CSeq+1))
	return m
}

func releaseProtectedDialog(t *testing.T, parent context.Context, side string, sender, peer *lossPhone, id string,
	before []calls.Call, active, standby *lossNode, replicas func(lossStatus, bool) bool) {
	t.Helper()
	d, far := sender.Dialog(id), peer.Dialog(id)
	if d == nil || far == nil || d.LocalTag != far.RemoteTag || d.RemoteTag != far.LocalTag || len(d.RouteSet) == 0 {
		t.Fatal("original phones do not share an established dialog")
	}
	duplicate := lossBye(d)
	if duplicate.FromTag() != d.LocalTag || duplicate.ToTag() != d.RemoteTag {
		t.Fatal("BYE probes need both original tags")
	}
	// Budget starts immediately after streaming. Even an idle watchdog
	// firing at the earliest 10s boundary cannot make this check pass.
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	dst := netip.MustParseAddrPort(lossRegistrar)
	reject := func(label string, tr *ua.Transport, req *sip.Message, want int) {
		t.Helper()
		resp, err := tr.Do(ctx, req, dst, nil)
		lossCheck(t, err)
		if resp == nil || resp.StatusCode != want || resp.CallID() != req.CallID() || resp.Recv == nil || resp.Recv.Src != dst {
			t.Fatalf("%s: got %s, want %d from successor", label, statusOf(resp), want)
		}
	}
	outsider, err := ua.Listen("10.92.0.22:0")
	lossCheck(t, err)
	defer outsider.Close()
	reject("other sender", outsider, lossBye(d), 403)
	// Both phones share an address, but must never share authority.
	reject("wrong UDP port on the same host", peer.T, lossBye(d), 403)
	stale := lossBye(d)
	stale.Set(sip.HdrCSeq, fmt.Sprintf("%d BYE", d.CSeq))
	reject("old sequence", sender.T, stale, 481)
	wrongTag := lossBye(d)
	to, err := sip.ParseAddr(d.Remote)
	lossCheck(t, err)
	to.SetParam("tag", sip.NewTag())
	wrongTag.Set(sip.HdrTo, to.String())
	reject("other tag", sender.T, wrongTag, 481)
	other := lossBye(d)
	other.Set(sip.HdrCallID, sip.NewCallID(""))
	reject("other call", sender.T, other, 481)
	for _, node := range []*lossNode{active, standby} {
		st := node.read(t)
		if !replicas(st, node == standby) || len(st.Dialogs) != 1 || st.Dialogs[0] != id || st.CoreDialogs != 1 ||
			len(st.Live)+len(st.Recent) != 0 {
			t.Fatalf("rejected requests changed %s: media=%d account dialogs=%d serving dialogs=%d live=%d records=%d",
				node.Name, st.Media, len(st.Dialogs), st.CoreDialogs, len(st.Live), len(st.Recent))
		}
	}
	if sender.byes.Load()+peer.byes.Load() != 0 || sender.Dialog(id) != d || peer.Dialog(id) != far {
		t.Fatal("a rejected BYE reached a phone or ended a dialog")
	}

	start := time.Now()
	resp, err := sender.Hangup(ctx, d)
	lossCheck(t, err)
	if resp == nil || resp.StatusCode != 200 || resp.CallID() != id || resp.Recv == nil || resp.Recv.Src != dst {
		t.Fatalf("%s BYE: got %s, want 200 from successor", side, statusOf(resp))
	}
	select {
	case <-far.Ended:
	case <-ctx.Done():
		t.Fatal("far phone did not end the original call")
	}
	msg := peer.lastBye.Load()
	if msg == nil || msg.Recv == nil || msg.Recv.Src != dst || msg.CallID() != id ||
		msg.FromTag() != far.RemoteTag || msg.ToTag() != far.LocalTag || msg.Get(sip.HdrCSeq) != duplicate.Get(sip.HdrCSeq) {
		t.Fatal("far phone did not receive the original dialog's BYE through the floating listener")
	}
	for label, check := range map[string][2]string{
		"delivered From": {msg.Get(sip.HdrFrom), far.Remote}, "delivered To": {msg.Get(sip.HdrTo), far.Local},
		"response From": {resp.Get(sip.HdrFrom), d.Local}, "response To": {resp.Get(sip.HdrTo), d.Remote},
	} {
		got, e1 := sip.ParseAddr(check[0])
		want, e2 := sip.ParseAddr(check[1])
		if e1 != nil || e2 != nil || got.URI.String() != want.URI.String() {
			t.Fatalf("%s identity changed at takeover: %q instead of %q", label, check[0], check[1])
		}
	}
	clean := func(st lossStatus) bool {
		return len(st.Live) == 0 && len(st.Sessions) == 0 && st.Reserved == 0 && st.Media == 0 && st.CoreDialogs == 0 && len(st.Dialogs) == 0
	}
	var b, c lossStatus
	for {
		b, c = active.read(t), standby.read(t)
		if ctx.Err() != nil {
			t.Fatalf("BYE cleanup exceeded 5s: sessions=%d/%d ports=%d/%d live=%d/%d records=%d/%d dialogs=%d/%d core=%d/%d",
				len(b.Sessions), len(c.Sessions), b.Reserved, c.Reserved, len(b.Live), len(c.Live), len(b.Recent), len(c.Recent), len(b.Dialogs), len(c.Dialogs), b.CoreDialogs, c.CoreDialogs)
		}
		if clean(b) && clean(c) && len(b.Recent) == len(before) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	elapsed := time.Since(start)
	if !b.Held || c.Held || len(c.Recent) != 0 {
		t.Fatal("standby took ownership or recorded a second release")
	}
	checkLossRecords(t, side, before, b.Recent, start)

	// Replay the original BYE on the old socket after ownership records
	// have gone, then observe several further replication heartbeats.
	reject("late duplicate", sender.T, duplicate, 481)
	time.Sleep(350 * time.Millisecond)
	after, spare := active.read(t), standby.read(t)
	if !clean(after) || !clean(spare) || !reflect.DeepEqual(after.Recent, b.Recent) || len(spare.Recent) != 0 ||
		sender.byes.Load() != 0 || peer.byes.Load() != 1 || sender.Dialog(id) != nil || peer.Dialog(id) != nil {
		t.Fatal("late duplicate changed call records, resources or phone delivery")
	}
	t.Logf("%s BYE 200, far phone received one BYE, three original records closed, both relays and port reservations released in %v; wrong sender and port 403, stale CSeq, wrong tag, other call and late duplicate 481", side, elapsed)
}

func checkLossRecords(t *testing.T, side string, before, after []calls.Call, start time.Time) {
	t.Helper()
	original := map[string]calls.Call{}
	for _, leg := range before {
		original[leg.Key] = leg
	}
	for _, rec := range after {
		leg, ok := original[rec.Key]
		if !ok || rec.CallID != leg.CallID || rec.Function != leg.Function || rec.Leg != leg.Leg ||
			rec.FromTag != leg.FromTag || rec.ToTag != leg.ToTag || rec.Caller != leg.Caller || rec.Callee != leg.Callee ||
			!rec.Created.Equal(leg.Created) || !rec.Answered.Equal(leg.Answered) || rec.Ended.Before(start) ||
			rec.State != "ended" || rec.Code != 200 || rec.Duration != rec.Ended.Sub(rec.Answered).Seconds() {
			t.Fatalf("incorrect %s/%s release record: state=%s code=%d original times=%t tags=%t", rec.Function, rec.Leg, rec.State, rec.Code,
				rec.Created.Equal(leg.Created) && rec.Answered.Equal(leg.Answered), rec.FromTag == leg.FromTag && rec.ToTag == leg.ToTag)
		}
		if rec.Function == "accounts" {
			if rec.MediaStats == nil || rec.MediaStats.FromCaller.Packets == 0 || rec.MediaStats.FromCallee.Packets == 0 {
				t.Errorf("missing two-way media statistics on accounts/%s", rec.Leg)
			}
		} else if rec.EndedBy != side {
			t.Errorf("serving record ended by %q, want %q", rec.EndedBy, side)
		}
		delete(original, rec.Key)
	}
	if len(original) != 0 {
		t.Fatal("missing release record")
	}
}
