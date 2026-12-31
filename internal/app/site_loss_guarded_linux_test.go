//go:build linux

package app

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func (s lossSpec) permitDir() string { return filepath.Join(s.Data, "permit") }

func (n *lossNode) permitRequest(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(n.permitDir(), "request"))
	lossCheck(t, err)
	if len(bytes.TrimSpace(b)) == 0 {
		t.Fatalf("%s has no permit request", n.Name)
	}
	return b
}

// The parent plays the external arbiter in this isolated test. It allows
// exactly one process for the entire lifetime of the trial.
func (n *lossNode) grantPermit(t *testing.T) []byte {
	t.Helper()
	b := n.permitRequest(t)
	f, err := os.CreateTemp(n.permitDir(), ".grant-")
	lossCheck(t, err)
	_, err = f.Write(b)
	closeErr := f.Close()
	lossCheck(t, err)
	lossCheck(t, closeErr)
	lossCheck(t, os.Rename(f.Name(), filepath.Join(n.permitDir(), "grant")))
	return b
}

// TestSiteLossGuardedPair isolates only the two IMS bridge ports. Each
// can still reach the phones and policy server. Even a fresh process on
// the standby must wait for permission while the link is broken.
func TestSiteLossGuardedPair(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	policy := g.policy(t, "n5")
	role := groundRole{Kind: "full", Site: "a", Float: groundEdgeVIP, Phones: true, Dual: true, IPsec: true, Policy: "n5", Guarded: true}
	holder := g.add(t, "full-a", 200, role)
	role.Site = "b"
	spare := g.add(t, "full-b", 100, role)
	g.settled(t)
	for _, n := range g.nodes {
		if st := n.look(t); st.Holds || st.Holds6 {
			t.Fatalf("%s took an address before any permit", n.Name)
		}
	}
	request := spare.permitRequest(t)
	grant := holder.grantPermit(t)
	if bytes.Equal(request, grant) {
		t.Fatal("different nodes made identical requests")
	}
	g.ready(t, holder)

	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP6), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	id := alice.call(t, ctx, bob).CallID
	replicated := func(st groundStatus) bool {
		return st.Kept == 2 && st.Legs == 2 && st.Copies == 2
	}
	eventuallyApp(t, "both legs, relay copies and grants before partition", func() bool {
		return holder.look(t).answered("pcscf", id) == 2 && replicated(spare.look(t)) && len(policy.voice()) == 2
	})
	checkDualEdge(t, holder, spare, edgeLoss{ipv6: 1, ipsec: true}, id, alice, bob)
	began := holder.look(t).legTimes(id)
	talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
	defer talk.stop(0)
	if !talk.both(0, 50, 10*time.Second) {
		t.Fatal("no two-way speech before partition")
	}

	// Preserve the standby's namespace, including its isolated bridge
	// port. Rewiring it would briefly reconnect the two during restart.
	host := spare.face(t)
	observe := func() (groundStatus, groundStatus) {
		t.Helper()
		b, a := spare.look(t), holder.look(t)
		if b.Holds || b.Holds6 || b.Phones != 0 || b.Relays != 0 || b.answered("pcscf", id) != 0 {
			t.Fatalf("unpermitted node IPv4=%t IPv6=%t phones=%d relays=%d", b.Holds, b.Holds6, b.Phones, b.Relays)
		}
		if !a.Holds || !a.Holds6 || a.Protected != 2 || a.Relays != 2 || a.answered("pcscf", id) != 2 {
			t.Fatalf("owner IPv4=%t IPv6=%t protected=%d relays=%d", a.Holds, a.Holds6, a.Protected, a.Relays)
		}
		return a, b
	}
	isolated := func(phase string) {
		t.Helper()
		eventuallyApp(t, "both nodes see only themselves", func() bool {
			a, b := observe()
			return len(a.Alive) == 1 && len(b.Alive) == 1
		})
		start := time.Now()
		for time.Since(start) < 2*lossDeadAfter() {
			a, b := observe()
			if len(a.Alive) != 1 || len(b.Alive) != 1 {
				t.Fatal("link returned before it was restored")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !talk.both(int(talk.sent.Load())+1, 10, 2*time.Second) {
			t.Fatalf("no fresh speech both ways %s", phase)
		}
		t.Logf("GUARDED %s isolated=%v owner=%s standby=%s", phase, time.Since(start), holder.Name, spare.Name)
	}
	talk.lose()
	breakPath(t, holder, spare, true)
	isolated("before restart")
	spare.kill(t)
	spare.stop()
	spare = g.restartOn(t, spare, host)
	spare.look(t)
	if next := spare.permitRequest(t); bytes.Equal(request, next) || bytes.Equal(grant, next) {
		t.Fatal("standby did not make a distinct request after restart")
	}
	isolated("after restart")
	breakPath(t, holder, spare, false)
	// A disconnected member can be waiting 15 seconds between dials.
	for until := time.Now().Add(30 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		a, b := observe()
		if len(a.Alive) == 2 && len(b.Alive) == 2 && replicated(b) {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("link or standby copies missing after reconnect, alive=%d/%d kept=%d legs=%d copies=%d", len(a.Alive), len(b.Alive), b.Kept, b.Legs, b.Copies)
		}
	}
	if !talk.end(t, 2*time.Second) {
		t.Fatal("speech did not survive partition and restart")
	}
	checkDualEdge(t, holder, spare, edgeLoss{ipv6: 1, ipsec: true}, id, alice, bob)
	if ended, rest := policy.released(); len(ended)+len(rest) != 0 || len(policy.voice()) != 2 || alice.told() || bob.told() {
		t.Fatal("a phone or a bearer was released before hang-up")
	}
	if bye, told := groundHangUp(t, ctx, id, bob, &alice.lossEnd); bye != "200 OK" || !told {
		t.Fatalf("hang-up got %s, other phone notified=%t", bye, told)
	}
	eventuallyApp(t, "both media copies and call legs released", func() bool {
		a, b := holder.look(t), spare.look(t)
		return a.Relays == 0 && b.Copies == 0 && b.Legs == 0 && a.recorded("pcscf", id) == 2
	})
	if got := holder.look(t).kept(id, began); got != "each leg once, from its start" || spare.look(t).recorded("pcscf", id) != 0 {
		t.Fatalf("inconsistent call records after hang-up, owner reports %s", got)
	}
	policy.settled(t, 2, "")
	// Check the intervals between polls as well. Both standby lifetimes
	// write to the same file.
	for n, want := range map[*lossNode]int{holder: 1, spare: 0} {
		log, err := os.ReadFile(lossLog(n.lossSpec))
		lossCheck(t, err)
		if got := bytes.Count(log, []byte(`msg="floating address taken"`)); got != want {
			t.Fatalf("%s took the address pair %d times, want %d", n.Name, got, want)
		}
	}
	t.Log("GUARDED one owner, no takeover during partition or restart, copies restored, both bearers released after hang-up")
}

// The parent is the only external controller in these tests. Unlike the
// IMS peer it can wait for process death and inspect the old kernel. Only
// a retained, isolated test namespace may be altered here.
func (host *lossFace) excludeOld(t *testing.T, crashed bool, addresses ...string) {
	t.Helper()
	for pass := 0; pass < 2; pass++ {
		ips, err := host.h.AddrList(host.link, netlink.FAMILY_ALL)
		lossCheck(t, err)
		for _, ip := range ips {
			if !slices.Contains(addresses, ip.IP.String()) {
				continue
			}
			if pass == 1 || !crashed {
				t.Fatalf("previous interface still holds %s", ip.IP)
			}
			// The test process has already been killed and reaped. Its host
			// can still own both leases. Retire them and verify the result.
			err = host.h.AddrDel(host.link, &ip)
			if err != nil && !errors.Is(err, syscall.EADDRNOTAVAIL) {
				t.Fatal(err)
			}
		}
	}
}

func TestSiteLossGuardedTransfer(t *testing.T) {
	requireLossNamespace(t)
	for _, how := range []string{"crash", "withdraw"} {
		t.Run(how, func(t *testing.T) { guardedTransfer(t, how == "crash") })
	}
}

func guardedTransfer(t *testing.T, crash bool) {
	guardedTransferTrial(t, crash, nil)
}

// TestSiteLossGuardedLinkCut compares the same failed access port with
// and without an independent peer path. The parent owns the virtual switch
// and the child lifetimes. A switch event can prompt exclusion, never a grant.
// This cannot detect a black hole that leaves the port up.
func TestSiteLossGuardedLinkCut(t *testing.T) {
	requireLossNamespace(t)
	if os.Getenv("HYPERION_GUARDED_LINK_CUT") != "1" {
		t.Skip("set HYPERION_GUARDED_LINK_CUT=1 in the isolated lab")
	}
	for _, path := range []string{"all", "separate"} {
		t.Run(path, func(t *testing.T) {
			guardedTransferTrial(t, true, &guardedPortCut{separate: path == "separate"})
		})
	}
}

type guardedPortCut struct {
	separate       bool
	port           netlink.Link
	spare          *lossFace
	updates        chan netlink.LinkUpdate
	request        []byte
	down, observed time.Time
}

// The extra route is strictly to the other node's own address. In both
// variants the policy server, HSS and both phones still use the access port.
func (c *guardedPortCut) arm(t *testing.T, holder, spare *lossNode, host *lossFace, alice, bob *lossMobile) {
	t.Helper()
	c.spare = spare.face(t)
	c.request = spare.permitRequest(t)
	state := spare.look(t)
	if state.PermitClear || state.Holds || state.Holds6 || state.Relays != 0 || state.Phones != 0 ||
		state.Kept != 2 || state.Copies != 2 || state.Legs != 2 || len(state.Alive) != 2 {
		t.Fatal("expected a connected, unpermitted standby with both replicas")
	}
	for _, side := range []struct {
		near, far *lossNode
		face      *lossFace
	}{{holder, spare, host}, {spare, holder, c.spare}} {
		h := side.face.h
		peer := side.face.link
		if c.separate {
			wan, err := h.LinkByName(side.near.Name + "wan")
			lossCheck(t, err)
			a := wan.Attrs()
			if a.RawFlags&unix.IFF_LOWER_UP == 0 || a.Statistics == nil || a.Statistics.RxPackets == 0 || a.Statistics.TxPackets == 0 {
				t.Fatal("independent peer path has not carried two-way traffic")
			}
			peer = wan
		}
		check := func(ip net.IP, want netlink.Link) {
			t.Helper()
			r, err := h.RouteGet(ip)
			lossCheck(t, err)
			if len(r) != 1 || r[0].LinkIndex != want.Attrs().Index {
				t.Fatalf("route to %v does not use %s", ip, want.Attrs().Name)
			}
		}
		check(net.ParseIP(side.far.IP).To4(), peer)
		check(net.ParseIP(groundHSS).To4(), side.face.link)
		if side.near == holder {
			for _, p := range []*lossMobile{alice, bob} {
				check(p.sock.LocalAddr().(*net.UDPAddr).IP, side.face.link)
			}
		}
	}
	c.updates = make(chan netlink.LinkUpdate, 64)
	done := make(chan struct{})
	lossCheck(t, netlink.LinkSubscribe(c.updates, done))
	t.Cleanup(func() { close(done) })
	link, err := netlink.LinkByName(holder.Name + "br")
	lossCheck(t, err)
	c.port = link
	c.confirm(t, host, false)
	holder.checkPairHolder(t, "before")
	t.Logf("GUARDED_PATH separate=%t routes_checked=true holder_up=true spare_up=true heartbeat=%v dead_after=%v", c.separate, holder.Heartbeat, holder.DeadAfter)
}

// Read the actual switch port and both hosts independently. A matching
// notification alone may already be stale or concern a replacement link.
func (c *guardedPortCut) confirm(t *testing.T, host *lossFace, down bool) {
	t.Helper()
	port, err := netlink.LinkByIndex(c.port.Attrs().Index)
	lossCheck(t, err)
	a, was := port.Attrs(), c.port.Attrs()
	if a.Name != was.Name || a.MasterIndex == 0 || a.MasterIndex != was.MasterIndex ||
		!bytes.Equal(a.HardwareAddr, was.HardwareAddr) || (a.Flags&net.FlagUp == 0) != down {
		t.Fatal("unexpected switch port or state")
	}
	for _, face := range []*lossFace{host, c.spare} {
		link, err := face.h.LinkByIndex(face.link.Attrs().Index)
		lossCheck(t, err)
		at := link.Attrs()
		if at.Name != face.link.Attrs().Name || !bytes.Equal(at.HardwareAddr, face.link.Attrs().HardwareAddr) ||
			at.Flags&net.FlagUp == 0 || (at.RawFlags&unix.IFF_LOWER_UP == 0) != (face == host && down) {
			t.Fatalf("unexpected carrier or interface on %s", at.Name)
		}
		if c.separate {
			wan, err := face.h.LinkByName(at.Name + "wan")
			lossCheck(t, err)
			if wan.Attrs().RawFlags&unix.IFF_LOWER_UP == 0 {
				t.Fatal("independent peer path also failed")
			}
		}
	}
}

func (c *guardedPortCut) observe(t *testing.T, host *lossFace) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case event, ok := <-c.updates:
			if !ok {
				t.Fatal("port observer stopped")
			}
			if event.Header.Type != unix.RTM_NEWLINK || event.Link == nil {
				continue
			}
			a := event.Link.Attrs()
			if a.Index != c.port.Attrs().Index || a.Name != c.port.Attrs().Name || a.Flags&net.FlagUp != 0 {
				continue
			}
			c.confirm(t, host, true)
			c.observed = time.Now()
			return
		case <-timer.C:
			t.Fatal("no matching independent switch event, refusing transfer")
		}
	}
}

func guardedTransferTrial(t *testing.T, crash bool, cut *guardedPortCut) {
	g := newLossGround(t)
	policy := g.policy(t, "n5")
	role := groundRole{Kind: "full", Site: "a", Float: groundEdgeVIP, Phones: true, Dual: true, IPsec: true, Policy: "n5", Guarded: true, Preempt: true}
	first := g.add(t, "full-a", 200, role)
	role.Site = "b"
	second := g.add(t, "full-b", 100, role)
	if cut != nil && cut.separate {
		joinApart(t, first, second)
	}
	g.settled(t)
	old := first.grantPermit(t)
	g.ready(t, first)
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP6), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	id := alice.call(t, ctx, bob).CallID
	eventuallyApp(t, "protected call copied", func() bool {
		s := second.look(t)
		return !s.PermitClear && s.Copies == 2 && s.Legs == 2 && s.Kept == 2 && len(policy.voice()) == 2
	})
	began := first.look(t).legTimes(id)
	host := first.face(t)
	talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
	defer talk.stop(0)
	if !talk.both(0, 50, 10*time.Second) {
		t.Fatal("missing audio before the action")
	}
	var start time.Time
	if cut != nil {
		checkDualEdge(t, first, second, edgeLoss{ipv6: 1, ipsec: true}, id, alice, bob)
		cut.arm(t, first, second, host, alice, bob)
		start = talk.lose()
		cut.down = first.cutPort(t, cut.port)
		cut.observe(t, host)
	} else {
		start = talk.markLoss()
	}
	if crash {
		first.kill(t)
		first.stop()
		if first.cmd.ProcessState == nil || first.cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatal("missing proof of process exit")
		}
	} else {
		lossCheck(t, os.Remove(filepath.Join(first.permitDir(), "grant")))
		eventuallyApp(t, "the previous grant retired with a fresh request", func() bool {
			s := first.look(t)
			return !bytes.Equal(first.permitRequest(t), old) && !s.Holds && !s.Holds6 && s.Phones == 0 && s.Relays == 0
		})
	}
	host.excludeOld(t, crash, groundEdgeVIP, groundEdgeVIP6)
	excluded := time.Since(start)
	eventuallyApp(t, "no competing live claim at standby", func() bool {
		s := second.look(t)
		if s.Holds || s.Holds6 || s.Relays != 0 {
			t.Fatal("acquired without a permit")
		}
		return s.PermitClear && (!crash || len(s.Alive) == 1)
	})
	if !crash {
		// An old file must not reactivate the former owner.
		lossCheck(t, os.WriteFile(filepath.Join(first.permitDir(), "grant"), old, 0600))
	}
	if cut != nil {
		cut.confirm(t, host, true)
		host.excludeOld(t, false, groundEdgeVIP, groundEdgeVIP6)
		if !bytes.Equal(cut.request, second.permitRequest(t)) {
			t.Fatal("standby request changed before grant")
		}
	}
	grantAt := time.Since(start)
	second.grantPermit(t)
	eventuallyApp(t, "successor has both addresses, protected phones and media", func() bool {
		s := second.look(t)
		return s.Holds && s.Holds6 && s.Relays == 2 && s.Protected == 2 && s.answered("pcscf", id) == 2
	})
	t.Logf("TRANSFER previous_excluded=%v grant_at=%v active_at=%v", excluded, grantAt, time.Since(start))
	budget := 2 * time.Second
	if cut != nil {
		second.checkPairCut(t, start, cut.down)
		t.Logf("GUARDED_CUT separate=%t cut_us=%d observed_us=%d excluded_us=%d grant_us=%d port_down=true previous_gone=true", cut.separate, cut.down.Sub(start).Microseconds(), cut.observed.Sub(start).Microseconds(), excluded.Microseconds(), grantAt.Microseconds())
		if !cut.separate {
			budget += lossDeadAfter()
		}
	}
	if !talk.end(t, budget) {
		t.Fatal("speech did not return")
	}
	if cut != nil {
		cut.confirm(t, host, true)
		host.excludeOld(t, false, groundEdgeVIP, groundEdgeVIP6)
		lossCheck(t, netlink.LinkSetUp(cut.port))
		cut.confirm(t, host, false)
		host.excludeOld(t, false, groundEdgeVIP, groundEdgeVIP6)
	}
	if crash {
		first = g.restartOn(t, first, host)
		first.look(t)
		if bytes.Equal(first.permitRequest(t), old) {
			t.Fatal("stale process grant survived restart")
		}
	}
	// The original, higher-priority member has preemption configured.
	// Its previous grant is still on disk, including in the crash case.
	eventuallyApp(t, "previous owner is a replica only", func() bool {
		a, b := first.look(t), second.look(t)
		if a.Holds || a.Holds6 || !b.Holds || !b.Holds6 {
			t.Fatal("old grant contested the new owner")
		}
		return len(a.Alive) == 2 && len(b.Alive) == 2 && a.Kept == 2 && a.Legs == 2 && a.Copies == 2
	})
	for _, pair := range [][2]*lossMobile{{alice, bob}, {bob, alice}} {
		if got := pair[0].changes(t, ctx, id, pair[1]); got != "all of it" {
			t.Fatal(got)
		}
	}
	checkDualEdge(t, second, second, edgeLoss{ipv6: 1, ipsec: true}, id, alice, bob)
	if res, told := groundHangUp(t, ctx, id, bob, &alice.lossEnd); res != "200 OK" || !told {
		t.Fatalf("hang-up %s, peer told %t", res, told)
	}
	eventuallyApp(t, "one pair of records from the original start and no media", func() bool {
		a, b := first.look(t), second.look(t)
		return a.recorded("pcscf", id) == 0 && a.Copies == 0 && a.Legs == 0 && b.Relays == 0 && b.kept(id, began) == "each leg once, from its start"
	})
	policy.settled(t, 2, "")
	for _, n := range g.nodes {
		log, err := os.ReadFile(lossLog(n.lossSpec))
		lossCheck(t, err)
		if got := bytes.Count(log, []byte(`msg="floating address taken"`)); got != 1 {
			t.Fatalf("%s took the pair %d times", n.Name, got)
		}
	}
	t.Log("TRANSFER original protected call changed and cleared once, no automatic failback")
}

// TestSiteLossGuardedPause shows the availability cost of refusing an
// ambiguous takeover. The old kernel drops both addresses but the process
// has not exited. Do not grant anything while its retirement is unconfirmed.
func TestSiteLossGuardedPause(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	role := groundRole{Kind: "full", Site: "a", Float: groundEdgeVIP, Phones: true, Dual: true, IPsec: true, Guarded: true, Preempt: true}
	first := g.add(t, "full-a", 200, role)
	role.Site = "b"
	second := g.add(t, "full-b", 100, role)
	g.settled(t)
	old := first.grantPermit(t)
	g.ready(t, first)
	host := first.face(t)
	if s := first.look(t); !s.Holds || !s.Holds6 {
		t.Fatal("primary did not hold both addresses")
	}
	start := time.Now()
	lossCheck(t, first.cmd.Process.Signal(syscall.SIGSTOP))
	t.Cleanup(func() { _ = first.cmd.Process.Signal(syscall.SIGCONT) })
	eventuallyApp(t, "a stopped process in the old namespace", func() bool {
		var st syscall.WaitStatus
		pid, err := syscall.Wait4(first.cmd.Process.Pid, &st, syscall.WUNTRACED|syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			return false
		}
		lossCheck(t, err)
		return pid == first.cmd.Process.Pid && st.Stopped() && st.StopSignal() == syscall.SIGSTOP
	})
	lossCheck(t, os.Remove(filepath.Join(first.permitDir(), "grant")))
	quiet := func() bool {
		t.Helper()
		s := second.look(t)
		if s.Holds || s.Holds6 || s.Relays > 0 {
			t.Fatal("took the address while the former owner was only paused")
		}
		if !bytes.Equal(first.permitRequest(t), old) {
			t.Fatal("a paused process acknowledged retirement")
		}
		return len(s.Alive) == 1
	}
	eventuallyApp(t, "both kernel leases expired with the unpermitted spare idle", func() bool {
		if !quiet() {
			return false
		}
		ips, err := host.h.AddrList(host.link, netlink.FAMILY_ALL)
		if errors.Is(err, netlink.ErrDumpInterrupted) {
			return false
		}
		lossCheck(t, err)
		for _, ip := range ips {
			if ip.IP.String() == groundEdgeVIP || ip.IP.String() == groundEdgeVIP6 {
				return false
			}
		}
		return true
	})
	expiry := time.Since(start)
	for end := time.Now().Add(lossDeadAfter()); time.Now().Before(end); time.Sleep(25 * time.Millisecond) {
		if !quiet() {
			t.Fatal("paused owner returned early")
		}
	}
	t.Logf("PAUSE both leases gone after %s, still no holder at %s", expiry, time.Since(start))
	lossCheck(t, first.cmd.Process.Signal(syscall.SIGCONT))
	eventuallyApp(t, "withdrawal processed by the original owner", func() bool {
		s := first.look(t)
		if s.Holds || s.Holds6 {
			t.Fatal("resumed without a grant")
		}
		return !bytes.Equal(first.permitRequest(t), old)
	})
	host.excludeOld(t, false, groundEdgeVIP, groundEdgeVIP6)
	eventuallyApp(t, "link restored before authorising a different owner", func() bool {
		s := second.look(t)
		if s.Holds || s.Holds6 {
			t.Fatal("transfer before permission")
		}
		return len(s.Alive) == 2 && s.PermitClear
	})
	second.grantPermit(t)
	eventuallyApp(t, "both addresses on the authorised member", func() bool {
		a, b := first.look(t), second.look(t)
		return !a.Holds && !a.Holds6 && b.Holds && b.Holds6
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP6), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	id := alice.call(t, ctx, bob).CallID
	talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
	if !talk.end(t, 2*time.Second) {
		t.Fatal("no fresh speech on the new call")
	}
	if bye, told := groundHangUp(t, ctx, id, alice, &bob.lossEnd); bye != "200 OK" || !told {
		t.Fatal("failed to hang up the new call")
	}
	for _, n := range g.nodes {
		log, err := os.ReadFile(lossLog(n.lossSpec))
		lossCheck(t, err)
		if bytes.Count(log, []byte(`msg="floating address taken"`)) != 1 {
			t.Fatal("unexpected acquisition")
		}
	}
	t.Log("PAUSE transfer allowed only after readback, new protected call and hang-up passed")
}
