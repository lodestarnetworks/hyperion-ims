//go:build linux

package app

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The trials here do with three processes and real interfaces what others do
// in one process (fault_cases_linux_test.go), where the kernel has a part in it.
// They run as documented on TestSiteLossProtectedMedia, one after the other in
// one network namespace.

// threeNodes runs a trial with a holder, the next node and a third one, all
// linked. A trial that goes wrong as it can by the host's doing says nothing
// about the nodes: it returns false, and is done again.
func threeNodes(t *testing.T, trial func(t *testing.T, br netlink.Link, holder, next, third *lossNode) (says bool)) {
	requireLossNamespace(t)
	for try := range 4 {
		says := false
		t.Run(strconv.Itoa(try+1), func(t *testing.T) {
			br := lossBridge(t)
			t.Cleanup(func() {
				for _, name := range []string{"hx1", "hx2", "hx3"} {
					unwire(name)
				}
			})
			holder := startLossNode(t, br, 1, nil, false)
			next := startLossNode(t, br, 2, holder, false)
			third := startLossNode(t, br, 3, holder, false)
			for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
				a, b, c := holder.read(t), next.read(t), third.read(t)
				if a.HasVIP && !b.HasVIP && !c.HasVIP && a.SurvivorAlive && b.PrimaryAlive && c.PrimaryAlive && c.SurvivorAlive {
					break
				}
				if time.Since(start) > 10*time.Second {
					t.Logf("not one holder and all linked: on the interfaces %v/%v/%v", a.HasVIP, b.HasVIP, c.HasVIP)
					return
				}
			}
			says = trial(t, br, holder, next, third)
		})
		if says || t.Failed() {
			return
		}
	}
	t.Error("no trial said anything about the nodes")
}

// stoodStill reports whether a node has noticed that it did not run for so long
// that the others may have taken it for dead. One that has only just gone on is
// given time to notice.
func stoodStill(t *testing.T, nodes ...*lossNode) bool {
	t.Helper()
	time.Sleep(3 * lossHeartbeat())
	return slices.ContainsFunc(nodes, func(n *lossNode) bool {
		events := n.nodeEvents(t)
		return strings.Contains(events, "no election held here for so long") || strings.Contains(events, "this node could not run for a while")
	})
}

// unwire takes away the interface of a node whose process has ended. The kernel
// keeps it for seconds if it still has something to send for the process over a
// broken path.
func unwire(node string) {
	if link, err := netlink.LinkByName(node + "br"); err == nil {
		_ = netlink.LinkDel(link) // it may be gone by now
	}
}

// staysAlone watches for a while that the holder's interface has the address and
// no other has. It returns false if that was not so, and a node had not answered
// here for longer than a heartbeat or had stood still before.
func staysAlone(t *testing.T, long time.Duration, holder *lossNode, others ...*lossNode) bool {
	t.Helper()
	var pause time.Duration
	start := time.Now()
	for last := start; time.Since(start) < long; time.Sleep(time.Millisecond) {
		wrong := ""
		for _, n := range others {
			if n.read(t).HasVIP {
				wrong = n.Name + " has the address"
			}
		}
		if !holder.read(t).HasVIP {
			wrong = holder.Name + " has lost the address"
		}
		pause = max(pause, time.Since(last))
		last = time.Now()
		if wrong != "" {
			wrong = fmt.Sprintf("%s after %v (longest pause %v)", wrong, time.Since(start), pause)
			if pause > lossHeartbeat() || stoodStill(t, append(others, holder)...) {
				t.Logf("%s, but the nodes stood still", wrong)
				return false
			}
			t.Fatal(wrong)
		}
	}
	return true
}

// joinApart gives each of two nodes a second interface. What they send each
// other goes by it from now on, not over the segment with the phones.
func joinApart(t *testing.T, a, b *lossNode) {
	t.Helper()
	lossCheck(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a.Name + "wan"}, PeerName: b.Name + "wan"}))
	for _, side := range [][2]*lossNode{{a, b}, {b, a}} {
		near, far := side[0], side[1]
		f := near.face(t)
		link, err := netlink.LinkByName(near.Name + "wan")
		lossCheck(t, err)
		lossCheck(t, netlink.LinkSetNsFd(link, int(f.ns)))
		link, err = f.h.LinkByName(near.Name + "wan")
		lossCheck(t, err)
		lossCheck(t, f.h.LinkSetUp(link))
		dst, err := netlink.ParseIPNet(far.IP + "/32")
		lossCheck(t, err)
		lossCheck(t, f.h.RouteAdd(&netlink.Route{Dst: dst, LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK, Src: net.ParseIP(near.IP)}))
	}
}

// phoneAnswered asks at the floating address as a phone does, and reports
// whether anybody answers.
func phoneAnswered(t *testing.T) bool {
	t.Helper()
	nc, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(lossClients)}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(lossRegistrar)))
	lossCheck(t, err)
	defer nc.Close()
	me := nc.LocalAddr().String()
	m := &sip.Message{Method: "OPTIONS", RequestURI: "sip:" + lossRegistrar, Headers: []sip.Header{
		{Name: sip.HdrVia, Value: "SIP/2.0/UDP " + me + ";rport;branch=" + sip.NewBranch()}, {Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrFrom, Value: "<sip:a@" + me + ">;tag=" + sip.NewTag()}, {Name: sip.HdrTo, Value: "<sip:" + lossRegistrar + ">"},
		{Name: sip.HdrCallID, Value: sip.NewCallID(lossClients)}, {Name: sip.HdrCSeq, Value: "1 OPTIONS"}}}
	if _, err := nc.Write(m.Bytes()); err != nil {
		return false
	}
	_ = nc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := nc.Read(make([]byte, 4096))
	return err == nil && n > 0
}

// TestSiteLossDeadPort: the switch port of the holder's interface dies. The
// phones cannot reach the holder any more, and the next node does not hear it.
// The third node, which has another way to it, does. The holder must see for
// itself that its interface has no carrier, and leave the address to the next
// node.
func TestSiteLossDeadPort(t *testing.T) {
	threeNodes(t, func(t *testing.T, _ netlink.Link, holder, next, third *lossNode) bool {
		joinApart(t, holder, third)
		if !staysAlone(t, 2*lossDeadAfter(), holder, next, third) {
			return false
		}
		if !third.read(t).PrimaryAlive || !phoneAnswered(t) {
			t.Fatal("the second interface broke something")
		}
		port, err := netlink.LinkByName(holder.Name + "br")
		lossCheck(t, err)
		lossCheck(t, netlink.LinkSetDown(port))
		// The next node goes by what the holder said last until it takes it for
		// dead.
		limit, at := lossDeadAfter()+3*lossHeartbeat()+lossSlack, time.Now()
		answered := false
		for !answered && time.Since(at) < 5*time.Second {
			answered = phoneAnswered(t)
		}
		took := time.Since(at)
		a, b, c := holder.read(t), next.read(t), third.read(t)
		t.Logf("the port died: an answer for the phones %v, after %v; on the interfaces %v/%v/%v, the third node hears the holder %v",
			answered, took.Round(time.Millisecond), a.HasVIP, b.HasVIP, c.HasVIP, c.PrimaryAlive)
		if !answered || a.HasVIP || !b.HasVIP || c.HasVIP || !c.PrimaryAlive {
			if stoodStill(t, holder, next, third) {
				return false
			}
			t.Error("want an answer by the next node, and the third to hear the holder all the same")
		}
		if took > limit {
			t.Logf("that is late, %v at most expected", limit)
		}
		return took <= limit
	})
}

// resetLinks has the kernel reset a node's connections to the others (as ss -K
// does). Both ends are told at once. It returns how many there were.
func (n *lossNode) resetLinks(t *testing.T) (reset int) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	lossCheck(t, err)
	defer home.Close()
	defer netns.Set(home)
	ns, err := netns.GetFromPid(n.cmd.Process.Pid)
	lossCheck(t, err)
	defer ns.Close()
	lossCheck(t, netns.Set(ns))
	socks, err := netlink.SocketDiagTCP(unix.AF_INET)
	lossCheck(t, err)
	for _, s := range socks {
		if s.State != netlink.TCP_ESTABLISHED || s.ID.SourcePort != 24844 && s.ID.DestinationPort != 24844 {
			continue
		}
		err := netlink.SocketDestroy(&net.TCPAddr{IP: s.ID.Source, Port: int(s.ID.SourcePort)}, &net.TCPAddr{IP: s.ID.Destination, Port: int(s.ID.DestinationPort)})
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("needs a kernel that can reset connections (CONFIG_INET_DIAG_DESTROY)")
		}
		lossCheck(t, err)
		reset++
	}
	return reset
}

// TestSiteLossConnectionsReset: the kernel resets the holder's connections to
// the other nodes, again and again. It runs on, and the others can link up with
// it at once. The address must not leave its interface, nor come to another.
func TestSiteLossConnectionsReset(t *testing.T) {
	threeNodes(t, func(t *testing.T, _ netlink.Link, holder, next, third *lossNode) bool {
		for range 12 {
			if reset := holder.resetLinks(t); reset < 2 {
				t.Fatalf("the holder had %d connections, want one to each other node", reset)
			}
			if !staysAlone(t, lossDeadAfter()+3*lossHeartbeat(), holder, next, third) {
				return false
			}
			eventuallyApp(t, "the links back", func() bool {
				return holder.read(t).SurvivorAlive && next.read(t).PrimaryAlive && third.read(t).PrimaryAlive
			})
		}
		return true
	})
}

// TestSiteLossStandbyRestart: the path between the holder and the next node
// breaks, and the next node is restarted. It has never heard the holder then,
// and only the third node tells it that there is one which has the address. The
// two must not both have it.
func TestSiteLossStandbyRestart(t *testing.T) {
	threeNodes(t, func(t *testing.T, br netlink.Link, holder, next, third *lossNode) bool {
		deafen(t, holder, next) // also after the restart: without an answer there is no connection
		eventuallyApp(t, "the break noticed", func() bool { return !next.read(t).PrimaryAlive && !holder.read(t).SurvivorAlive })
		next.stop()
		unwire(next.Name)
		spec := next.lossSpec
		spec.Returning = true
		next = runLossNode(t, br, &lossNode{lossSpec: spec})
		if !staysAlone(t, 4*lossDeadAfter(), holder, next, third) {
			return false
		}
		if b := next.read(t); b.PrimaryAlive || !slices.Equal(b.PrimaryHeardBy, []string{third.Name}) {
			t.Errorf("the next node hears the holder %v, and of it from %v: want it from %s alone", b.PrimaryAlive, b.PrimaryHeardBy, third.Name)
		}
		return true
	})
}
