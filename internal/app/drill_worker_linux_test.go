//go:build linux

package app

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// Use the worker's real ports in a fresh namespace. Leave the parent lab
// and any other trial's sockets untouched, even on a failed assertion.
func TestDrillWorker(t *testing.T) {
	requireLossNamespace(t)
	if os.Getenv("HYPERION_DRILL_WORKER_CHILD") != "1" {
		exe, err := os.Executable()
		lossCheck(t, err)
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestDrillWorker$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "HYPERION_DRILL_WORKER_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated relay worker: %v\n%s", err, output)
		}
		return
	}
	ifaces, err := net.Interfaces()
	lossCheck(t, err)
	if len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp != 0 {
		t.Fatal("worker needs a fresh network namespace")
	}
	lo, err := netlink.LinkByName("lo")
	lossCheck(t, err)
	lossCheck(t, netlink.LinkSetUp(lo))
	lossCheck(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: routedLink}}))
	link, err := netlink.LinkByName(routedLink)
	lossCheck(t, err)
	lossCheck(t, netlink.LinkSetUp(link))
	addr, err := netlink.ParseAddr(drillMediaIP + "/32")
	lossCheck(t, err)
	lossCheck(t, netlink.AddrAdd(link, addr))

	const pairs = 4
	ip := netip.MustParseAddr(drillMediaIP)
	r, err := media.NewRelay([]media.Interface{{Bind: ip}}, 32000, 31999+2*pairs, time.Minute, time.Minute)
	lossCheck(t, err)
	d := drillWorker{r: r, pairs: pairs, live: make(map[string]drillPair)}
	check := func(installed, deleted int, live *drillPair) {
		t.Helper()
		count := installed - deleted
		want := drillCounters{Active: 2 * count, Installed: installed, Deleted: deleted}
		if got := d.counters(); got != want || len(d.live) != count || r.FreePorts() != pairs-4*count {
			t.Fatalf("worker counters %+v, want %+v, tracked=%d free=%d", got, want, len(d.live), r.FreePorts())
		}
		if live == nil {
			return
		}
		token, err := live.validate(pairs)
		lossCheck(t, err)
		if !r.PairActive(token) || !reflect.DeepEqual(d.live[token[0].Key], *live) {
			t.Fatal("the active pair changed")
		}
		for _, leg := range live {
			snap, ok := r.Snapshot(leg.Key)
			if !ok || len(snap.Streams) != 1 || snap.Streams[0].Peers != leg.Streams[0].Peers {
				t.Fatal("the active relay lost or changed a peer")
			}
		}
	}
	reject := func(op drillOperation) {
		t.Helper()
		if d.apply(op) == nil {
			t.Fatal("worker accepted a conflicting or stale operation")
		}
	}
	bind := func(port int) *net.UDPConn {
		t.Helper()
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))))
		lossCheck(t, err)
		return c
	}

	// Block only the final RTCP socket. The first session has been
	// restored and the second has already bound three sockets.
	first := testDrillPair()
	old, err := first.validate(pairs)
	lossCheck(t, err)
	occupied := bind(first[1].Streams[0].Ports[1] + 1)
	err = d.apply(drillOperation{Install: &first})
	lossCheck(t, occupied.Close())
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("expected a socket conflict on the second leg, got %v", err)
	}
	check(0, 0, nil)
	lossCheck(t, d.apply(drillOperation{Install: &first}))
	retry := testDrillPair()
	lossCheck(t, d.apply(drillOperation{Install: &retry}))
	check(1, 0, &first)

	changed := testDrillPair()
	changed[1].Streams[0].Peers[1] = [2]string{"192.0.2.62:46000", "192.0.2.62:46001"}
	_, err = changed.validate(pairs)
	lossCheck(t, err)
	reject(drillOperation{Install: &changed})
	reverse := [2]media.SessionToken{old[1], old[0]}
	reject(drillOperation{Delete: &reverse})
	reject(drillOperation{Install: &first, Delete: &old})
	reject(drillOperation{})
	check(1, 0, &first)
	lossCheck(t, d.apply(drillOperation{Delete: &old}))
	reject(drillOperation{Delete: &old})
	check(1, 1, nil)

	// Same keys and ports, a new lifetime. Neither a late release nor a
	// mixture of old and current tokens may detach even one of its legs.
	changed[0].Incarnation = "33333333333333333333333333333333"
	changed[1].Incarnation = "44444444444444444444444444444444"
	current, err := changed.validate(pairs)
	lossCheck(t, err)
	lossCheck(t, d.apply(drillOperation{Install: &changed}))
	mixed := [2]media.SessionToken{current[0], old[1]}
	reject(drillOperation{Delete: &old})
	reject(drillOperation{Delete: &mixed})
	reject(drillOperation{Install: &first})
	check(2, 1, &changed)
	lossCheck(t, d.apply(drillOperation{Delete: &current}))
	check(2, 2, nil)
	for p := 32000; p < 32000+2*pairs; p++ {
		lossCheck(t, bind(p).Close())
	}
}
