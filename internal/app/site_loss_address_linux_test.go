//go:build linux

package app

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// The trials here are about the interface of a node that can no longer act:
// its process is killed, or stopped as on a host that stalls. They run as
// documented on TestSiteLossProtectedMedia, at the lab's settings and at the
// product's defaults.

// lossFace is a node's interface as seen from outside, since a node that is
// dead or frozen cannot say. It keeps the node's network namespace open: the
// interface of a real host stays when a process on it ends.
type lossFace struct {
	ns   netns.NsHandle
	h    *netlink.Handle
	link netlink.Link
}

func (n *lossNode) face(t *testing.T) *lossFace {
	t.Helper()
	ns, err := netns.GetFromPid(n.cmd.Process.Pid)
	lossCheck(t, err)
	h, err := netlink.NewHandleAt(ns)
	lossCheck(t, err)
	t.Cleanup(func() { h.Close(); ns.Close() })
	link, err := h.LinkByName(n.Name)
	lossCheck(t, err)
	return &lossFace{ns: ns, h: h, link: link}
}

func (f *lossFace) has(t *testing.T) bool {
	t.Helper()
	addrs, err := f.h.AddrList(f.link, netlink.FAMILY_V4)
	for errors.Is(err, netlink.ErrDumpInterrupted) {
		addrs, err = f.h.AddrList(f.link, netlink.FAMILY_V4)
	}
	lossCheck(t, err)
	for _, x := range addrs {
		if x.IP.String() == lossVIP {
			return true
		}
	}
	return false
}

// run executes a program on the node's host, in its network namespace.
func (f *lossFace) run(name string, args ...string) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	if err != nil {
		return nil, err
	}
	defer home.Close()
	defer netns.Set(home)
	if err := netns.Set(f.ns); err != nil {
		return nil, err
	}
	return exec.Command(name, args...).CombinedOutput()
}

// lossHolders follows the floating address over the nodes' interfaces, the
// first of which had it, from the moment its holder can no longer act.
type lossHolders struct {
	faces []*lossFace
	start time.Time
	left  time.Duration // when the first one's interface lost it (0: not yet)
	taken time.Duration // when another one's had it
	both  time.Duration // for how long two had it, in all
	none  time.Duration // for how long nobody had it after that, in all
	last  time.Duration // the look before
	two   bool          // whether two had it then
}

// look reads every interface, and reports whether the first and any other
// has the address.
func (w *lossHolders) look(t *testing.T) (first, other bool) {
	t.Helper()
	// The first is read last: a move between two readings cannot look like
	// two holders then.
	for _, f := range w.faces[1:] {
		other = f.has(t) || other
	}
	first = w.faces[0].has(t)
	now := time.Since(w.start)
	if w.two && first && other {
		w.both += now - w.last
	}
	if w.taken != 0 && !first && !other {
		w.none += now - w.last
	}
	w.two, w.last = first && other, now
	if !first && w.left == 0 {
		w.left = now
	}
	if other && w.taken == 0 {
		w.taken = now
	}
	return first, other
}

// lossSettings runs f with the lab's timers and with the product's defaults.
func lossSettings(t *testing.T, f func(t *testing.T)) {
	requireLossNamespace(t)
	t.Run("lab", f)
	t.Run("default", func(t *testing.T) {
		t.Setenv("HYPERION_LOSS_HEARTBEAT", "1s")
		t.Setenv("HYPERION_LOSS_DEAD_AFTER", "5s")
		f(t)
	})
}

// lossOutliving is how long an interface may keep the address of a process
// that can no longer look after it: dead_after, when the others take over.
// The kernel counts in whole seconds, one at least, and is up to one late.
func lossOutliving() time.Duration { return max(lossDeadAfter(), 2*time.Second) }

// lossSlack is allowed for in the measurements: the host is shared.
const lossSlack = 300 * time.Millisecond

// holdingNodes starts nodes, the first of which holds the address, and
// waits until all are linked and a moment more, so that what follows comes at
// any point between two heartbeats.
func holdingNodes(t *testing.T, count int) ([]*lossNode, *lossHolders) {
	t.Helper()
	br := lossBridge(t)
	nodes := []*lossNode{startLossNode(t, br, 1, nil, false)}
	for i := 2; i <= count; i++ {
		nodes = append(nodes, startLossNode(t, br, i, nodes[0], false))
	}
	// A frozen process must go on before it can be told to end.
	t.Cleanup(func() { _ = nodes[0].cmd.Process.Signal(syscall.SIGCONT) })
	eventuallyApp(t, "one holder, all linked", func() bool {
		a, b := nodes[0].read(t), nodes[1].read(t)
		ok := a.Held && !b.Held && a.SurvivorAlive && b.PrimaryAlive
		if count > 2 {
			c := nodes[2].read(t)
			ok = ok && !c.Held && c.PrimaryAlive && c.SurvivorAlive
		}
		return ok
	})
	w := &lossHolders{}
	for _, n := range nodes {
		w.faces = append(w.faces, n.face(t))
	}
	time.Sleep(rand.N(lossHeartbeat()))
	if first, other := w.look(t); !first || other {
		t.Fatalf("on the holder's interface %v, on another %v", first, other)
	}
	*w = lossHolders{faces: w.faces, start: time.Now()}
	return nodes, w
}

// TestSiteLossHolderKilled: the holder's process is killed on a host that
// goes on. Its interface must not keep the address beside the next holder's:
// the kernel removes it, and sooner the command that the service's unit runs
// when the process has ended (HYPERION_LOSS_SERVICE names the executable).
func TestSiteLossHolderKilled(t *testing.T) {
	lossSettings(t, func(t *testing.T) {
		t.Run("alone", func(t *testing.T) { runHolderKilled(t, "") })
		t.Run("under its unit", func(t *testing.T) {
			service := os.Getenv("HYPERION_LOSS_SERVICE")
			if service == "" {
				t.Skip("needs the service's executable (HYPERION_LOSS_SERVICE)")
			}
			runHolderKilled(t, service)
		})
	})
}

func runHolderKilled(t *testing.T, service string) {
	nodes, w := holdingNodes(t, 3)
	first := nodes[0]
	first.kill(t)
	limit := lossOutliving()
	if service != "" {
		limit = time.Second
		cfg := filepath.Join(t.TempDir(), "hyperion-ims.yaml")
		lossCheck(t, os.WriteFile(cfg, fmt.Appendf(nil, "data: {dir: %s}\ncluster:\n  enabled: true\n  heartbeat: %s\n  dead_after: %s\n  floating: [{address: %s/24, interface: %s}]\n",
			first.Data, first.Heartbeat, first.DeadAfter, lossVIP, first.Name), 0o600))
		done := make(chan error, 1)
		go func() {
			// As systemd does: when the process has ended, on the same host.
			first.stop()
			out, err := w.faces[0].run(service, "-config", cfg, "-release-floating")
			if len(out) > 0 {
				t.Logf("the unit's command: %s", bytes.TrimSpace(out))
			}
			done <- err
		}()
		defer func() { lossCheck(t, <-done) }()
	}
	for w.last < limit+3*time.Second && (w.left == 0 || w.taken == 0) {
		w.look(t)
		time.Sleep(time.Millisecond)
	}
	t.Logf("killed: address on the interface for %v, taken over after %v, on two interfaces for %v (0: never)", w.left, w.taken, w.both)
	if w.taken == 0 || w.left == 0 || w.left > limit+lossSlack {
		t.Errorf("the interface of the dead process kept the address for %v (0: to the end), want %v at most; taken over after %v", w.left, limit, w.taken)
	}
}

// TestSiteLossHolderFrozen: the holder's process stops without ending, for
// longer than dead_after, and goes on. Its interface must lose the address
// before the next node takes it, as far as the kernel's whole seconds allow.
// Awake again the process must leave the address where it is, although it
// outranks the new holder.
func TestSiteLossHolderFrozen(t *testing.T) {
	lossSettings(t, func(t *testing.T) {
		t.Run("three", func(t *testing.T) { runHolderFrozen(t, 3) })
		t.Run("two", func(t *testing.T) { runHolderFrozen(t, 2) }) // no majority to lose
	})
}

func runHolderFrozen(t *testing.T, count int) {
	nodes, w := holdingNodes(t, count)
	heartbeat, deadAfter := lossHeartbeat(), lossDeadAfter()
	lossCheck(t, nodes[0].cmd.Process.Signal(syscall.SIGSTOP))
	for wake := deadAfter + 2*heartbeat + rand.N(2*time.Second); w.last < wake; time.Sleep(time.Millisecond) {
		w.look(t)
	}
	if w.taken == 0 {
		t.Fatalf("nobody took the address over within %v", w.last)
	}
	asleep := w.both
	lossCheck(t, nodes[0].cmd.Process.Signal(syscall.SIGCONT))
	back := false
	for woken := w.last; w.last < woken+deadAfter+2*time.Second; time.Sleep(time.Millisecond) {
		first, _ := w.look(t)
		back = back || first && w.left != 0
	}
	t.Logf("frozen: address on the interface for %v, taken over after %v, on two interfaces for %v and %v after waking, then on none for %v (0: never)", w.left, w.taken, asleep, w.both-asleep, w.none)
	limit := lossOutliving()
	if w.left == 0 || w.left > limit+lossSlack {
		t.Errorf("the interface of the frozen process kept the address for %v (0: to the end), want %v at most", w.left, limit)
	}
	// Others take over dead_after from the last heartbeat at the earliest,
	// which the kernel's whole seconds can only meet from three on.
	most := time.Duration(0)
	if deadAfter < 3*time.Second {
		most = limit - (deadAfter - heartbeat) + lossSlack
	}
	if w.both > most {
		t.Errorf("two interfaces had the address for %v, want %v at most", w.both, most)
	}
	// The kernel can take the address from its new holder in between, when
	// another one runs out on this computer (failover.Watch).
	if back || w.none > 100*time.Millisecond {
		t.Errorf("the address came back after waking %v, nobody had it for %v", back, w.none)
	}
	if a, b := nodes[0].read(t), nodes[1].read(t); a.Held || !b.Held {
		t.Errorf("held by the woken node %v, by its successor %v", a.Held, b.Held)
	}
}

// TestSiteLossHolderStalled: the holder's process stops for longer than its
// interface keeps the address, but goes on before the others may take it
// over. The address must be back as soon as the process is, or after half a
// heartbeat when the others were about to take over, and nobody else may have
// had it.
func TestSiteLossHolderStalled(t *testing.T) {
	requireLossNamespace(t)
	t.Setenv("HYPERION_LOSS_HEARTBEAT", "1s")
	t.Setenv("HYPERION_LOSS_DEAD_AFTER", "5s")
	nodes, w := holdingNodes(t, 3)
	lossCheck(t, nodes[0].cmd.Process.Signal(syscall.SIGSTOP))
	for w.last < 3700*time.Millisecond {
		w.look(t)
		time.Sleep(time.Millisecond)
	}
	lossCheck(t, nodes[0].cmd.Process.Signal(syscall.SIGCONT))
	var back time.Duration
	woken := w.last
	for w.last < woken+3*time.Second {
		if first, _ := w.look(t); first && w.left != 0 && back == 0 {
			back = w.last - woken
		}
		time.Sleep(time.Millisecond)
	}
	t.Logf("stalled: address on the interface for %v, back %v after waking (0: it never went)", w.left, back)
	if w.left != 0 && (back == 0 || back > 500*time.Millisecond+lossSlack) {
		t.Errorf("the address was back %v after the process (0: never)", back)
	}
	if w.taken != 0 || !nodes[0].read(t).Held {
		t.Errorf("the address went elsewhere after %v (0: it did not), held here %v", w.taken, nodes[0].read(t).Held)
	}
}
