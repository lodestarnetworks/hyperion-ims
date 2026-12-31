package cluster

import (
	"crypto/tls"
	"log/slog"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// memberLog records what a node reports about its peers.
type memberLog struct {
	mu     sync.Mutex
	events []string
}

func (l *memberLog) add(m Member, prev string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, m.Name+": "+prev+">"+m.State)
}

func (l *memberLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// handPeer is a peer of a node under test, whose connections the test
// drives by hand: it holds the certificate of "a", and nothing of it runs.
type handPeer struct {
	*Cluster
	to   *Cluster
	addr string // where it says it can be reached
}

// nodeAndHandPeer starts node "n" and admits "a". As "a" sorts before "n",
// the connections "a" dials are the ones both nodes keep.
func nodeAndHandPeer(t *testing.T, deadAfter time.Duration) (*Cluster, *handPeer, *memberLog) {
	t.Helper()
	return nodeAndHandPeerWithChange(t, deadAfter, nil)
}

func nodeAndHandPeerWithChange(t *testing.T, deadAfter time.Duration, onChange func()) (*Cluster, *handPeer, *memberLog) {
	t.Helper()
	base := t.TempDir()
	dn, da := filepath.Join(base, "n"), filepath.Join(base, "a")
	if err := Init(dn, "unit", "n"); err != nil {
		t.Fatal(err)
	}
	seen := &memberLog{}
	o := opts(dn, "n", "x")
	o.DeadAfter = deadAfter
	n := startWith(t, o, func(c *Cluster) {
		c.OnMember = seen.add
		c.OnChange = onChange
	})
	join(t, n, da, "a")
	a, err := New(opts(da, "a", "x"))
	if err != nil {
		t.Fatal(err)
	}
	return n, &handPeer{Cluster: a, to: n}, seen
}

// dial connects to the node and reads its greeting, so that the node is
// waiting for the peer's own.
func (p *handPeer) dial(t *testing.T) *tls.Conn {
	t.Helper()
	nc, err := (&tlsDialer{timeout: 5 * time.Second}).dial(t.Context(), p.to.Addr(), p.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second))
	if f, err := readFrame(nc); err != nil || f.T != "hello" || f.Member.Name != "n" {
		t.Fatalf("the node's greeting: %+v, %v", f, err)
	}
	return nc
}

// greet completes a connection's greeting: it becomes the peer's link.
func (p *handPeer) greet(t *testing.T, nc *tls.Conn) {
	t.Helper()
	if err := writeFrame(nc, &Frame{T: "hello", Member: &Member{Name: "a", Started: p.self.Started, Addr: p.addr}}); err != nil {
		t.Fatal(err)
	}
	go func() { // whatever the node sends
		for {
			if _, err := readFrame(nc); err != nil {
				return
			}
		}
	}()
}

func (c *Cluster) hasLink(name string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.links[name] != nil
}

// TestLinkReplacedKeepsPeerAlive: two nodes that dial each other at once
// end up with two connections, and the node that settles on the second one
// closes the first. The other node may see the first one close before it
// has read the greeting on the second. The peer was never away, so it must
// not be reported lost: a node that hears of a loss starts taking over the
// peer's calls and registrations.
func TestLinkReplacedKeepsPeerAlive(t *testing.T) {
	n, a, seen := nodeAndHandPeer(t, 10*time.Second)
	first := a.dial(t)
	a.greet(t, first)
	eventually(t, "the first link", func() bool { return n.Alive("a") && n.hasLink("a") })
	second := a.dial(t)
	first.Close()
	eventually(t, "the first link closed", func() bool { return !n.hasLink("a") })
	if !n.Alive("a") {
		t.Fatalf("the peer was reported lost while its next connection was being greeted: %v", seen.all())
	}
	a.greet(t, second)
	eventually(t, "the second link", func() bool { return n.hasLink("a") })
	if got := seen.all(); len(got) != 1 || !n.Alive("a") {
		t.Fatalf("a peer that was there all along was reported as %v", got)
	}
}

// TestLinkLostWhileGreeting: a second connection must not hide a real
// loss. When it fails before its greeting, the peer is lost at that
// moment; when nothing comes on it, dead_after decides as usual.
func TestLinkLostWhileGreeting(t *testing.T) {
	t.Run("the second connection fails", func(t *testing.T) {
		n, a, seen := nodeAndHandPeer(t, time.Minute)
		first := a.dial(t)
		a.greet(t, first)
		eventually(t, "the first link", func() bool { return n.Alive("a") && n.hasLink("a") })
		second := a.dial(t)
		first.Close()
		eventually(t, "the first link closed", func() bool { return !n.hasLink("a") })
		at := time.Now()
		second.Close()
		eventually(t, "the loss", func() bool { return !n.Alive("a") })
		if d := time.Since(at); d > 5*time.Second {
			t.Errorf("the loss was noticed after %v", d)
		}
		// The report follows the change of state.
		eventually(t, "the loss reported", func() bool { return len(seen.all()) == 2 })
		if got := seen.all(); got[1] != "a: alive>dead" {
			t.Errorf("reported %v", got)
		}
	})
	t.Run("the second connection stays silent", func(t *testing.T) {
		n, a, seen := nodeAndHandPeer(t, 700*time.Millisecond)
		first := a.dial(t)
		a.greet(t, first)
		eventually(t, "the first link", func() bool { return n.Alive("a") && n.hasLink("a") })
		a.dial(t)
		first.Close()
		at := time.Now()
		eventually(t, "the loss", func() bool { return !n.Alive("a") })
		if d := time.Since(at); d > 5*time.Second {
			t.Errorf("the loss was noticed after %v, dead_after 700ms", d)
		}
		eventually(t, "the loss reported", func() bool { return len(seen.all()) == 2 })
	})
	t.Run("no second connection", func(t *testing.T) {
		n, a, _ := nodeAndHandPeer(t, time.Minute)
		first := a.dial(t)
		a.greet(t, first)
		eventually(t, "the first link", func() bool { return n.Alive("a") && n.hasLink("a") })
		at := time.Now()
		first.Close()
		eventually(t, "the loss", func() bool { return !n.Alive("a") })
		if d := time.Since(at); d > 5*time.Second {
			t.Errorf("the loss was noticed after %v", d)
		}
	})
}

// TestRestartNoticed: a peer that starts again before this node has noticed
// that it stopped is reported lost and then back, as what ran on it is gone
// all the same.
func TestRestartNoticed(t *testing.T) {
	n, a, seen := nodeAndHandPeer(t, time.Minute)
	a.greet(t, a.dial(t))
	eventually(t, "the first link", func() bool { return n.Alive("a") && n.hasLink("a") })
	a.self.Started = a.self.Started.Add(time.Second)
	a.greet(t, a.dial(t))
	eventually(t, "the restart reported", func() bool { return len(seen.all()) == 3 })
	if got := seen.all(); got[1] != "a: alive>dead" || got[2] != "a: dead>alive" || !n.Alive("a") {
		t.Fatalf("a restarted peer was reported as %v", got)
	}
}

// TestMeshStartsWithoutFalseLosses: nodes that all start at once dial each
// other from both sides, and most pairs have two connections for a moment.
// None of them stops, so none may be reported lost while they settle.
func TestMeshStartsWithoutFalseLosses(t *testing.T) {
	t.Run("one address each", func(t *testing.T) { meshStarts(t, func(addr string) []string { return []string{addr} }) })
	// The peers are configured by an address on another network, and learnt
	// by the one they advertise: each is dialled twice from every side.
	t.Run("two addresses each", func(t *testing.T) {
		meshStarts(t, func(addr string) []string {
			_, port, _ := net.SplitHostPort(addr)
			return []string{addr, net.JoinHostPort("127.0.0.2", port)}
		})
	})
}

// Reserve the whole set together, on the same wildcard interface that
// Start will use. Releasing a port before choosing the next one lets the
// kernel return it again for a different member of the same mesh.
func meshAddresses(t *testing.T, nodes int) []string {
	t.Helper()
	addrs := make([]string, nodes)
	for i := range addrs {
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		addrs[i] = net.JoinHostPort("127.0.0.1", port)
	}
	return addrs
}

func meshStarts(t *testing.T, known func(addr string) []string) {
	const nodes, rounds = 6, 5
	base := t.TempDir()
	dirs := make([]string, nodes)
	names := make([]string, nodes)
	for i := range dirs {
		names[i] = "n" + strconv.Itoa(i)
		dirs[i] = filepath.Join(base, names[i])
	}
	if err := Init(dirs[0], "unit", names[0]); err != nil {
		t.Fatal(err)
	}
	// Fixed addresses, as nodes keep theirs across a restart.
	addrs := meshAddresses(t, nodes)
	options := func(i int) Options {
		var peers []string
		for _, a := range addrs {
			peers = append(peers, known(a)...)
		}
		o := opts(dirs[i], names[i], "x", peers...)
		_, port, _ := net.SplitHostPort(addrs[i])
		o.Listen, o.Advertise, o.DeadAfter = net.JoinHostPort("0.0.0.0", port), addrs[i], 10*time.Second
		o.Log = slog.New(slog.DiscardHandler)
		return o
	}
	ca, err := New(options(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < nodes; i++ {
		tok, err := NewToken(dirs[0], ca.Addr(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Join(dirs[i], names[i], tok, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	ca.Stop()
	lost := 0
	for round := range rounds {
		seen := make([]memberLog, nodes)
		mesh := make([]*Cluster, nodes)
		for i := range mesh {
			c, err := New(options(i))
			if err != nil {
				t.Fatal(err)
			}
			c.SetLocal(nil, nil, nil, "")
			c.OnMember = seen[i].add
			mesh[i] = c
		}
		var wg sync.WaitGroup
		for _, c := range mesh {
			wg.Go(func() {
				if err := c.Start(); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		eventually(t, "the mesh", func() bool {
			for _, c := range mesh {
				for _, name := range names {
					if !c.Alive(name) || name != c.Name() && !c.hasLink(name) {
						return false
					}
				}
			}
			return true
		})
		time.Sleep(100 * time.Millisecond)
		for i := range seen {
			for _, e := range seen[i].all() {
				if strings.HasSuffix(e, ">dead") {
					lost++
					t.Logf("round %d: %s reported %s", round, names[i], e)
				}
			}
		}
		for _, c := range mesh {
			wg.Go(c.Stop)
		}
		wg.Wait()
	}
	if lost > 0 {
		t.Errorf("%d losses reported in %d starts of %d nodes, none of which stopped", lost, rounds, nodes)
	}
}

// TestStoppingNodeGreetsNobody: a node that has said goodbye still listens
// while its peers close their links. One that dials it again must not get a
// greeting: it would take the node for alive again, and then for failed.
func TestStoppingNodeGreetsNobody(t *testing.T) {
	n, a, _ := nodeAndHandPeer(t, 10*time.Second)
	n.stopped.Store(true)
	defer n.stopped.Store(false) // for the clean-up to stop it
	nc, err := (&tlsDialer{timeout: 5 * time.Second}).dial(t.Context(), n.Addr(), a.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	if f, err := readFrame(nc); err == nil {
		t.Fatalf("a stopping node sent %q", f.T)
	}
}

// TestRevokedWhileGreeting: a node is revoked while a connection of its own
// is being greeted. It must not become a member again by that connection.
func TestRevokedWhileGreeting(t *testing.T) {
	n, a, seen := nodeAndHandPeer(t, 10*time.Second)
	nc := a.dial(t)
	if err := n.Revoke("a"); err != nil {
		t.Fatal(err)
	}
	a.greet(t, nc)
	eventually(t, "the link refused", func() bool {
		_, member := n.Member("a")
		return len(seen.all()) > 0 && !member && !n.hasLink("a")
	})
	if n.Alive("a") {
		t.Errorf("a revoked node is a member again: %v", seen.all())
	}
}
