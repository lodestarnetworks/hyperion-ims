//go:build linux

package app

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// The ground for trials of a floating address under faults (fault_*_test.go).
// The nodes of a cluster run in this process, with the cluster links and the
// elections of the product and nothing else of it. The network between them is
// made here and fails as a trial asks for. Instead of an interface each node
// has a note of whether the address is on it, so that a trial knows who had it
// and when.
//
// The site loss trials do some of the same with processes, interfaces and
// calls, and need a network namespace (site_loss_protected_linux_test.go).

// ---------------------------------------------------------------- network

// faultNet is the network between the nodes. Every two have a path of their
// own.
type faultNet struct {
	mu    sync.Mutex
	hosts map[string]string // where each node listens while it runs
	ways  map[[2]string]*faultWay
	conns map[*faultConn]bool
	// oldGreetings has what is said first on a connection arrive also after a
	// silence. The nodes take it for fresh word (TestFloatingFaultOpen), so that
	// otherwise such a connection ends with the silence.
	oldGreetings bool
}

// faultWay is one direction of a path.
type faultWay struct {
	mu     sync.Mutex
	silent chan struct{} // closed when what waits may go on (nil: it is open)
	delay  time.Duration
	rate   int       // bytes a second (0: no limit)
	free   time.Time // when all that came so far is through, at that rate
}

// faultConn is a connection between two nodes, in two halves that meet here.
type faultConn struct {
	nodes [2]string
	ends  [2]net.Conn
	made  time.Time
	gone  chan struct{} // closed when nothing is carried any more
	once  sync.Once
}

func (n *faultNet) way(from, to string) *faultWay {
	n.mu.Lock()
	defer n.mu.Unlock()
	w := n.ways[[2]string{from, to}]
	if w == nil {
		w = &faultWay{}
		n.ways[[2]string{from, to}] = w
	}
	return w
}

// silence lets nothing through from one node to another. Nobody is told. What
// is sent waits, and so does a new connection.
func (n *faultNet) silence(from, to string) {
	w := n.way(from, to)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.silent == nil {
		w.silent = make(chan struct{})
	}
}

// part is silence in both directions.
func (n *faultNet) part(a, b string) {
	n.silence(a, b)
	n.silence(b, a)
}

// reset closes the connections between two nodes. New ones are taken.
func (n *faultNet) reset(a, b string) {
	for _, c := range n.between(a, b) {
		c.close()
	}
}

// cut closes the connections between two nodes, and no new one comes about.
func (n *faultNet) cut(a, b string) {
	n.part(a, b)
	n.reset(a, b)
}

// mend ends the silence between two nodes.
func (n *faultNet) mend(a, b string) {
	for _, w := range []*faultWay{n.way(a, b), n.way(b, a)} {
		w.mu.Lock()
		if w.silent != nil {
			close(w.silent)
			w.silent = nil
		}
		w.mu.Unlock()
	}
}

// forget is what a firewall in front of a node does that loses its table: all
// connections of the node are dead, and each end is only told so, by a reset,
// when it sends the next time. told says when that is. New connections are
// taken. It returns how many there were.
func (n *faultNet) forget(node string, told func(node string) time.Duration) int {
	at, conns := map[string]time.Duration{}, n.between(node, "")
	for _, c := range conns {
		c.leave()
		for i, name := range c.nodes {
			if _, ok := at[name]; !ok {
				at[name] = told(name) // it sends its heartbeats to all at once
			}
			time.AfterFunc(at[name], func() { resetConn(c.ends[i]) })
		}
	}
	return len(conns)
}

// shape has what one node sends to another take its time: delay, and as long as
// it takes at rate bytes a second (0: no limit).
func (n *faultNet) shape(from, to string, delay time.Duration, rate int) {
	w := n.way(from, to)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.delay, w.rate = delay, rate
}

// between are the connections between two nodes, or between one and any ("").
func (n *faultNet) between(a, b string) (out []*faultConn) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for c := range n.conns {
		if slices.Contains(c.nodes[:], a) && (b == "" || slices.Contains(c.nodes[:], b)) {
			out = append(out, c)
		}
	}
	return out
}

// host notes where a node listens. With "" its process has ended, and its
// connections with it.
func (n *faultNet) host(node, addr string) {
	n.mu.Lock()
	n.hosts[node] = addr
	n.mu.Unlock()
	if addr == "" {
		n.reset(node, "")
	}
}

// path returns the address at which one node reaches another.
func (n *faultNet) path(t *testing.T, from, to string) string {
	t.Helper()
	lc := net.ListenConfig{Control: likeEthernet}
	lc.SetMultipathTCP(false) // which has no such options
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go n.connect(nc, from, to)
		}
	}()
	return ln.Addr().String()
}

// likeEthernet has a connection use the short segments of a real network, and
// little memory. On the loopback interface a node could hand the kernel
// megabytes at once, which no heartbeat can pass.
func likeEthernet(_, _ string, c syscall.RawConn) error {
	var failed error
	err := c.Control(func(fd uintptr) {
		failed = errors.Join(unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1448),
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 32<<10))
	})
	return errors.Join(err, failed)
}

// connect carries a connection that one node has made to another, near being
// the end of the one that made it.
func (n *faultNet) connect(near net.Conn, from, to string) {
	out, back := n.way(from, to), n.way(to, from)
	out.pass(0, time.Now(), nil)
	n.mu.Lock()
	addr := n.hosts[to]
	if n.hosts[from] == "" {
		addr = ""
	}
	n.mu.Unlock()
	far, err := (&net.Dialer{Control: likeEthernet}).Dial("tcp", addr)
	if err != nil {
		near.Close()
		return
	}
	c := &faultConn{nodes: [2]string{from, to}, ends: [2]net.Conn{near, far}, made: time.Now(), gone: make(chan struct{})}
	n.mu.Lock()
	n.conns[c] = true
	n.mu.Unlock()
	var both sync.WaitGroup
	both.Go(func() { c.carry(far, near, out, n.oldGreetings) })
	both.Go(func() { c.carry(near, far, back, n.oldGreetings) })
	both.Wait()
	n.mu.Lock()
	delete(n.conns, c)
	n.mu.Unlock()
}

// carry takes what comes from src to dst, and the end of it as well.
func (c *faultConn) carry(dst, src net.Conn, w *faultWay, oldGreetings bool) {
	type piece struct {
		data []byte // none: src has been closed
		at   time.Time
	}
	came := make(chan piece, 8)
	go func() {
		for {
			b := make([]byte, 4<<10)
			n, err := src.Read(b)
			if err != nil {
				n = 0
			}
			select {
			case came <- piece{b[:n], time.Now()}:
			case <-c.gone:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		select {
		case <-c.gone:
			return
		case p := <-came:
			held, ok := w.pass(len(p.data), p.at, c.gone)
			if !ok {
				return
			}
			greeting := p.at.Sub(c.made) < time.Second
			if held && greeting && !oldGreetings || len(p.data) == 0 {
				c.close()
				return
			}
			if _, err := dst.Write(p.data); err != nil {
				c.close()
				return
			}
		}
	}
}

// pass waits until size bytes that came at a time are through, and says if a
// silence held them up. It is not ok if their connection has gone before.
func (w *faultWay) pass(size int, at time.Time, gone <-chan struct{}) (held, ok bool) {
	w.mu.Lock()
	if w.rate > 0 {
		if w.free.After(at) {
			at = w.free
		}
		at = at.Add(time.Duration(size) * time.Second / time.Duration(w.rate))
		w.free = at
	}
	at = at.Add(w.delay)
	w.mu.Unlock()
	select {
	case <-time.After(time.Until(at)):
	case <-gone:
		return false, false
	}
	for {
		w.mu.Lock()
		silent := w.silent
		w.mu.Unlock()
		if silent == nil {
			return held, true
		}
		held = true
		select {
		case <-silent:
		case <-gone:
			return held, false
		}
	}
}

// leave stops carrying, and tells neither node.
func (c *faultConn) leave() { c.once.Do(func() { close(c.gone) }) }

func (c *faultConn) close() {
	c.leave()
	for _, end := range c.ends {
		resetConn(end)
	}
}

func resetConn(nc net.Conn) {
	_ = nc.(*net.TCPConn).SetLinger(0)
	nc.Close()
}

// ---------------------------------------------------------------- holders

// faultHolders notes who has the address, as the elections of the nodes move
// it, since a trial began to look.
type faultHolders struct {
	mu        sync.Mutex
	heartbeat time.Duration
	quorum    string
	running   map[string]*cluster.Cluster
	has       map[string]time.Time // since when
	from      time.Time            // when the look began
	last      time.Time            // of the last change
	spans     []string             // the trail
	faultLook
}

// faultLook is what has become of the address since a trial began to look.
type faultLook struct {
	now     string        // who has it: a node, nobody ("") or several ("n1+n2")
	trail   string        // who had it when, and for how long
	nobody  time.Duration // for how long nobody had it, in all
	several time.Duration // and more than one
	moves   int
	// Each time that a node took the address while another one had it: one that
	// was entitled to keep it, one that was not and had not let go yet, or one
	// that had taken it within the same heartbeat.
	clashes, late, together []string
}

func (h *faultHolders) begin() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.from, h.last = time.Now(), time.Now()
	h.spans, h.faultLook = nil, faultLook{}
}

func (h *faultHolders) namesLocked() (out []string) {
	for node := range h.has {
		out = append(out, node)
	}
	slices.Sort(out)
	return out
}

func (h *faultHolders) holder() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.namesLocked(), "+")
}

func (h *faultHolders) set(node string, has bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, had := h.has[node]; had == has {
		return
	}
	if has {
		for _, other := range h.namesLocked() {
			what := fmt.Sprintf("%s took the address at %v, and %s", node, ms(time.Since(h.from)), other)
			switch {
			case time.Since(h.has[other]) < h.heartbeat:
				h.together = append(h.together, what+" had just done so")
			case h.entitledLocked(other):
				h.clashes = append(h.clashes, what+" had it by right")
			default:
				h.late = append(h.late, what+" was late to let go")
			}
		}
	}
	h.spanLocked()
	if h.moves++; has {
		h.has[node] = time.Now()
	} else {
		delete(h.has, node)
	}
}

// entitledLocked reports whether a holder would keep the address if it held an
// election now: enough others have answered it so lately that they cannot have
// given it up yet (ballot). Then nobody else may take it. If it would not keep
// it, it is only late, and that is the host's doing: elections come often enough
// to let go in time (cluster.LeaseCheck).
func (h *faultHolders) entitledLocked(node string) bool {
	total, _, keep := ballot(node, h.running[node].Members())
	return h.quorum == "off" || h.quorum == "auto" && total < 3 || 2*keep > total
}

// spanLocked adds the time since the last change to the trail.
func (h *faultHolders) spanLocked() {
	who, now := h.namesLocked(), time.Now()
	d := now.Sub(h.last)
	switch {
	case len(who) == 0:
		h.nobody += d
		who = []string{"nobody"}
	case len(who) > 1:
		h.several += d
	}
	h.spans = append(h.spans, fmt.Sprintf("%v %s for %v", ms(h.last.Sub(h.from)), strings.Join(who, "+"), d.Round(100*time.Microsecond)))
	h.last = now
}

func (h *faultHolders) look() faultLook {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.spanLocked()
	l := h.faultLook
	l.now, l.trail = strings.Join(h.namesLocked(), "+"), strings.Join(h.spans, ", ")
	return l
}

func ms(d time.Duration) time.Duration { return d.Round(time.Millisecond) }

// ------------------------------------------------------- what else is noted

// faultLog keeps what the nodes log, each line with the time since the trial
// began to look.
type faultLog struct {
	mu   sync.Mutex
	from time.Time
	text bytes.Buffer
}

func (l *faultLog) begin() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.from = time.Now()
	l.text.Reset()
}

func (l *faultLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *faultLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func (l *faultLog) of(node string) *slog.Logger {
	since := func(_ []string, a slog.Attr) slog.Attr {
		if a.Key != slog.TimeKey {
			return a
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		return slog.Duration("t", ms(a.Value.Time().Sub(l.from)))
	}
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{ReplaceAttr: since})).With("at", node)
}

// faultPulse finds out for how long the host holds this process up. Every
// cluster on trial has a beat of its own, and all count for all: often only some
// threads of the process stand still, with whatever waits for them.
type faultPulse struct {
	mu     sync.Mutex
	last   map[*faultCluster]time.Time
	pauses []faultPause
}

type faultPause struct {
	end  time.Time
	long time.Duration
}

var faultPulses = &faultPulse{last: map[*faultCluster]time.Time{}}

const faultBeat = 5 * time.Millisecond

func (p *faultPulse) run(c *faultCluster, stop <-chan struct{}) {
	for {
		p.mu.Lock()
		now := time.Now()
		if last, ok := p.last[c]; ok && now.Sub(last) > 2*faultBeat {
			p.pauses = append(p.pauses, faultPause{now, now.Sub(last) - faultBeat})
			p.pauses = p.pauses[max(0, len(p.pauses)-1<<16):]
		}
		p.last[c] = now
		p.mu.Unlock()
		select {
		case <-stop:
			p.mu.Lock()
			delete(p.last, c)
			p.mu.Unlock()
			return
		case <-time.After(faultBeat):
		}
	}
}

// since returns the longest pause that has ended after a time, or goes on.
func (p *faultPulse) since(at time.Time) (longest time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, x := range p.pauses {
		if x.end.After(at) {
			longest = max(longest, x.long)
		}
	}
	for _, last := range p.last {
		longest = max(longest, time.Since(last)-faultBeat)
	}
	return longest
}

// faultRoom limits how many links between nodes there are at the same time in
// all trials together, so that the nodes do not hold each other up. Trials that
// do not fit in wait for their turn.
const faultLinks = 32 // for each processor

type faultRoom struct {
	turn, mu sync.Mutex
	left     *sync.Cond
	links    int
}

var faultGround = func() *faultRoom { r := &faultRoom{}; r.left = sync.NewCond(&r.mu); return r }()

func (r *faultRoom) enter(links int) {
	r.turn.Lock()
	defer r.turn.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.links > 0 && r.links+links > faultLinks*runtime.GOMAXPROCS(0) {
		r.left.Wait()
	}
	r.links += links
}

func (r *faultRoom) leave(links int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links -= links
	r.left.Broadcast()
}

// ---------------------------------------------------------------- nodes

// faultSetup is what a cluster on trial is like.
type faultSetup struct {
	heartbeat, deadAfter time.Duration
	// priorities are those of n1, n2 and so on for the address. A node with 0
	// does not stand by for it.
	priorities []int
	preempt    bool
	quorum     string // auto, unless set
	// carries has phones go with the address. A trial says how many of them a node
	// lacks (faultNode.lacks).
	carries bool
}

// faultCluster is a cluster on trial. What goes wrong first ends the trial: the
// steps after it do nothing. It counts if as many trials in a row fail as that
// takes (failf).
type faultCluster struct {
	faultSetup
	t       *testing.T
	net     *faultNet
	nodes   []*faultNode
	holders *faultHolders
	log     *faultLog
	stop    func()
	began   time.Time // when the trial began to look (begin)
	failure string
	takes   int
}

// faultNode is one of its nodes, and faultLife a process of that node. A node
// can end and start again.
type faultNode struct {
	c                 *faultCluster
	name, dir         string
	listen, advertise string
	priority          int
	deadAfter         time.Duration
	peers             []string
	unplugged         atomic.Bool // the interface for the address has gone
	taking            func()      // comes before the node takes the address, if set
	earlier           bool        // it is of a version that does not say how far it is behind
	*faultLife
}

type faultLife struct {
	app   *App
	cl    *cluster.Cluster
	door  net.Listener
	ended atomic.Bool // what still runs of it here has no effect any more
}

// faultClusters numbers the clusters. Each has loopback addresses of its own,
// from a random start, as other tests may run on this computer.
var faultClusters = func() *atomic.Uint32 { n := &atomic.Uint32{}; n.Store(rand.Uint32()); return n }()

func newFaultCluster(t *testing.T, s faultSetup) *faultCluster {
	t.Helper()
	s.quorum = cmp.Or(s.quorum, "auto")
	c := &faultCluster{faultSetup: s, t: t, log: &faultLog{},
		net:     &faultNet{hosts: map[string]string{}, ways: map[[2]string]*faultWay{}, conns: map[*faultConn]bool{}},
		holders: &faultHolders{heartbeat: s.heartbeat, quorum: s.quorum, running: map[string]*cluster.Cluster{}, has: map[string]time.Time{}}}
	links := len(s.priorities) * (len(s.priorities) - 1)
	faultGround.enter(links)
	stopped := make(chan struct{})
	c.stop = sync.OnceFunc(func() {
		c.end()
		close(stopped)
		faultGround.leave(links)
	})
	t.Cleanup(c.stop)
	number, base := faultClusters.Add(1), t.TempDir()
	for i, p := range s.priorities {
		ip := fmt.Sprintf("127.%d.%d.%d", 64+number>>8%64, number%256, i+1)
		n := &faultNode{c: c, name: "n" + strconv.Itoa(i+1), priority: p, deadAfter: s.deadAfter, listen: ip + ":7946", advertise: ip + ":7947"}
		n.dir = filepath.Join(base, n.name)
		c.nodes = append(c.nodes, n)
	}
	first := c.nodes[0]
	c.check(cluster.Init(first.dir, "unit", first.name))
	founder, err := cluster.New(cluster.Options{Dir: first.dir, Listen: "127.0.0.1:0", Log: slog.New(slog.DiscardHandler)})
	c.check(err)
	c.check(founder.Start())
	for _, n := range c.nodes[1:] {
		token, err := cluster.NewToken(first.dir, founder.Addr(), time.Hour)
		c.check(err)
		_, err = cluster.Join(n.dir, n.name, token, 10*time.Second)
		c.check(err)
	}
	founder.Stop()
	c.each(func(a, b *faultNode) { a.peers = append(a.peers, c.net.path(t, a.name, b.name)) })
	c.begin("")
	go faultPulses.run(c, stopped)
	return c
}

func (c *faultCluster) check(err error) {
	c.t.Helper()
	if err != nil {
		c.t.Fatal(err)
	}
}

// end stops the nodes. What waits in the network ends as well.
func (c *faultCluster) end() {
	c.mend()
	var all sync.WaitGroup
	for _, n := range c.nodes {
		all.Go(n.halt)
	}
	all.Wait()
	failover.SetFloating(nil)
}

// each calls f for every ordered pair of nodes.
func (c *faultCluster) each(f func(a, b *faultNode)) {
	for _, a := range c.nodes {
		for _, b := range c.nodes {
			if a != b {
				f(a, b)
			}
		}
	}
}

// from has a fault come between a node and each of the others.
func (c *faultCluster) from(node string, fault func(node, other string)) {
	for _, o := range c.nodes {
		if o.name != node {
			fault(node, o.name)
		}
	}
}

// mend ends every silence.
func (c *faultCluster) mend() { c.each(func(a, b *faultNode) { c.net.mend(a.name, b.name) }) }

// start runs a process of the node.
func (n *faultNode) start() {
	c := n.c
	c.t.Helper()
	if c.failure != "" {
		return
	}
	cfg := config.Default()
	cfg.Node.Name = n.name
	cfg.Cluster.Quorum = c.quorum
	cfg.Cluster.Heartbeat, cfg.Cluster.DeadAfter = config.D(c.heartbeat), config.D(n.deadAfter)
	if cfg.Cluster.Floating = nil; n.priority > 0 {
		cfg.Cluster.Floating = []config.FloatingAddress{{Address: faultVIP.String() + "/24", Interface: "eth9", Priority: n.priority, Preempt: c.preempt}}
	}
	life := &faultLife{app: floatApp(c.t, cfg)}
	life.app.Log = c.log.of(n.name)
	put := func(failover.Address) error {
		if n.unplugged.Load() || life.ended.Load() {
			return errors.New("no such network interface")
		}
		c.holders.set(n.name, true)
		return nil
	}
	f := life.app.float
	f.deadAfter = n.deadAfter // floatApp's is for elections held by hand
	f.refresh = put
	f.acquire = func(a failover.Address) error {
		if n.taking != nil {
			n.taking()
		}
		return put(a)
	}
	f.release = func(failover.Address) error { c.holders.set(n.name, false); return nil }
	f.renew = func(failover.Address) error {
		if n.unplugged.Load() {
			return failover.ErrGone
		}
		return nil
	}
	f.present = func(failover.Address) (bool, error) { return false, nil }
	f.usable = func(failover.Address) bool { return true }
	f.watch = func(stop <-chan struct{}, _ func(netip.Addr)) error { <-stop; return nil }
	if c.carries && !n.earlier {
		f.carries(faultVIP)
	}
	cl, err := cluster.New(cluster.Options{Dir: n.dir, Node: n.name, Site: "x", Listen: n.listen, Advertise: n.advertise, Peers: n.peers,
		Heartbeat: c.heartbeat, DeadAfter: n.deadAfter, Log: life.app.Log})
	c.check(err)
	life.app.Cluster, life.cl = cl, cl
	// The nodes link up by their paths alone. The address that a node advertises
	// serves the question whether its process still runs (cluster.probe): its
	// host takes connections there, or refuses them.
	life.door, err = net.Listen("tcp", n.advertise)
	c.check(err)
	go func() {
		for {
			nc, err := life.door.Accept()
			if err != nil {
				return
			}
			nc.Close()
		}
	}()
	c.holders.mu.Lock()
	c.holders.running[n.name] = cl
	c.holders.mu.Unlock()
	c.net.host(n.name, n.listen)
	n.faultLife = life
	life.app.startFailover(cl, cfg)
	c.check(cl.Start())
}

var faultVIP = netip.MustParseAddr("192.0.2.10")

// lacks says how far the node is behind the holder with the phones that go with the
// address, as edgePhones.catchUp finds it.
func (n *faultNode) lacks(behind int) {
	if life := n.faultLife; life != nil && !n.earlier {
		life.app.float.caughtUp(faultVIP, behind, behind == 0)
	}
}

// halt ends the process in good order, as App.Close does.
func (n *faultNode) halt() {
	if n.faultLife == nil {
		return
	}
	n.app.stopFailover()
	n.door.Close()
	n.cl.Stop()
	n.c.net.host(n.name, "")
	n.faultLife = nil
}

// crash ends the process without a goodbye. Its host goes on and refuses
// connections. The address goes with the process here: how long an interface
// keeps it, and who removes it, is for the site loss trials
// (TestSiteLossHolderKilled).
func (n *faultNode) crash() {
	if n.faultLife == nil {
		return
	}
	n.ended.Store(true)
	n.c.holders.set(n.name, false)
	n.door.Close()
	n.c.net.host(n.name, "")
	n.halt()
}

// unplug takes the interface for the address away. What the nodes say to each
// other goes by another one.
func (n *faultNode) unplug() {
	n.unplugged.Store(true)
	n.c.holders.set(n.name, false)
}

// sees says in a line what the node knows of the others.
func (n *faultNode) sees() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s sees", n.name)
	for _, m := range n.cl.Members()[1:] {
		fmt.Fprintf(&b, " %s %s", m.Name, m.State)
		for what, is := range map[string]bool{"unsure": m.Unsure, "quiet": m.Quiet, "late": m.Late, "leased": m.Leased, "heard by " + strings.Join(m.HeardBy, "+"): len(m.HeardBy) > 0} {
			if is {
				fmt.Fprintf(&b, " %s", what)
			}
		}
		for _, x := range m.Floating {
			fmt.Fprintf(&b, " (held %v, waiting %v)", x.Held, x.Waiting)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------- steps

// start runs every node, and waits until each hears every other and one has the
// address. That is to be the holder: with the best priority it is, unless the
// nodes find each other late, on a host that holds them up. They do not all start
// at once, or their heartbeats would always come in the same order.
func (c *faultCluster) start(holder string) {
	c.t.Helper()
	for _, n := range c.nodes {
		n.start()
		c.sleep(rand.N(c.heartbeat / 2))
	}
	c.wait("the nodes to hear each other and one to have the address", 20*time.Second, func() bool {
		return c.linked() && c.holders.holder() != ""
	})
	if first := c.holders.holder(); c.failure == "" && first != holder {
		c.failf(faultTries, "%s had the address first, not %s", first, holder)
	}
}

// linked reports whether every node that runs hears every other.
func (c *faultCluster) linked() bool {
	all := true
	c.each(func(a, b *faultNode) {
		all = all && (a.faultLife == nil || b.faultLife == nil || a.cl.Alive(b.name))
	})
	return all
}

// begin starts to look at who has the address, at what the nodes log and at how
// well the host lets them run. A holder that is named must have the address: what
// follows says nothing otherwise.
func (c *faultCluster) begin(holder string) {
	if l := c.holders.look(); holder != "" && l.now != holder {
		c.failf(1, "%s does not have the address to begin with", holder)
	}
	if c.failure == "" {
		c.began = time.Now()
		c.holders.begin()
		c.log.begin()
	}
}

// underWay starts the cluster, and begins to look at any moment after n1 has the
// address.
func (c *faultCluster) underWay() {
	c.t.Helper()
	c.start("n1")
	c.anyMoment()
	c.begin("n1")
}

func (c *faultCluster) sleep(d time.Duration) {
	if c.failure == "" {
		time.Sleep(d)
	}
}

// anyMoment waits for some heartbeats and part of one, so that what follows
// comes at any point between two of them.
func (c *faultCluster) anyMoment() { c.sleep(2*c.heartbeat + rand.N(c.heartbeat)) }

// wait waits for what has to come about in time.
func (c *faultCluster) wait(what string, limit time.Duration, f func() bool) {
	c.t.Helper()
	for at := time.Now(); c.failure == "" && !f(); time.Sleep(2 * time.Millisecond) {
		if time.Since(at) > limit {
			c.failf(faultLate, "waited %v for %s", limit, what)
		}
	}
}

// failf ends the trial, with a report of what led to it. takes is how many
// trials in a row have to fail for that to count: once, faultLate or faultTries.
func (c *faultCluster) failf(takes int, format string, args ...any) {
	if c.failure != "" {
		return
	}
	pause := faultPulses.since(c.began)
	if c.takes = takes; pause > cluster.LeaseCheck(c.heartbeat)/2 {
		c.takes = faultTries
	}
	var b strings.Builder
	fmt.Fprintf(&b, format+"\n", args...)
	fmt.Fprintf(&b, "who had the address: %s\n", c.holders.look().trail)
	fmt.Fprintf(&b, "heartbeat %v, dead_after %v, longest pause of this process %v\n", c.heartbeat, c.deadAfter, ms(pause))
	for _, n := range c.nodes {
		if n.faultLife != nil {
			fmt.Fprintln(&b, n.sees())
		}
	}
	c.failure = b.String() + c.log.String()
}

// neverTwo wants no two nodes to have had the address at the same time.
func (c *faultCluster) neverTwo() {
	l := c.holders.look()
	if clashes := append(l.clashes, l.together...); len(clashes) > 0 {
		c.failf(1, "two holders: %s", strings.Join(append(clashes, l.late...), "; "))
	}
	if len(l.late) > 0 {
		c.failf(faultTries, "two holders: %s", strings.Join(l.late, "; "))
	}
}

// stayed wants the address to have been at a node all the time.
func (c *faultCluster) stayed(node string) {
	c.neverTwo()
	if l := c.holders.look(); l.moves > 0 || l.now != node {
		c.failf(1, "the address did not stay at %s", node)
	}
}

// goesTo waits until another node has the address, and longer. It wants it to
// have gone there straight from the one before, within a time, and nobody to
// have had it for a part of that at most.
func (c *faultCluster) goesTo(node string, within, nobody time.Duration) {
	c.t.Helper()
	c.wait(node+" to take the address", within, func() bool { return c.holders.holder() == node })
	c.sleep(c.deadAfter)
	c.neverTwo()
	if l := c.holders.look(); l.moves != 2 || l.now != node {
		c.failf(1, "the address did not go straight to %s", node)
	} else if l.nobody > nobody {
		c.failf(faultLate, "nobody had the address for %v, %v at most expected", ms(l.nobody), nobody)
	}
}

// ---------------------------------------------------------------- trials

const (
	// faultTries is how often a trial is run at most. As many have to fail where
	// the host held the nodes up for a good part of the time between two
	// elections, or a node came late in a way that only the host can bring about.
	faultTries = 4
	// faultLate is for what took too long though no pause was noticed. A single
	// thread may have stood still, but not twice in a row.
	faultLate = 2
)

// tryFault runs a trial. One that failed as it can by the host's doing says
// nothing about the nodes, and does not count as passed either. It is run again,
// at half the pace, where the same pause matters less.
func tryFault(t *testing.T, s faultSetup, trial func(c *faultCluster)) {
	t.Helper()
	for try := 1; ; try++ {
		c := newFaultCluster(t, s)
		trial(c)
		c.stop()
		if c.failure == "" {
			return
		}
		if try >= c.takes {
			t.Errorf("trial %d: %s", try, c.failure)
			return
		}
		t.Logf("trial %d says nothing: that can be the host's doing. It is run again. %s", try, c.failure)
		s.heartbeat, s.deadAfter = 2*s.heartbeat, 2*s.deadAfter
	}
}

// faultCase is a trial with a name.
type faultCase struct {
	name  string
	setup faultSetup
	trial func(c *faultCluster)
}

// tryFaults runs trials side by side. They mostly wait, so that also a computer
// with few processors need not take them one by one (as with t.Parallel).
func tryFaults(t *testing.T, cases []faultCase) {
	var all sync.WaitGroup
	for _, tc := range cases {
		all.Go(func() {
			t.Run(tc.name, func(t *testing.T) { tryFault(t, tc.setup, tc.trial) })
		})
	}
	all.Wait()
}
