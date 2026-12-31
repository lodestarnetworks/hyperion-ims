package cluster

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startWith starts a node after setup, which installs what the node's
// goroutines read (handlers, OnMember).
func startWith(t *testing.T, o Options, setup func(*Cluster)) *Cluster {
	t.Helper()
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	c.SetLocal(nil, nil, nil, "")
	setup(c)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	return c
}

// TestSlowHandlerKeepsPeerAlive: applying a batch takes longer than
// dead_after (an account directory rewritten for each account), yet the
// peer stays alive, and local changes to other namespaces go on meanwhile.
func TestSlowHandlerKeepsPeerAlive(t *testing.T) {
	base := t.TempDir()
	da, db := filepath.Join(base, "a"), filepath.Join(base, "b")
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	join(t, a, db, "b")
	var deaths atomic.Int32
	var applied atomic.Int32
	started := make(chan struct{}, 8)
	b := startWith(t, opts(db, "b", "x", a.Addr()), func(c *Cluster) {
		c.OnMember = func(m Member, prev string) {
			if m.Name == "a" && m.State != "alive" {
				deaths.Add(1)
			}
		}
		c.Handle("acct", func(Item) {
			started <- struct{}{}
			time.Sleep(600 * time.Millisecond) // dead_after is 400ms
			applied.Add(1)
		})
	})
	eventually(t, "the link", func() bool { return a.Alive("b") && b.Alive("a") })
	for _, k := range []string{"u1", "u2", "u3"} {
		if _, err := a.Put("acct", k, map[string]string{"x": k}, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	<-started
	at := time.Now()
	if _, err := b.Put("reg", "local", map[string]string{"c": "x"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(at); d > 300*time.Millisecond {
		t.Fatalf("a local change waited %v for another namespace's batch", d)
	}
	eventually(t, "the slow batch applied", func() bool { return applied.Load() == 3 })
	if n := deaths.Load(); n != 0 || !b.Alive("a") {
		t.Fatalf("the peer was taken for dead %d times while a batch was applied", n)
	}
}

// pipeLink is a link over an in-memory connection, with its reader and
// worker running; the test writes the peer's side.
func pipeLink(t *testing.T, deadAfter time.Duration, work int) (*Cluster, *link, net.Conn) {
	t.Helper()
	c, l, far, _ := pipeLinkSent(t, deadAfter, work)
	return c, l, far
}

// pipeLinkSent is pipeLink that also records what the link sends.
func pipeLinkSent(t *testing.T, deadAfter time.Duration, work int) (*Cluster, *link, net.Conn, *sentFrames) {
	t.Helper()
	c := &Cluster{opt: Options{DeadAfter: deadAfter}, self: Member{Name: "a"}, st: newStore(),
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), handlers: map[string]func(Item){},
		members: map[string]*Member{"p": {Name: "p", State: "alive", Seen: time.Now()}}}
	l, far, sent := addPipeLink(t, c, work)
	return c, l, far, sent
}

// sentFrames records what a link sends.
type sentFrames struct {
	mu     sync.Mutex
	frames []*Frame
}

func (s *sentFrames) has(typ string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.frames {
		if f.T == typ {
			return true
		}
	}
	return false
}

// addPipeLink links c to the peer "p" over an in-memory connection, in
// place of the link it had, with the link's reader and worker running
// (its worker queue holding up to work frames), and records what the link
// sends. A write on the peer's side waits until the link reads it.
func addPipeLink(t *testing.T, c *Cluster, work int) (*link, net.Conn, *sentFrames) {
	t.Helper()
	near, far := net.Pipe()
	l := c.newLink("p", near, false, true)
	l.work = make(chan queuedFrame, work)
	sent := &sentFrames{}
	c.mu.Lock()
	if c.links == nil {
		c.links = map[string]*link{}
	}
	c.links["p"] = l
	c.mu.Unlock()
	go func() {
		for {
			f, _ := l.next()
			if f == nil {
				return
			}
			sent.mu.Lock()
			sent.frames = append(sent.frames, f)
			sent.mu.Unlock()
		}
	}()
	c.applying.Add(1)
	go l.applier()
	go l.reader()
	t.Cleanup(func() { l.close("test over"); far.Close() })
	return l, far, sent
}

// itemFrame is a frame of one replicated item from the peer "p".
func itemFrame(t *testing.T, ns, key string) []byte {
	t.Helper()
	return frameBytes(t, &Frame{T: "items", Items: []Item{{NS: ns, Key: key, Rev: 1, Node: "p", Data: json.RawMessage(`1`)}}})
}

// pingFrame is a heartbeat from the peer "p".
func pingFrame(t *testing.T) []byte {
	t.Helper()
	return frameBytes(t, &Frame{T: "ping", Member: &Member{Name: "p"}, Sent: time.Now().UnixNano()})
}

func frameBytes(t *testing.T, f *Frame) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := writeFrame(&b, f); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// watchAlive runs the dead-peer check while f runs, and reports whether the
// peer stayed alive throughout.
func watchAlive(c *Cluster, f func()) bool {
	done := make(chan struct{})
	var dead atomic.Bool
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
				c.checkDead(time.Now(), time.Now())
				if !c.Alive("p") {
					dead.Store(true)
				}
			}
		}
	}()
	f()
	close(done)
	return !dead.Load() && c.Alive("p")
}

// TestSlowFrameKeepsLinkAlive: a frame that takes several times dead_after
// to arrive, but keeps arriving, neither marks the peer dead nor times the
// link out (after 3 times dead_after without anything arriving). Its
// pieces come a quarter of dead_after apart: a loaded host's scheduling,
// which can hold a goroutine up for a fraction of a second, does not make
// a gap look like dead_after. A reader that counted only whole frames, or
// gave each frame 3 times dead_after, would give the peer or the link up
// before the frame's end.
func TestSlowFrameKeepsLinkAlive(t *testing.T) {
	const (
		deadAfter = time.Second
		gap       = deadAfter / 4
	)
	c, _, far := pipeLink(t, deadAfter, 16)
	value, _ := json.Marshal(strings.Repeat("v", 64<<10))
	raw := frameBytes(t, &Frame{T: "items", Items: []Item{{NS: "vma", Key: "box|1", Rev: 1, Node: "p", Data: value}}})
	alive := watchAlive(c, func() {
		for len(raw) > 0 {
			n := min(len(raw), 4<<10)
			if _, err := far.Write(raw[:n]); err != nil {
				t.Errorf("writing the frame: %v", err)
				return
			}
			raw = raw[n:]
			time.Sleep(gap) // 17 pieces: the frame takes over 4s, past 3 times dead_after
		}
	})
	if !alive {
		t.Fatal("the peer was taken for dead while its frame arrived")
	}
	eventually(t, "the frame's item applied", func() bool { _, ok := c.Get("vma", "box|1"); return ok })
}

// TestBacklogKeepsPeerAlive: while this node's worker is behind, the
// peer's heartbeats go on showing it alive. Its frames past the budget
// are left out (counted), those taken are applied in order once the
// worker catches up, and an anti-entropy pass with the peer then fetches
// what was left out. The heartbeats come a quarter of dead_after apart, so
// that a loaded host's scheduling does not make a gap look like
// dead_after.
func TestBacklogKeepsPeerAlive(t *testing.T) {
	const deadAfter = time.Second
	c, l, far, sent := pipeLinkSent(t, deadAfter, 16)
	c.budgetFrames = 2
	release := make(chan struct{})
	var mu sync.Mutex
	var order []string
	c.Handle("reg", func(it Item) {
		mu.Lock()
		order = append(order, it.Key)
		first := len(order) == 1
		mu.Unlock()
		if first {
			<-release
		}
	})
	// The worker takes k1 and sticks; k2 waits behind it; k3 and k4 find
	// the peer's backlog full (two frames).
	alive := watchAlive(c, func() {
		for _, k := range []string{"k1", "k2", "k3", "k4"} {
			if _, err := far.Write(itemFrame(t, "reg", k)); err != nil {
				t.Errorf("writing %s: %v", k, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		for range 20 { // five times dead_after, the worker stuck
			if _, err := far.Write(pingFrame(t)); err != nil {
				t.Errorf("heartbeat: %v", err)
			}
			time.Sleep(deadAfter / 4)
		}
	})
	if !alive {
		t.Fatal("the peer was taken for dead while this node was behind")
	}
	if n := c.applyDrops.Load(); n != 2 {
		t.Fatalf("%d frames left out, want 2", n)
	}
	if sent.has("root1") {
		t.Fatal("repair started before the worker caught up")
	}
	close(release)
	eventually(t, "the backlog applied", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(order) == 2
	})
	mu.Lock()
	got := strings.Join(order, ",")
	mu.Unlock()
	if got != "k1,k2" {
		t.Fatalf("applied %v", got)
	}
	eventually(t, "an anti-entropy pass once caught up", func() bool { return sent.has("root1") })
	if l.backlog.dropped.Load() != 0 {
		t.Fatal("frames left out still counted after the pass")
	}
}

// TestPeerGoneDuringBacklog: a peer that goes silent (its host died, or
// the path to it was cut) while this node's worker is stuck on its frames
// is taken for dead after dead_after, as one that closes its connection
// is at once.
func TestPeerGoneDuringBacklog(t *testing.T) {
	for _, closed := range []bool{false, true} {
		t.Run(map[bool]string{false: "silent", true: "closed"}[closed], func(t *testing.T) {
			const deadAfter = 100 * time.Millisecond
			c, _, far := pipeLink(t, deadAfter, 1)
			release := make(chan struct{})
			defer close(release)
			c.Handle("reg", func(Item) { <-release })
			for _, k := range []string{"k1", "k2", "k3"} {
				_ = far.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := far.Write(itemFrame(t, "reg", k)); err != nil {
					t.Fatalf("the link stopped reading: %v", err)
				}
			}
			gone := time.Now()
			if closed {
				far.Close()
			}
			for c.Alive("p") && time.Since(gone) < 2*time.Second {
				c.checkDead(time.Now(), time.Now())
				time.Sleep(10 * time.Millisecond)
			}
			if c.Alive("p") {
				t.Fatalf("the peer still alive %v after it went, dead_after %v", time.Since(gone), deadAfter)
			}
			if d := time.Since(gone); d > 4*deadAfter {
				t.Fatalf("the peer taken for dead after %v, dead_after %v", d, deadAfter)
			}
		})
	}
}

// TestSenderNeverHeldUp: while this node applies the peer's frames more
// slowly than the peer's writes may take (writeWait), the peer's writes
// still go through (its link would otherwise close and this node be taken
// for dead), and the peer stays alive here: every frame the peer sends is
// read while the worker is held up, its items left out. The times leave a
// loaded host's scheduling, which can hold a goroutine up for a fraction
// of a second, room to neither make the peer look dead nor time its write
// out; a reader that waited for the worker would stop reading at the
// peer's third item for as long as the worker is held up, past both.
//
// Those times alone let through a reader that waits a while for the
// worker at each item and then leaves it out, as long as each wait stays
// under dead_after. So the peer then sends a burst of items back to back,
// the worker still held up: each must be read and left out at once, the
// next read only after that. The burst takes well under a second to read;
// a wait of 30ms an item would make it take 30s, its whole budget, which
// is far more than a loaded host's scheduling adds.
//
// An item is left out in one of two places (enqueue), and each is tested:
// where the peer's backlog is over its budget, which is where a live node
// leaves items out, its worker's queue holding as many frames as the
// budget allows (maxQueued), here with a budget of two frames and a queue
// of sixteen that the backlog never fills; and where the worker's queue is
// full, as when a link races its successor, here a queue of one frame and
// the node's own budgets. Before (VB13R2-1), only the queue was tested: a
// reader that waited at the budget, the live node's place, went unseen.
func TestSenderNeverHeldUp(t *testing.T) {
	const (
		deadAfter = time.Second
		writeWait = 2 * time.Second
		frames    = 120 // one every 20ms: 2.4s, longer than writeWait
		burst     = 1000
		burstWait = 30 * time.Second
	)
	for _, tc := range []struct {
		name   string
		work   int   // the worker's queue
		budget int64 // the backlog's frames (0: maxQueued)
	}{
		{"the backlog over its budget", 16, 2},
		{"the worker's queue full", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, l, far := pipeLink(t, deadAfter, tc.work)
			c.budgetFrames = tc.budget
			release := make(chan struct{})
			released := sync.OnceFunc(func() { close(release) })
			t.Cleanup(released)
			c.Handle("reg", func(Item) { <-release })
			items := make([][]byte, burst)
			for i := range items {
				items[i] = itemFrame(t, "reg", "burst-"+strconv.Itoa(i))
			}
			// The peer's own writer: each piece must go within its deadline.
			w := deadlineWriter{nc: far, wait: writeWait}
			var writeErr error
			alive := watchAlive(c, func() {
				for i := range frames {
					raw := pingFrame(t)
					if i%2 == 0 {
						raw = itemFrame(t, "reg", strconv.Itoa(i))
					}
					if _, err := w.Write(raw); err != nil {
						writeErr = err
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			})
			switch {
			case !alive:
				t.Fatalf("the peer was taken for dead while this node was behind (its write: %v)", writeErr)
			case writeErr != nil:
				t.Fatalf("the peer's write failed while this node was behind: %v", writeErr)
			}
			// A write on the pipe returns once this node has read it: the
			// frames are read, the last one parsed a moment later, the
			// worker still held up.
			eventually(t, "every frame read while the worker was held up", func() bool { return c.recv.Load() == frames })
			// The burst: a write on the pipe returns once this node has
			// read the frame, and it reads the next one only once it has
			// dealt with that one. Every item is left out, the backlog
			// being full.
			drops := c.applyDrops.Load()
			_ = far.SetWriteDeadline(time.Now().Add(burstWait))
			start := time.Now()
			for i, raw := range items {
				if _, err := far.Write(raw); err != nil {
					t.Fatalf("the peer's burst: item %d of %d not read within %v while the worker was held up (%v)", i+1, burst, burstWait, err)
				}
			}
			took := time.Since(start)
			// The reader counts a frame as read before it hands it on: the
			// last one is left out a moment after its write returns.
			eventually(t, "the burst read while the worker was held up", func() bool { return c.recv.Load() == frames+burst })
			eventually(t, "the burst left out while the worker was held up", func() bool { return c.applyDrops.Load()-drops >= burst })
			if n := c.applyDrops.Load() - drops; n != burst {
				t.Fatalf("%d of the burst's %d items left out, want every one (the worker was held up)", n, burst)
			}
			// Where they were left out: the budget's two frames (the one the
			// worker holds and one queued) with room in the queue, or a
			// full queue.
			if full := len(l.work) == cap(l.work); full != (tc.budget == 0) || l.backlog.frames.Load() != 2 {
				t.Fatalf("the backlog's frames %d, the worker's queue %d of %d: not the place this case leaves items out", l.backlog.frames.Load(), len(l.work), cap(l.work))
			}
			t.Logf("the burst of %d items read in %v", burst, took)
			released()
			if c.applyDrops.Load() == 0 {
				t.Fatal("nothing left out: the worker was not behind")
			}
		})
	}
}

// TestBacklogSharedAcrossLinks: a link that replaces another one (the peer
// reconnected) while the old link's frames are still being applied shares
// their budget rather than getting one of its own; the old frames are
// still applied, and the new link then fetches what it left out.
func TestBacklogSharedAcrossLinks(t *testing.T) {
	c, _, far := pipeLink(t, time.Second, 16)
	c.budgetBytes = 1 // one frame waits at most
	release := make(chan struct{})
	var mu sync.Mutex
	var applied []string
	c.Handle("reg", func(it Item) {
		if it.Key == "old" {
			<-release
		}
		mu.Lock()
		applied = append(applied, it.Key)
		mu.Unlock()
	})
	if _, err := far.Write(itemFrame(t, "reg", "old")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the old link's backlog", func() bool { return c.backlogOf("p").bytes.Load() > 0 })
	far.Close() // the old link goes, its frame not applied yet
	l2, far2, sent2 := addPipeLink(t, c, 16)
	if l2.backlog != c.backlogOf("p") {
		t.Fatal("the new link has a backlog of its own")
	}
	if _, err := far2.Write(itemFrame(t, "reg", "new")); err != nil {
		t.Fatal(err)
	}
	if _, err := far2.Write(pingFrame(t)); err != nil {
		t.Fatal(err)
	}
	if n := c.applyDrops.Load(); n != 1 {
		t.Fatalf("%d frames left out on the new link, want 1", n)
	}
	close(release)
	eventually(t, "the old link's frame applied", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(applied) == 1 && applied[0] == "old"
	})
	eventually(t, "a repair on the new link", func() bool { return sent2.has("root1") })
}

// logLines collects what a logger writes, a record a line.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *logLines) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// matching returns the records that contain s.
func (w *logLines) matching(s string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, line := range strings.Split(w.buf.String(), "\n") {
		if strings.Contains(line, s) {
			out = append(out, line)
		}
	}
	return out
}

// TestDropWarningRepeats: while this node's worker stays behind (here a
// handler that does not return), the peer's frames go on being left out,
// and the warning saying so is repeated once a minute with the peer's
// backlog, not logged only when the first one is left out. The peer's
// heartbeats are still answered, so both nodes show each other alive, and
// nothing else in the log would show that its items no longer arrive.
func TestDropWarningRepeats(t *testing.T) {
	logs := &logLines{}
	c := &Cluster{opt: Options{DeadAfter: 10 * time.Second}, self: Member{Name: "a"}, st: newStore(),
		log: slog.New(slog.NewTextHandler(logs, nil)), handlers: map[string]func(Item){},
		members: map[string]*Member{"p": {Name: "p", State: "alive", Seen: time.Now()}}, budgetFrames: 1}
	release := make(chan struct{})
	c.Handle("reg", func(Item) { <-release })
	_, far, sent := addPipeLink(t, c, 16)
	send := func(key string) {
		t.Helper()
		if _, err := far.Write(itemFrame(t, "reg", key)); err != nil {
			t.Fatalf("writing %s: %v", key, err)
		}
	}
	leftOut := func(key string, n int64) {
		t.Helper()
		send(key)
		eventually(t, key+" left out", func() bool { return c.applyDrops.Load() == n })
	}
	// The reader takes one frame at a time: once a frame is counted as
	// left out, or a heartbeat answered, the frame before it is done with,
	// its warning included.
	const warning = "behind applying another node's replicated items"
	send("k1") // the worker takes it and sticks
	leftOut("k2", 1)
	leftOut("k3", 2)
	if _, err := far.Write(pingFrame(t)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the heartbeat answered", func() bool { return sent.has("pong") })
	if got := logs.matching(warning); len(got) != 1 {
		t.Fatalf("%d warnings once frames began to be left out, want 1: %q", len(got), got)
	}
	// A minute on, the worker is still stuck and frames are still left out.
	c.backlogOf("p").warned.Store(time.Now().Add(-61 * time.Second).UnixNano())
	leftOut("k4", 3)
	leftOut("k5", 4)
	got := logs.matching(warning)
	if len(got) != 2 {
		t.Fatalf("%d warnings after a minute of frames left out, want 2: %q", len(got), got)
	}
	for _, want := range []string{"peer=p", "left_out=3", "backlog_frames=1", "backlog_bytes="} {
		if !strings.Contains(got[1], want) {
			t.Errorf("the repeated warning %q does not give %s", got[1], want)
		}
	}
	leftOut("k6", 5)
	if got := logs.matching(warning); len(got) != 2 {
		t.Fatalf("%d warnings, want no other within the minute: %q", len(got), got)
	}
	// Another peer's frames left out within that minute are told apart.
	c.newLink("q", nil, false, true).drop()
	if got := logs.matching(warning); len(got) != 3 || !strings.Contains(got[2], "peer=q") {
		t.Fatalf("warnings %q, want a third one for the other peer", got)
	}
	close(release)
	eventually(t, "an anti-entropy pass once caught up", func() bool { return sent.has("root1") })
}

// TestBatchHandler: a namespace handled a batch at a time gets the newest
// item of each key the batch changed, once, after the batch's other items.
func TestBatchHandler(t *testing.T) {
	a, _ := shardPair()
	c := a.c
	c.handlers = map[string]func(Item){}
	var calls [][]Item
	var log []string
	c.HandleBatch("acct", func(items []Item) {
		calls = append(calls, items)
		log = append(log, "acct")
	})
	c.Handle("reg", func(it Item) { log = append(log, "reg:"+it.Key) })
	c.st.setIfNewer(Item{NS: "acct", Key: "old", Rev: 50, Node: "second", Data: json.RawMessage(`"newer here"`)})
	c.dispatch(a, &Frame{T: "items", Items: []Item{
		{NS: "acct", Key: "u1", Rev: 1, Node: "second", Data: json.RawMessage(`"v1"`)},
		{NS: "reg", Key: "r1", Rev: 2, Node: "second", Data: json.RawMessage(`1`)},
		{NS: "acct", Key: "u1", Rev: 3, Node: "second", Data: json.RawMessage(`"v2"`)},
		{NS: "acct", Key: "u2", Rev: 4, Node: "second", Del: true, Exp: time.Now().Add(time.Hour).UnixNano()},
		{NS: "acct", Key: "old", Rev: 5, Node: "second", Data: json.RawMessage(`"stale"`)},
	}})
	if len(calls) != 1 || strings.Join(log, ",") != "reg:r1,acct" {
		t.Fatalf("calls %d, order %v", len(calls), log)
	}
	got := calls[0]
	if len(got) != 2 || got[0].Key != "u1" || string(got[0].Data) != `"v2"` || got[1].Key != "u2" || !got[1].Del {
		t.Fatalf("batch %+v", got)
	}
	// A batch that changes nothing calls nothing.
	c.dispatch(a, &Frame{T: "items", Items: []Item{{NS: "acct", Key: "u1", Rev: 3, Node: "second", Data: json.RawMessage(`"v2"`)}}})
	if len(calls) != 1 {
		t.Fatal("called for a batch that changed nothing")
	}
}

// TestSlowReaderLargeWrite: a frame larger than a link moves within the
// write deadline is sent while it keeps moving.
func TestSlowReaderLargeWrite(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	const size = 1 << 20
	got := make(chan int, 1)
	go func() {
		buf := make([]byte, 64<<10)
		n := 0
		for n < size {
			m, err := far.Read(buf)
			n += m
			if err != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		got <- n
	}()
	at := time.Now()
	w := deadlineWriter{nc: near, wait: time.Second}
	if n, err := w.Write(make([]byte, size)); err != nil || n != size {
		t.Fatalf("wrote %d bytes in %v: %v", n, time.Since(at), err)
	}
	if d := time.Since(at); d < w.wait {
		t.Logf("the write took %v, less than one deadline: the reader was not slow enough to tell", d)
	}
	if n := <-got; n != size {
		t.Fatalf("read %d bytes", n)
	}
}
