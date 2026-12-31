package cluster

import (
	"crypto/tls"
	"log/slog"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

const vip = "192.0.2.10"

// TestStandingOfLostMember: what the other members say decides whether one
// this node has lost still stands, and what it holds.
func TestStandingOfLostMember(t *testing.T) {
	const heartbeat, deadAfter = 100 * time.Millisecond, time.Second
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	hears := func(told time.Time, age time.Duration, held ...string) *Member {
		claim := failover.Claim{Address: vip, Priority: 200, Held: slices.Contains(held, vip)}
		return &Member{Name: "witness", State: "alive", told: told, Hears: map[string]Heard{"holder": {Ms: age.Milliseconds(), Floating: []failover.Claim{claim}}, "n": {}}}
	}
	lost := func(seen, closed time.Time) *Member {
		return &Member{Name: "holder", State: "dead", Seen: seen, lostAt: closed, Floating: []failover.Claim{{Address: vip, Priority: 200, Held: true}}}
	}
	withGone := func(m *Member, at time.Time) *Member { m.gone = at; return m }
	ended := func(m *Member) *Member { m.ended = true; return m } // its host refuses connections
	unsure := func(told time.Time, age time.Duration) *Member {
		return &Member{Name: "witness", State: "alive", told: told, Hears: map[string]Heard{"n": {},
			"holder": {Ms: age.Milliseconds(), Floating: []failover.Claim{{Address: vip, Priority: 200, Held: true}}, Unsure: true}}}
	}
	answered := lost(ago(300*time.Millisecond), ago(300*time.Millisecond))
	answered.answered = true
	for _, tc := range []struct {
		name    string
		holder  *Member
		witness *Member
		heardBy bool
		unsure  bool
		held    bool // as the holder's claim now reads
	}{
		{"link closed, the witness has not lost it", lost(ago(50*time.Millisecond), ago(time.Millisecond)), hears(ago(40*time.Millisecond), 10*time.Millisecond, vip), true, false, true},
		{"links closed, its host not asked yet", lost(ago(50*time.Millisecond), ago(2*time.Millisecond)), &Member{Name: "witness", State: "alive", told: ago(time.Millisecond), Hears: map[string]Heard{"n": {}}}, false, true, true},
		{"links closed, its host takes connections", answered, &Member{Name: "witness", State: "alive", told: ago(time.Millisecond), Hears: map[string]Heard{"n": {}}}, false, true, true},
		{"links closed, the witness does not know either", lost(ago(50*time.Millisecond), ago(time.Millisecond)), unsure(ago(time.Millisecond), 40*time.Millisecond), true, false, true},
		{"lost to this node long ago, the witness has just lost it and does not know", lost(ago(5*time.Second), time.Time{}), unsure(ago(time.Millisecond), 40*time.Millisecond), true, false, true},
		{"the same, dead_after since the witness heard it", lost(ago(5*time.Second), time.Time{}), unsure(ago(100*time.Millisecond), 900*time.Millisecond), false, false, true},
		{"its host refuses connections, the witness does not know yet", ended(lost(ago(50*time.Millisecond), ago(2*time.Millisecond))), unsure(ago(time.Millisecond), 40*time.Millisecond), false, false, true},
		{"links closed, its host refuses connections", ended(lost(ago(50*time.Millisecond), ago(2*time.Millisecond))), &Member{Name: "witness", State: "alive", told: ago(time.Millisecond), Hears: map[string]Heard{"n": {}}}, false, false, true},
		{"a witness that has not spoken since, a moment after the loss", ended(withGone(lost(ago(50*time.Millisecond), ago(40*time.Millisecond)), ago(40*time.Millisecond))), hears(ago(60*time.Millisecond), 10*time.Millisecond, vip), true, false, true},
		{"a witness that has not spoken since, two heartbeats later", ended(withGone(lost(ago(250*time.Millisecond), ago(200*time.Millisecond)), ago(200*time.Millisecond))), hears(ago(260*time.Millisecond), 10*time.Millisecond, vip), false, false, true},
		{"the same, but its host has not said that it has stopped", withGone(lost(ago(250*time.Millisecond), ago(200*time.Millisecond)), ago(200*time.Millisecond)), hears(ago(260*time.Millisecond), 10*time.Millisecond, vip), true, false, true},
		{"a witness that knows less than this node", lost(ago(20*time.Millisecond), ago(time.Millisecond)), hears(ago(90*time.Millisecond), 0), true, false, true},
		{"never heard by this node, which has just started", &Member{Name: "holder", State: "dead"}, hears(ago(60*time.Millisecond), 30*time.Millisecond, vip), true, false, true},
		{"link closed, the witness says it gave the address up", lost(ago(50*time.Millisecond), ago(20*time.Millisecond)), hears(ago(5*time.Millisecond), 0), true, false, false},
		{"broken path, the witness goes on hearing it", lost(ago(5*time.Second), time.Time{}), hears(ago(60*time.Millisecond), 30*time.Millisecond, vip), true, false, true},
		{"host vanished, the witness heard it a heartbeat later", lost(ago(1010*time.Millisecond), time.Time{}), hears(ago(20*time.Millisecond), 890*time.Millisecond, vip), true, false, true},
		{"host vanished, the witness heard it at the same time", lost(ago(1010*time.Millisecond), time.Time{}), hears(ago(20*time.Millisecond), 985*time.Millisecond, vip), false, false, true},
		{"the witness is dead as well", lost(ago(1010*time.Millisecond), time.Time{}), &Member{Name: "witness", State: "dead", Hears: map[string]Heard{"holder": {}}}, false, false, true},
		{"no witness, link just closed", lost(ago(50*time.Millisecond), ago(time.Millisecond)), nil, false, true, true},
		{"no witness, a heartbeat after the close", lost(ago(200*time.Millisecond), ago(150*time.Millisecond)), nil, false, true, true},
		{"no witness, dead_after since it was heard", lost(ago(1001*time.Millisecond), ago(950*time.Millisecond)), nil, false, false, true},
		{"this node was paused, and finds the link closed", lost(ago(5*time.Second), ago(time.Millisecond)), nil, false, true, true},
		{"no witness, it takes connections", answered, nil, false, true, true},
		{"no witness, its host refuses connections", ended(lost(ago(50*time.Millisecond), ago(time.Millisecond))), nil, false, false, true},
		{"a witness of an earlier version, link just closed", lost(ago(50*time.Millisecond), ago(time.Millisecond)), &Member{Name: "witness", State: "alive"}, false, true, true},
	} {
		c := &Cluster{opt: Options{Heartbeat: heartbeat, DeadAfter: deadAfter}, self: Member{Name: "n"}, members: map[string]*Member{"holder": tc.holder}}
		if tc.witness != nil {
			c.members["witness"] = tc.witness
		}
		var got Member
		for _, m := range c.Members() {
			if m.Name == "holder" {
				got = m
			}
		}
		if (len(got.HeardBy) > 0) != tc.heardBy || got.Unsure != tc.unsure || got.Floating[0].Held != tc.held {
			t.Errorf("%s: heard by %v, unsure %v, held %v", tc.name, got.HeardBy, got.Unsure, got.Floating[0].Held)
		}
		if len(tc.holder.Floating) > 0 && !tc.holder.Floating[0].Held {
			t.Errorf("%s: the member's own record was changed", tc.name)
		}
	}
}

// TestLossSettledByProbe: with nobody else to ask, a member whose host
// refuses connections has stopped, and that is told within moments. One
// that takes them may link up again: it is given dead_after.
func TestLossSettledByProbe(t *testing.T) {
	for _, stopped := range []bool{true, false} {
		t.Run(map[bool]string{true: "its process ended", false: "it takes connections"}[stopped], func(t *testing.T) {
			// The link goroutine reads OnChange without a lock. Install it
			// before Start, then count only changes after the greeting.
			var changes atomic.Int32
			n, a, seen := nodeAndHandPeerWithChange(t, 1500*time.Millisecond, func() { changes.Add(1) })
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					c.Close() // no greeting: it does not link up
				}
			}()
			a.addr = ln.Addr().String()
			first := a.dial(t)
			a.greet(t, first)
			eventually(t, "the link", func() bool { return n.Alive("a") && n.hasLink("a") && len(seen.all()) > 0 && changes.Load() > 0 })
			before := changes.Load()
			if stopped {
				ln.Close()
			}
			at := time.Now()
			first.Close()
			eventually(t, "the loss", func() bool { return !n.Alive("a") })
			unsure := func() bool {
				for _, m := range n.Members() {
					if m.Name == "a" {
						return m.Unsure
					}
				}
				return false
			}
			eventually(t, "the loss settled", func() bool { return !n.Alive("a") && !unsure() })
			took := time.Since(at)
			if stopped && took > time.Second || !stopped && took < 1400*time.Millisecond {
				t.Errorf("settled after %v", took)
			}
			eventually(t, "a new election called for", func() bool { return changes.Load()-before >= 2 })
		})
	}
}

// TestBrokenPathBetweenTwo: the path between two of three nodes breaks. Each
// of the two loses the other, and learns from the third that it is still
// there.
func TestBrokenPathBetweenTwo(t *testing.T) {
	base := t.TempDir()
	dir := func(name string) string { return base + "/" + name }
	if err := Init(dir("a"), "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(dir("a"), "a", "x"))
	join(t, a, dir("b"), "b")
	join(t, a, dir("c"), "c")
	b, _ := start(t, opts(dir("b"), "b", "x", a.Addr()))
	c, _ := start(t, opts(dir("c"), "c", "x", a.Addr()))
	a.SetFloating([]failover.Claim{{Address: vip, Priority: 200, Held: true}})
	all := []*Cluster{a, b, c}
	eventually(t, "the mesh", func() bool {
		for _, n := range all {
			for _, o := range all {
				if !n.Alive(o.Name()) {
					return false
				}
			}
		}
		return true
	})
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // nothing gets through between a and b
		defer close(done)
		for {
			for _, pair := range [][2]*Cluster{{a, b}, {b, a}} {
				pair[0].mu.RLock()
				l := pair[0].links[pair[1].Name()]
				pair[0].mu.RUnlock()
				if l != nil {
					l.close("cut")
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	seenBy := func(n *Cluster, name string) Member {
		for _, m := range n.Members() {
			if m.Name == name {
				return m
			}
		}
		return Member{}
	}
	eventually(t, "both sides of the break know the other is there", func() bool {
		atB, atA := seenBy(b, "a"), seenBy(a, "b")
		return atB.State == "dead" && slices.Equal(atB.HeardBy, []string{"c"}) && atA.State == "dead" && slices.Equal(atA.HeardBy, []string{"c"})
	})
	wrong := 0
	for end := time.Now().Add(1200 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if m := seenBy(b, "a"); m.State == "dead" && (len(m.HeardBy) == 0 || !m.Floating[0].Held) {
			wrong++
		}
	}
	if wrong > 0 {
		t.Errorf("b took the holder for gone %d times while c heard it", wrong)
	}
	// It stops for good: c says so.
	close(stop)
	<-done
	a.Stop()
	eventually(t, "the holder gone", func() bool {
		m := seenBy(b, "a")
		return m.State != "alive" && len(m.HeardBy) == 0 && !m.Unsure
	})
	if got := strings.Join(seenBy(c, "a").HeardBy, ","); got != "" {
		t.Errorf("c hears of it from %s", got)
	}
}

// TestOwnPauseIsNotTheOthersLoss: a node that could not run for longer than
// dead_after (its virtual machine was paused, its host overloaded) finds the
// others' heartbeats waiting for it. It must read them before it judges
// anybody: a standby that took itself for the only survivor would take the
// floating address from a holder that never stopped. The other node may have
// closed the link meanwhile, as this one said nothing; that is no reason
// either (standingLocked).
func TestOwnPauseIsNotTheOthersLoss(t *testing.T) {
	base := t.TempDir()
	da, db := base+"/a", base+"/b"
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	join(t, a, db, "b")
	b, _ := start(t, opts(db, "b", "x", a.Addr()))
	eventually(t, "the link", func() bool { return a.Alive("b") && b.Alive("a") })
	gone := func() bool {
		for _, m := range b.Members() {
			if m.Name == "a" {
				return m.State != "alive" && len(m.HeardBy) == 0 && !m.Unsure
			}
		}
		return true
	}
	for round := range 8 {
		b.mu.Lock() // whatever b does with its peers waits for this
		time.Sleep(b.opt.DeadAfter + 150*time.Millisecond)
		b.mu.Unlock()
		for end := time.Now().Add(200 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if gone() {
				t.Fatalf("after pause %d of its own the node took the other for gone", round+1)
			}
		}
		eventually(t, "the link back", func() bool { return a.Alive("b") && b.Alive("a") })
	}
	// A peer that stops during such a pause is still noticed.
	b.mu.Lock()
	stopped := make(chan struct{})
	go func() { a.Stop(); close(stopped) }()
	time.Sleep(b.opt.DeadAfter + 150*time.Millisecond)
	b.mu.Unlock()
	eventually(t, "the loss", gone)
	<-stopped
}

// TestPauseSparesOnce: after a pause of its own a node gives the others
// dead_after to be heard, and no more. It does not claim to have heard them.
func TestPauseSparesOnce(t *testing.T) {
	const deadAfter = 200 * time.Millisecond
	c := &Cluster{opt: Options{Heartbeat: 20 * time.Millisecond, DeadAfter: deadAfter}, self: Member{Name: "n"}, log: slog.New(slog.DiscardHandler),
		members: map[string]*Member{"a": {Name: "a", State: "alive", Seen: time.Now().Add(-time.Second)}}}
	c.checkDead(time.Now(), time.Now().Add(-time.Second))
	if !c.Alive("a") {
		t.Fatal("the other node was judged by this one's pause")
	}
	if h := c.selfNow().Hears["a"]; h.Ms < 900 {
		t.Errorf("says it heard the other %d ms ago, want about a second", h.Ms)
	}
	c.checkDead(time.Now(), time.Now())
	if !c.Alive("a") {
		t.Fatal("no time to be heard")
	}
	time.Sleep(deadAfter + 20*time.Millisecond)
	c.checkDead(time.Now(), time.Now())
	if c.Alive("a") {
		t.Fatal("a node that stays silent was never taken for dead")
	}
}

// TestLeaseNeedsAnswers: a member counts while it answers this node's
// heartbeats, not merely while it is heard. The answers are timed from when
// the heartbeat went out, which the member's own clock for this node cannot
// precede.
func TestLeaseNeedsAnswers(t *testing.T) {
	n, a, _ := nodeAndHandPeer(t, 600*time.Millisecond)
	nc := a.dial(t)
	if err := writeFrame(nc, &Frame{T: "hello", Member: &Member{Name: "a"}}); err != nil {
		t.Fatal(err)
	}
	var answer atomic.Bool
	answer.Store(true)
	stop := make(chan struct{})
	defer close(stop)
	var wmu sync.Mutex
	send := func(f *Frame) {
		wmu.Lock()
		defer wmu.Unlock()
		_ = writeFrame(nc, f)
	}
	go func() {
		for {
			f, err := readFrame(nc)
			if err != nil {
				return
			}
			if f.T == "ping" && answer.Load() {
				send(&Frame{T: "pong", Sent: f.Sent})
			}
		}
	}()
	go func() { // its own heartbeats never stop
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				send(&Frame{T: "ping", Member: &Member{Name: "a", Hears: map[string]Heard{"n": {}}}, Sent: 1})
			}
		}
	}()
	quiet := func() bool {
		for _, m := range n.Members() {
			if m.Name == "a" {
				return m.State != "alive" || m.Quiet
			}
		}
		return true
	}
	eventually(t, "the link", func() bool { return n.hasLink("a") })
	for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if quiet() {
			t.Fatal("a member that answers does not count")
		}
	}
	at := time.Now()
	answer.Store(false)
	eventually(t, "the lease to run out", quiet)
	if !n.Alive("a") {
		t.Error("a member still heard was taken for dead")
	}
	if d := time.Since(at); d > 600*time.Millisecond {
		t.Errorf("counted for %v after its last answer, dead_after is 600ms", d)
	}
	answer.Store(true)
	eventually(t, "the lease renewed", func() bool { return !quiet() })
}

// A busy application may still be processing the loss when the host can
// already tell us whether its process has stopped. No dial loop runs here:
// only the probe can connect to the listener.
func TestLossProbeDuringMemberCallback(t *testing.T) {
	for _, greeting := range []bool{false, true} {
		t.Run(map[bool]string{false: "link closed", true: "replacement failed"}[greeting], func(t *testing.T) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			peer := &Member{Name: "a", State: "alive", Seen: time.Now(), Addr: ln.Addr().String()}
			l := &link{name: peer.Name}
			c := &Cluster{opt: Options{Heartbeat: time.Second, DeadAfter: 30 * time.Second}, log: slog.New(slog.DiscardHandler),
				members: map[string]*Member{peer.Name: peer}, links: map[string]*link{peer.Name: l}, stop: make(chan struct{})}
			defer close(c.stop)
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			c.OnMember = func(m Member, prev string) {
				if prev == "alive" && m.State == "dead" {
					close(entered)
					<-release
				}
			}
			go func() {
				defer close(done)
				if greeting {
					c.greet(l.name)
				}
				c.dropLink(l, "test")
				if greeting {
					c.greeted(l.name)
				}
			}()
			defer func() { close(release); <-done }()
			select {
			case <-entered:
			case <-done:
				t.Fatal("lost link never reported")
			}
			if err := ln.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			conn, err := ln.Accept()
			if err != nil {
				t.Fatalf("probe waited for the member callback: %v", err)
			}
			defer conn.Close()
			eventually(t, "the host to answer while the callback waits", func() bool {
				c.mu.RLock()
				defer c.mu.RUnlock()
				return peer.answered && c.openLocked(peer, time.Now())
			})
		})
	}
}

// TestLossOfEndingProcess: the member's process is ending. Its links have
// closed, and its listener still takes the probe. The connection then breaks,
// the listener goes, and the loss is settled at once.
func TestLossOfEndingProcess(t *testing.T) {
	n, a, _ := nodeAndHandPeer(t, 10*time.Second)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	taken := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			ln.Close()
			taken <- c
		}
	}()
	a.addr = ln.Addr().String()
	link := a.dial(t)
	a.greet(t, link)
	eventually(t, "the link", func() bool { return n.hasLink("a") })
	link.Close()
	var probe net.Conn
	select {
	case probe = <-taken:
	case <-time.After(5 * time.Second):
		t.Fatal("its host was not asked")
	}
	unsure := func() bool {
		for _, m := range n.Members() {
			if m.Name == "a" {
				return m.Unsure
			}
		}
		return false
	}
	if !unsure() {
		t.Error("taken for gone while its host takes connections")
	}
	at := time.Now()
	probe.Close()
	eventually(t, "the loss settled", func() bool { return !unsure() })
	if d := time.Since(at); d > time.Second {
		t.Errorf("settled %v after its process had ended", d)
	}
}

// TestHeartbeatsPassReplicatedData: a node that holds an address counts the
// answers to its heartbeats. They must not wait behind a burst of data.
func TestHeartbeatsPassReplicatedData(t *testing.T) {
	l := &link{out: make(chan *Frame, 8), urgent: make(chan *Frame, 8), quit: make(chan struct{})}
	for range 3 {
		l.send(&Frame{T: "items"})
	}
	l.send(&Frame{T: "ping"})
	l.send(&Frame{T: "pong"})
	var got []string
	for range 5 {
		f, soon := l.next()
		if soon != (f.T == "ping" || f.T == "pong") {
			t.Errorf("%s sent on at once: %v", f.T, soon)
		}
		got = append(got, f.T)
	}
	if want := []string{"ping", "pong", "items", "items", "items"}; !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
	close(l.quit)
	if f, _ := l.next(); f != nil {
		t.Error("a frame of a closed link")
	}
}

// TestWhenAMemberWasLost: a member whose connection closed had stopped then. One
// that fell silent had stopped long before that was noticed, and one that said
// goodbye when it did.
func TestWhenAMemberWasLost(t *testing.T) {
	now := time.Now()
	c := &Cluster{opt: Options{Node: "me", Heartbeat: time.Second, DeadAfter: 5 * time.Second}, members: map[string]*Member{
		"closed": {Name: "closed", State: "dead", Seen: now.Add(-900 * time.Millisecond), gone: now.Add(-100 * time.Millisecond), lostAt: now.Add(-100 * time.Millisecond), ended: true},
		"silent": {Name: "silent", State: "dead", Seen: now.Add(-6 * time.Second), gone: now.Add(-time.Second)},
		"left":   {Name: "left", State: "left", Seen: now.Add(-3 * time.Second)},
		"alive":  {Name: "alive", State: "alive", Seen: now, Confirmed: now},
	}}
	want := map[string]time.Duration{"closed": 100 * time.Millisecond, "silent": 3500 * time.Millisecond, "left": 3 * time.Second}
	for _, m := range c.Members() {
		ago, lost := want[m.Name]
		if m.Lost.IsZero() == lost || lost && !m.Lost.Equal(now.Add(-ago)) {
			t.Errorf("%s: lost %v ago, want %v", m.Name, now.Sub(m.Lost), ago)
		}
	}
}

// TestFlushWaitsForTheWriter: Flush returns when what has been published is
// written to every link that wants it, and not before. A link that is stuck, has
// closed, or wants something else holds nobody up for long.
func TestFlushWaitsForTheWriter(t *testing.T) {
	c := &Cluster{opt: Options{Node: "a"}, log: slog.New(slog.DiscardHandler), members: map[string]*Member{}, links: map[string]*link{}}
	peer := func(name string, wants ...string) (*link, net.Conn) {
		here, there := net.Pipe()
		t.Cleanup(func() { here.Close(); there.Close() })
		l := &link{c: c, name: name, nc: here, out: make(chan *Frame, 8), urgent: make(chan *Frame, 8), quit: make(chan struct{})}
		c.links[name], c.members[name] = l, &Member{Name: name, State: "alive", Wants: wants}
		return l, there
	}
	fast, atFast := peer("b", "phones")
	other, _ := peer("c", "reg") // nobody reads there
	go fast.writer()
	go other.writer()
	got := make(chan *Frame, 4)
	read := make(chan struct{})
	go func() {
		<-read
		for {
			f, err := readFrame(atFast)
			if err != nil {
				return
			}
			got <- f
		}
	}()
	flush := func(wait time.Duration) time.Duration {
		start := time.Now()
		c.enqueue(Item{NS: "phones", Key: "x", Rev: 1, Node: "a"})
		c.Flush("phones", wait)
		return time.Since(start)
	}
	if took := flush(50 * time.Millisecond); took < 50*time.Millisecond || took > 5*time.Second {
		t.Errorf("a link that was not read held it up for %v, want 50ms", took)
	}
	close(read)
	if took := flush(5 * time.Second); took > 4*time.Second {
		t.Errorf("took %v with a link that is read", took)
	}
	for range 2 {
		select {
		case f := <-got:
			if f.T != "items" || len(f.Items) != 1 {
				t.Errorf("read %+v", f)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("not written")
		}
	}
	close(fast.quit)
	if took := flush(5 * time.Second); took > 4*time.Second {
		t.Errorf("took %v with a link that has closed", took)
	}
}

// TestHeartbeatsWithinTheLease: with the shortest dead_after allowed, heartbeats
// go out often enough for one lost or slow answer.
func TestHeartbeatsWithinTheLease(t *testing.T) {
	for _, tc := range []struct{ heartbeat, dead, want time.Duration }{
		{time.Second, 5 * time.Second, time.Second},
		{200 * time.Millisecond, 400 * time.Millisecond, 100 * time.Millisecond},
	} {
		c := &Cluster{opt: Options{Heartbeat: tc.heartbeat, DeadAfter: tc.dead}}
		if got := c.pingEvery(); got != tc.want {
			t.Errorf("heartbeat %v, dead_after %v: one every %v, want %v", tc.heartbeat, tc.dead, got, tc.want)
		}
	}
}

// TestClaimsLapse: a node's claims on floating addresses stand for as long
// as its elections say. Once they have stopped, or while the process is
// frozen, it claims nothing: neither in its heartbeats nor in the greeting of
// a new connection, which could be the first thing a node says when it wakes.
// The claims are back at once when the elections go on.
func TestClaimsLapse(t *testing.T) {
	base := t.TempDir()
	da, db := base+"/a", base+"/b"
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	join(t, a, db, "b")
	held := []failover.Claim{{Address: vip, Priority: 200, Held: true}}
	a.SetFloating(held)
	b, _ := start(t, opts(db, "b", "x", a.Addr()))
	claims := func() []failover.Claim {
		m, _ := b.Member("a")
		return m.Floating
	}
	eventually(t, "the claim", func() bool { return b.Alive("a") && slices.Equal(claims(), held) })
	a.FloatingUntil(time.Now().Add(time.Hour))
	if got := a.selfNow().Floating; !slices.Equal(got, held) {
		t.Fatalf("claims %v within the time", got)
	}
	a.FloatingUntil(time.Now().Add(-time.Millisecond))
	if got := a.selfNow().Floating; len(got) != 0 {
		t.Fatalf("claims %v after it", got)
	}
	eventually(t, "nothing claimed", func() bool { return b.Alive("a") && len(claims()) == 0 })
	a.FloatingUntil(time.Now().Add(time.Hour))
	eventually(t, "the claim again", func() bool { return slices.Equal(claims(), held) })
}

// TestStopWhileDialling: a node that is told to stop while it dials a host that
// does not answer does not wait for the dial's timeout.
func TestStopWhileDialling(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // takes connections, and says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialled := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			dialled <- c
		}
	}()
	dir := t.TempDir()
	if err := Init(dir, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(dir, "a", "x", ln.Addr().String()))
	select {
	case c := <-dialled:
		defer c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the peer was not dialled")
	}
	at := time.Now()
	a.Stop()
	if d := time.Since(at); d > 2*time.Second {
		t.Errorf("stopped after %v", d)
	}
}

// TestMet: a node that has joined knows nobody until it has been linked to
// another one, whatever it has in its configuration. It has met the others for
// good then. The node that began the cluster needs none.
func TestMet(t *testing.T) {
	root := t.TempDir()
	da, db := filepath.Join(root, "a"), filepath.Join(root, "b")
	if err := Init(da, "uk", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "a", "x"))
	if !a.Met() {
		t.Error("the node that began the cluster waits for others")
	}
	join(t, a, db, "b")
	addr := a.Addr()
	alone := opts(db, "b", "x", "127.0.0.1:1") // nobody is there
	in, err := ReadInfo(db)
	if err != nil || len(in.Peers) == 0 {
		t.Fatalf("%+v, %v", in, err)
	}
	a.Stop()
	for range 2 { // a second start changes nothing
		b, err := New(alone)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
		if b.Met() {
			t.Error("a node that has reached nobody says that it knows its cluster")
		}
		b.Stop()
	}
	again := opts(da, "a", "x")
	again.Listen = addr
	start(t, again)
	b, err := New(opts(db, "b", "x", addr))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the first link", b.Met)
	b.Stop()
	if b, err = New(alone); err != nil || !b.Met() {
		t.Errorf("forgotten at the next start (%v)", err)
	}
}

// TestWordPassedOn: two nodes that cannot hear each other go by what a third one
// says. It says so at once when one of them has taken an address, or is heard
// again after a long silence, and not at every heartbeat.
func TestWordPassedOn(t *testing.T) {
	const heartbeat, deadAfter = time.Second, 5 * time.Second
	c := &Cluster{opt: Options{Heartbeat: heartbeat, DeadAfter: deadAfter}, self: Member{Name: "third"}, st: newStore(), log: slog.New(slog.DiscardHandler),
		beat: make(chan struct{}, 1), members: map[string]*Member{"p": {Name: "p", State: "alive", Seen: time.Now()}}}
	l := &link{c: c, name: "p"}
	c.links = map[string]*link{"p": l, "q": {c: c, name: "q"}}
	hurried := func() bool {
		select {
		case <-c.beat:
			return true
		default:
			return false
		}
	}
	ping := func(claims ...failover.Claim) *Frame {
		return &Frame{T: "ping", Member: &Member{Name: "p", Floating: claims}}
	}
	held := failover.Claim{Address: vip, Priority: 100, Held: true}
	for _, tc := range []struct {
		name   string
		silent time.Duration
		f      *Frame
		want   bool
	}{
		{"a heartbeat like the last", heartbeat, ping(), false},
		{"it has taken the address", heartbeat, ping(held), true},
		{"it still has it", heartbeat, ping(held), false},
		{"one heartbeat was lost", 2 * heartbeat, ping(held), false},
		{"heard again after a long silence", 4 * heartbeat, ping(held), true},
		{"the same, and first an answer", 4 * heartbeat, &Frame{T: "pong"}, true},
		{"it has given it up", heartbeat, ping(), true},
	} {
		c.members["p"].Seen = time.Now().Add(-tc.silent)
		c.received(l, tc.f)
		if got := hurried(); got != tc.want {
			t.Errorf("%s: said at once %v, want %v", tc.name, got, tc.want)
		}
	}
	// With nobody else there is nobody to tell.
	delete(c.links, "q")
	c.received(l, ping(held))
	if hurried() {
		t.Error("in a cluster of two the node itself is told")
	}
}

// TestAnswersBringTheWord: a holder counts on the answers of a third node, and
// the node that would take over goes by what that one says of the holder. Both
// come with its answers to heartbeats. Its own heartbeats can be held up.
func TestAnswersBringTheWord(t *testing.T) {
	held := failover.Claim{Address: vip, Priority: 200, Held: true}
	third := &Cluster{opt: Options{Heartbeat: time.Second, DeadAfter: 5 * time.Second}, self: Member{Name: "third"}, st: newStore(), epoch: time.Now().Add(-time.Hour), log: slog.New(slog.DiscardHandler),
		beat: make(chan struct{}, 1), members: map[string]*Member{"holder": {Name: "holder", State: "alive", Seen: time.Now(), Floating: []failover.Claim{held}}, "next": {Name: "next", State: "alive", Seen: time.Now()}}}
	third.SetStats(func() map[string]int64 { select {} }) // what its heartbeats hang in
	l := &link{c: third, name: "next", urgent: make(chan *Frame, 4), out: make(chan *Frame, 4), quit: make(chan struct{})}
	third.links = map[string]*link{"next": l}
	third.dispatch(l, &Frame{T: "ping", Sent: 7, Member: &Member{Name: "next"}})
	pong := <-l.urgent
	if pong.T != "pong" || pong.Sent != 7 || pong.Member == nil || len(pong.Member.Hears["holder"].Floating) != 1 {
		t.Fatalf("answer %+v, %+v", pong, pong.Member)
	}

	next := &Cluster{opt: third.opt, self: Member{Name: "next"}, st: newStore(), log: third.log, beat: make(chan struct{}, 1),
		members: map[string]*Member{"holder": {Name: "holder", State: "dead", Seen: time.Now().Add(-time.Minute)},
			"third": {Name: "third", Site: "x", State: "alive", Seen: time.Now().Add(-4 * time.Second), told: time.Now().Add(-time.Minute)}}}
	back := &link{c: next, name: "third", urgent: make(chan *Frame, 4), out: make(chan *Frame, 4), quit: make(chan struct{})}
	next.links = map[string]*link{"third": back}
	stands := func() (heard, holds bool) {
		for _, m := range next.Members() {
			if m.Name == "holder" {
				return len(m.HeardBy) > 0, len(m.Floating) > 0 && m.Floating[0].Held
			}
		}
		return false, false
	}
	if heard, _ := stands(); heard {
		t.Fatal("an old word counts")
	}
	next.dispatch(back, pong)
	if heard, holds := stands(); !heard || !holds || next.members["third"].Site != "x" {
		t.Errorf("after the answer: heard %v, holds %v, %+v", heard, holds, next.members["third"])
	}
	// One that was written earlier and comes later does not undo it.
	older := *pong.Member
	older.Said, older.Hears = older.Said-1, map[string]Heard{}
	next.dispatch(back, &Frame{T: "ping", Member: &older})
	if heard, _ := stands(); !heard {
		t.Error("an earlier word counts more than a later one")
	}
	// A node of an earlier version answers without one.
	next.dispatch(back, &Frame{T: "pong", Sent: 1})
	if heard, _ := stands(); !heard {
		t.Error("an answer without a word has undone the last one")
	}
}

// TestManyLossesOfALink: a firewall resets the connection between two healthy
// nodes again and again. As soon as it stops they are linked: what each loss has
// started does not use up what the other one takes from this one's address.
func TestManyLossesOfALink(t *testing.T) {
	root := t.TempDir()
	da, db := filepath.Join(root, "a"), filepath.Join(root, "b")
	if err := Init(da, "uk", "a"); err != nil {
		t.Fatal(err)
	}
	slow := func(o Options) Options { o.Heartbeat, o.DeadAfter = time.Second, 5*time.Second; return o }
	a, _ := start(t, slow(opts(da, "a", "x")))
	join(t, a, db, "b")
	b, _ := start(t, slow(opts(db, "b", "x", a.Addr())))
	linked := func() bool { return a.Alive("b") && b.Alive("a") && a.hasLink("b") && b.hasLink("a") }
	eventually(t, "the link", linked)
	var longest time.Duration
	for range 2 * maxUnverifiedFrom {
		a.mu.RLock()
		nc := a.links["b"].nc.(*tls.Conn).NetConn().(*net.TCPConn)
		a.mu.RUnlock()
		_ = nc.SetLinger(0)
		nc.Close()
		at := time.Now()
		eventually(t, "the loss", func() bool { return !linked() || time.Since(at) > 100*time.Millisecond })
		eventually(t, "the next link", linked)
		longest = max(longest, time.Since(at))
	}
	if longest > 2*time.Second {
		t.Errorf("the nodes were apart for %v after a loss", longest)
	}
}

// TestStopSaysSoFirst: a node that stops has given its addresses up, and says so
// before its goodbye. The others act on a heartbeat at once, and on the goodbye
// when they have applied all that came before it.
func TestStopSaysSoFirst(t *testing.T) {
	c := &Cluster{opt: Options{Dir: t.TempDir(), Heartbeat: time.Second, DeadAfter: time.Second}, st: newStore(), log: slog.New(slog.DiscardHandler),
		self:     Member{Name: "a", Floating: []failover.Claim{{Address: vip, Priority: 200, Waiting: true}}},
		handlers: map[string]func(Item){}, members: map[string]*Member{"p": {Name: "p", State: "alive", Seen: time.Now()}},
		stop: make(chan struct{}), beat: make(chan struct{}, 1), kick: make(chan struct{}, 1), met: true}
	_, _, sent := addPipeLink(t, c, 4)
	if _, err := c.Put("svc", "last", 1, time.Time{}); err != nil {
		t.Fatal(err)
	}
	c.Stop()
	sent.mu.Lock()
	defer sent.mu.Unlock()
	var order []string
	for _, f := range sent.frames {
		order = append(order, f.T)
	}
	if !slices.Equal(order, []string{"ping", "items", "bye"}) {
		t.Fatalf("sent %q", order)
	}
	if m := sent.frames[0].Member; m == nil || len(m.Floating) != 1 || !m.Floating[0].Waiting {
		t.Errorf("the last heartbeat says %+v", m)
	}
}
