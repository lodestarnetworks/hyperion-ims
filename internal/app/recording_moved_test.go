package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
)

// recordingPair is two nodes of a cluster that stand by for each other on two
// floating addresses, with a side of their relays on each. The first one holds
// both, and records calls. An address goes to the other node when the interface
// of its holder can carry nothing any more.
type recordingPair struct {
	nodes [2]*App
	dead  [2]sync.Map // the addresses whose interface at a node is dead
}

var pairAddrs = [2]netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.3")}

func newRecordingPair(t *testing.T, port int, rec config.Recording, tweaks ...func(node int, c *config.Config)) *recordingPair {
	t.Helper()
	saved := floatActions
	t.Cleanup(func() { floatActions = saved; failover.SetFloating(nil) })
	none := func(failover.Address) error { return nil }
	floatActions.acquire, floatActions.release, floatActions.refresh, floatActions.renew = none, none, none, none
	floatActions.present = func(failover.Address) (bool, error) { return false, nil }
	floatActions.watch = func(stop <-chan struct{}, _ func(netip.Addr)) error { <-stop; return nil }
	hss := &fakeHSS{}
	hss.start(t)
	m := &recordingPair{}
	t.Cleanup(func() {
		// The nodes have stopped, and the sockets of their relays would be in
		// the way of the next test's.
		for _, a := range m.nodes {
			if a == nil {
				continue
			}
			for _, s := range a.relay.Load().Sessions() {
				_, _ = a.relay.Load().Delete(context.Background(), s.Key)
			}
		}
	})
	for i := range m.nodes {
		floatActions.usable = func(a failover.Address) bool { _, dead := m.dead[i].Load(a.Prefix.Addr()); return !dead }
		m.nodes[i] = clusterNode(t, hss, fmt.Sprintf("rec-%d", i+1), "leeds", "core", port+10*i, m.nodes[0], func(c *config.Config) {
			// Both nodes are on this host: each has the relay on addresses of its own.
			b := &c.Media.Builtin
			b.Address, b.PortMin, b.PortMax = m.at(i, 0).String(), 36700, 36799
			b.Interfaces = []config.MediaInterface{{Name: "external", Address: m.at(i, 1).String(), PortMin: 36800, PortMax: 36899}}
			c.Media.Recording = rec
			c.Media.Recording.Enabled, c.Media.Recording.Rate = true, 8000
			for _, ip := range pairAddrs {
				c.Cluster.Floating = append(c.Cluster.Floating, config.FloatingAddress{Address: ip.String() + "/8", Interface: "lo", Priority: 200 - 100*i})
			}
			for _, f := range tweaks {
				f(i, c)
			}
		})
	}
	eventuallyApp(t, "the first node with the addresses", func() bool { return m.holds(0, pairAddrs[:]...) })
	return m
}

// at is where a node's relay has the side of a floating address.
func (m *recordingPair) at(node, side int) netip.Addr {
	return netip.AddrFrom4([4]byte{127, 0, 0, byte(1 + node + 2*side)})
}

func (m *recordingPair) holds(node int, addrs ...netip.Addr) bool {
	for _, ip := range addrs {
		if !m.nodes[node].float.holds(ip) {
			return false
		}
	}
	return true
}

// move has addresses go from a node to the other one.
func (m *recordingPair) move(t *testing.T, from int, addrs ...netip.Addr) {
	t.Helper()
	to := m.nodes[1-from].float
	for _, ip := range addrs {
		m.dead[1-from].Delete(ip)
		to.mu.Lock()
		if _, out := to.withdrawn[ip]; out {
			to.withdrawn[ip] = time.Time{} // it has waited long enough to claim it again
		}
		to.mu.Unlock()
		m.dead[from].Store(ip, true)
	}
	to.poke()
	eventuallyApp(t, "the addresses at the other node", func() bool { return m.holds(1-from, addrs...) && !m.nodes[from].float.holds(addrs[0]) })
}

// recordings are the files in a node's directory: those that can be played, and
// those that go on.
func (m *recordingPair) recordings(node int) (ready, going []string) {
	for _, name := range recordingsIn(m.nodes[node].Env.Cfg().RecordingDir()) {
		if strings.HasSuffix(name, ".wav") {
			ready = append(ready, name)
		} else {
			going = append(going, name)
		}
	}
	return ready, going
}

// recordedLeg is a leg of a call, with its audio through a session of the relay.
type recordedLeg struct {
	key   string
	side  int             // of which floating address
	ends  [2]*net.UDPConn // the caller and the callee
	ports [2]uint16       // where the relay takes what each of them sends
	seq   uint16
}

// leg sets a leg up at the first node, as the function does whose leg it is.
func (m *recordingPair) leg(t *testing.T, key string, side int, o core.MediaOptions) *recordedLeg {
	t.Helper()
	a := m.nodes[0]
	fn, rest, _ := strings.Cut(key, "|")
	id, leg, _ := strings.Cut(rest, "|")
	if side == 1 {
		o.CallerIface, o.CalleeIface = "external", "external"
	}
	a.Calls.Start(&calls.Call{Key: key, CallID: id, Function: fn, Leg: leg})
	ml := a.Env.AnchorLeg("builtin", key, id, "from", o)
	if ml == nil {
		t.Fatal("no session for " + key)
	}
	l := &recordedLeg{key: key, side: side}
	for i, kind := range []int{core.SDPOffer, core.SDPAnswer} {
		l.ends[i] = rtpSocket(t)
		body, err := ml.PassFrom(t.Context(), kind, i == 0, []string{"from", "to"}[i], pcmaSDPAt("127.0.0.1", portOf(l.ends[i]), "sendrecv"), netip.Addr{})
		if err != nil {
			t.Fatal(err)
		}
		l.ports[1-i] = sdpTarget(t, body).Port()
	}
	a.Calls.Answer(key, "to")
	return l
}

// talk has both parties of a leg talk for n packets of 20 ms, through a node.
func (m *recordingPair) talk(t *testing.T, node int, l *recordedLeg, n int) {
	t.Helper()
	for range n {
		l.seq++
		for i, c := range l.ends {
			pkt := rtpPCMA(uint32(7+i), l.seq, bytes.Repeat([]byte{0x12}, 160))
			if _, err := c.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(m.at(node, l.side), l.ports[i])); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Millisecond)
	}
}

// copied waits for the other node's copies of legs.
func (m *recordingPair) copied(t *testing.T, legs ...*recordedLeg) {
	t.Helper()
	eventuallyApp(t, "copies at the other node", func() bool {
		_, standby := m.nodes[1].relay.Load().RelayCounts()
		return standby == len(legs)
	})
}

// end ends legs at a node, and returns the figures of each.
func (m *recordingPair) end(node int, legs ...*recordedLeg) (out []media.Stats) {
	for _, l := range legs {
		st, _ := m.nodes[node].relay.Load().Delete(context.Background(), l.key)
		out = append(out, st)
	}
	return out
}

// voices counts what is not silence in a recording, on each channel.
func voices(t *testing.T, a *App, name string) (n [2]int) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(a.Env.Cfg().RecordingDir(), "*", name))
	if len(files) != 1 {
		t.Fatalf("recordings called %s: %v", name, files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil || len(b) < 44 || string(b[:4]) != "RIFF" {
		t.Fatalf("%s is no WAV of %d bytes: %v", name, len(b), err)
	}
	for i := 44; i+4 <= len(b); i += 4 {
		for side := range n {
			if binary.LittleEndian.Uint16(b[i+2*side:]) != 0 {
				n[side]++
			}
		}
	}
	return n
}

// TestRecordedOnceWhereItGoes: every call is recorded. One has two sessions at
// the node, the phone's edge and the trunk to a carrier. However they come to
// another node, there is one recording there, with all that is said.
func TestRecordedOnceWhereItGoes(t *testing.T) {
	for _, tc := range []struct {
		name             string
		two, apart, late bool
	}{
		{name: "both on one address"},
		{name: "on two addresses", two: true},
		{name: "on two addresses, one after the other", two: true, apart: true},
		{name: "one of the copies comes late", late: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newRecordingPair(t, 24710, config.Recording{All: true})
			side := 0
			if tc.two {
				side = 1
			}
			phone, trunk := m.leg(t, "pcscf|c1|orig", 0, core.MediaOptions{}), m.leg(t, "scscf|c1|trunk", side, core.MediaOptions{})
			m.copied(t, phone, trunk)
			m.recorded(t, 0, 2)
			next := m.nodes[1]
			r := next.relay.Load()
			snap, _ := m.nodes[0].relay.Load().Snapshot(trunk.key)
			if tc.late {
				m.end(1, trunk) // its copy has not come yet
			}
			if tc.apart {
				m.move(t, 0, pairAddrs[0])
				m.move(t, 0, pairAddrs[1])
			} else {
				m.move(t, 0, pairAddrs[:]...)
			}
			if tc.late {
				next.keepCopy(r, snap)
			}
			eventuallyApp(t, "the call at the next node, and recorded", func() bool {
				live, _ := r.RelayCounts()
				_, going := m.recordings(1)
				return live == 2 && len(going) > 0
			})
			// A later request of the call has the S-CSCF there take its leg over,
			// with the session.
			time.Sleep(200 * time.Millisecond)
			next.Calls.Start(&calls.Call{Key: trunk.key, CallID: "c1", Function: "scscf", Leg: "trunk", State: "answered", Answered: time.Now(), Media: "builtin", FromTag: "from", ToTag: "to"})
			if next.Env.ResumeLeg(trunk.key, core.MediaOptions{}) == nil {
				t.Fatal("the leg did not get its session")
			}
			if _, going := m.recordings(1); len(going) != 1 {
				t.Errorf("recorded at the next node: %v", going)
			}
			m.talk(t, 1, phone, 50)
			m.talk(t, 1, trunk, 50)
			names := 0
			for _, st := range m.end(1, phone, trunk) {
				if st.Recording != "" {
					names++
				}
				if len(st.RecordingParts) != 0 {
					t.Errorf("nobody was heard at the first node, and recorded in all %v", st.RecordingParts)
				}
			}
			if names != 1 {
				t.Errorf("%d sessions of the call were recorded", names)
			}
			eventuallyApp(t, "the end of the recording", func() bool { _, going := m.recordings(1); return len(going) == 0 })
			ready, _ := m.recordings(1)
			if len(ready) != 1 {
				t.Fatalf("recordings at the next node: %v", ready)
			}
			if n := voices(t, next, ready[0]); min(n[0], n[1]) < 45*160 {
				t.Errorf("%d samples of the caller and %d of the callee, of %d", n[0], n[1], 50*160)
			}
		})
	}
}

// recorded waits until a node carries so many sessions on, and records one call.
func (m *recordingPair) recorded(t *testing.T, node, sessions int) {
	t.Helper()
	eventuallyApp(t, "the call at the node, and recorded", func() bool {
		live, _ := m.nodes[node].relay.Load().RelayCounts()
		_, going := m.recordings(node)
		return live == sessions && len(going) == 1
	})
}

// TestRecordingLeftBehindCanBePlayed: a recorded call goes to another node, and
// comes back to the first, while both go on. What was said at a node can be
// played there as soon as the call has left it.
func TestRecordingLeftBehindCanBePlayed(t *testing.T) {
	m := newRecordingPair(t, 24710, config.Recording{All: true})
	l := m.leg(t, "scscf|c1|trunk", 0, core.MediaOptions{})
	m.copied(t, l)
	parts := [2]int{}
	for i, node := range []int{0, 1, 0} {
		if i > 0 {
			m.move(t, 1-node, pairAddrs[0])
			eventuallyApp(t, "the end of the recording that was left behind", func() bool {
				ready, going := m.recordings(1 - node)
				return len(ready) == parts[1-node] && len(going) == 0
			})
		}
		m.recorded(t, node, 1)
		m.talk(t, node, l, 50)
		parts[node]++
	}
	st := m.end(0, l)[0]
	eventuallyApp(t, "the end of the last recording", func() bool { _, going := m.recordings(0); return len(going) == 0 })
	var at []string
	for _, p := range st.RecordingParts {
		at = append(at, p.Node)
		if _, err := os.Stat(p.File); err != nil {
			t.Error(err)
		}
	}
	if strings.Join(at, " ") != "rec-1 rec-2 rec-1" || st.Recording != st.RecordingParts[2].File {
		t.Errorf("recorded in %q, and in all at %q", st.Recording, at)
	}
	for node, a := range m.nodes {
		ready, _ := m.recordings(node)
		if len(ready) != parts[node] {
			t.Errorf("%s has %v, want %d recordings", a.Cluster.Name(), ready, parts[node])
		}
		for _, name := range ready {
			if n := voices(t, a, name); min(n[0], n[1]) < 45*160 {
				t.Errorf("%s at %s: %d samples of the caller and %d of the callee, of %d", name, a.Cluster.Name(), n[0], n[1], 50*160)
			}
		}
	}
}

// TestSettingsSavedDuringCall: the settings are saved at both nodes while a call is
// up, without a change and with one that is read for each call. The relays go on
// knowing the call. When it goes to the other node, its recording ends here and
// goes on there, a later request finds its session, and in the end its ports are
// free.
func TestSettingsSavedDuringCall(t *testing.T) {
	m := newRecordingPair(t, 24710, config.Recording{All: true})
	l := m.leg(t, "scscf|c1|trunk", 0, core.MediaOptions{})
	m.copied(t, l)
	m.talk(t, 0, l, 50)
	for node, a := range m.nodes {
		r := a.relay.Load()
		for _, fallback := range []bool{true, false} {
			cfg := a.Env.Cfg().Clone()
			cfg.Media.Builtin.CodecFallback = &fallback
			if _, err := a.Apply(cfg); err != nil {
				t.Fatal(err)
			}
		}
		if live, standby := a.relay.Load().RelayCounts(); a.relay.Load() != r || live != 1-node || standby != node {
			t.Errorf("%s has another relay %v, with %d calls and %d copies", a.Cluster.Name(), a.relay.Load() != r, live, standby)
		}
	}
	m.move(t, 0, pairAddrs[0])
	eventuallyApp(t, "the end of the first part", func() bool { ready, going := m.recordings(0); return len(ready) == 1 && len(going) == 0 })
	m.recorded(t, 1, 1)
	next := m.nodes[1]
	next.Calls.Start(&calls.Call{Key: l.key, CallID: "c1", Function: "scscf", Leg: "trunk", State: "answered", Answered: time.Now(), Media: "builtin", FromTag: "from", ToTag: "to"})
	if next.Env.ResumeLeg(l.key, core.MediaOptions{}) == nil {
		t.Fatal("the leg did not get its session")
	}
	next.Calls.End(l.key, 200, "BYE", "caller")
	if r := next.relay.Load(); len(r.Sessions()) != 0 || r.FreePorts() != r.PortPairs() {
		t.Errorf("%d sessions left, %d of %d ports free", len(r.Sessions()), r.FreePorts(), r.PortPairs())
	}
}

// TestRecordingSwitchedOff: the operator switches recording off at the node that
// has two recorded calls. What was said until then is kept, and named in the
// record of the call that ends there. Nothing of what follows is recorded, neither
// there when recording is on again, nor at the next node, which would record. A
// node that only stands by has nothing to end.
func TestRecordingSwitchedOff(t *testing.T) {
	m := newRecordingPair(t, 24710, config.Recording{})
	ends, moves := m.leg(t, "scscf|c1|trunk", 0, core.MediaOptions{Record: true}), m.leg(t, "scscf|c2|trunk", 1, core.MediaOptions{Record: true})
	m.copied(t, ends, moves)
	m.talk(t, 0, ends, 50)
	m.talk(t, 0, moves, 50)
	first, next := m.nodes[0], m.nodes[1]
	r := next.relay.Load()
	marked := func() bool { on, _ := r.Recorded(moves.key); return on }
	eventuallyApp(t, "the mark at the next node", marked)
	for _, a := range []*App{next, first} {
		for _, on := range []bool{false, true} {
			cfg := a.Env.Cfg().Clone()
			cfg.Media.Recording.Enabled = on
			if _, err := a.Apply(cfg); err != nil {
				t.Fatal(err)
			}
			if a == first && !on {
				m.talk(t, 0, ends, 50)
				m.talk(t, 0, moves, 50)
			}
		}
		if _, going := m.recordings(0); a == next && len(going) != 2 {
			t.Fatalf("recorded after the change at the node that stands by: %v", going)
		}
	}
	m.talk(t, 0, ends, 50)
	eventuallyApp(t, "the end of both recordings", func() bool { ready, going := m.recordings(0); return len(ready) == 2 && len(going) == 0 })
	ready, _ := m.recordings(0)
	for _, name := range ready {
		if n := voices(t, first, name); min(n[0], n[1]) < 45*160 || max(n[0], n[1]) > 50*160 {
			t.Errorf("%s has %d samples of the caller and %d of the callee, of %d before the change", name, n[0], n[1], 50*160)
		}
	}
	if said := first.Events.Recent(10, "call.recording", ""); len(said) != 1 || !strings.HasPrefix(said[0].Text, "Recording was switched off: 2 recordings") {
		t.Errorf("the events say %+v", said)
	}
	c, ok := first.Calls.End(ends.key, 200, "BYE", "caller")
	if !ok || c.MediaStats == nil || filepath.Base(c.MediaStats.Recording) != ready[0] || c.MediaStats.RecordingParts != nil {
		t.Errorf("the call's record has %+v, want the recording %s", c.MediaStats, ready[0])
	}
	eventuallyApp(t, "the end of the mark at the next node", func() bool { return !marked() })
	m.move(t, 0, pairAddrs[1])
	eventuallyApp(t, "the call at the next node", func() bool { live, _ := r.RelayCounts(); return live == 1 })
	m.talk(t, 1, moves, 50)
	if ready, going := m.recordings(1); len(ready)+len(going) != 0 {
		t.Errorf("recorded at the next node: %v, %v", ready, going)
	}
	if st := m.end(1, moves)[0]; len(st.RecordingParts) != 1 || filepath.Base(st.RecordingParts[0].File) != ready[1] || st.RecordingParts[0].Node != "rec-1" {
		t.Errorf("recorded in all in %+v", st)
	}
	if said := next.Events.Recent(10, "call.recording", ""); len(said) != 0 {
		t.Errorf("the next node says %+v", said)
	}
}

// TestRecordingOfStoppedNode: a node is stopped for maintenance with a recorded
// call up. When it has stopped, what it recorded can be played. The next node
// records the rest.
func TestRecordingOfStoppedNode(t *testing.T) {
	m := newRecordingPair(t, 24710, config.Recording{All: true})
	l := m.leg(t, "scscf|c1|trunk", 0, core.MediaOptions{})
	m.copied(t, l)
	m.talk(t, 0, l, 50)
	m.nodes[0].Close()
	ready, going := m.recordings(0)
	if len(ready) != 1 || len(going) != 0 {
		t.Fatalf("left at the node that has stopped: %v, %v", ready, going)
	}
	if n := voices(t, m.nodes[0], ready[0]); min(n[0], n[1]) < 45*160 {
		t.Errorf("%d samples of the caller and %d of the callee, of %d", n[0], n[1], 50*160)
	}
	m.recorded(t, 1, 1)
	m.talk(t, 1, l, 50)
	m.end(1, l)
	eventuallyApp(t, "the rest of the recording", func() bool { ready, _ := m.recordings(1); return len(ready) == 1 })
}

// TestRecordingGoesOnAsItWas: a call that comes to another node is recorded there
// when its rule, its account or an operator has had it recorded, and not
// otherwise. The next node's own settings, which would record every call, do not
// count, nor does a later request that has the S-CSCF take the leg over.
func TestRecordingGoesOnAsItWas(t *testing.T) {
	m := newRecordingPair(t, 24710, config.Recording{}, func(node int, c *config.Config) { c.Media.Recording.All = node == 1 })
	rule := m.leg(t, "scscf|rule|trunk", 0, core.MediaOptions{Record: true})
	account := m.leg(t, "accounts|account|orig", 0, core.MediaOptions{Record: true})
	console := m.leg(t, "accounts|console|orig", 0, core.MediaOptions{})
	none := m.leg(t, "scscf|none|trunk", 0, core.MediaOptions{})
	m.copied(t, rule, account, console, none)
	if _, err := m.nodes[0].Env.MediaLegOf(console.key).Record(); err != nil { // POST /api/v1/calls/record
		t.Fatal(err)
	}
	late, _ := m.nodes[0].relay.Load().Snapshot(none.key)
	next := m.nodes[1]
	r := next.relay.Load()
	eventuallyApp(t, "the other node knows what is recorded", func() bool { on, known := r.Recorded(console.key); return on && known })
	m.move(t, 0, pairAddrs[0])
	eventuallyApp(t, "three recordings at the next node", func() bool { _, going := m.recordings(1); return len(going) == 3 })
	next.Calls.Start(&calls.Call{Key: none.key, CallID: "none", Function: "scscf", Leg: "trunk", State: "answered", Answered: time.Now(), Media: "builtin", FromTag: "from", ToTag: "to"})
	ml := next.Env.ResumeLeg(none.key, core.MediaOptions{Record: true})
	if ml == nil {
		t.Fatal("the leg did not get its session")
	}
	if _, err := ml.PassFrom(t.Context(), core.SDPOffer, true, "from", pcmaSDPAt("127.0.0.1", portOf(none.ends[0]), "sendonly"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	_, going := m.recordings(1)
	if len(going) != 3 || strings.Contains(strings.Join(going, " "), "none") {
		t.Errorf("recorded at the next node: %v", going)
	}
	// An operator had asked for the last one, too. The copy that says so comes after
	// the address.
	late.Recording = &media.RecordingMark{On: true, Why: media.RecordConsole}
	next.keepCopy(r, late)
	eventuallyApp(t, "a fourth recording at the next node", func() bool { _, going := m.recordings(1); return len(going) == 4 })
	if ev := next.Events.Recent(10, "call.recording", ""); len(ev) != 0 {
		t.Errorf("the next node says %+v", ev)
	}
}

// TestEveryCallRecordedAtOneNode: the first node records every call, the next one
// does not. That one goes on only with the calls that are recorded for another
// reason, and has nothing to complain of. Back at the first node, all are recorded
// again, until that is switched off there. Then the plain one is not recorded any
// more, neither there after a later answer, nor at a node that records every call.
func TestEveryCallRecordedAtOneNode(t *testing.T) {
	m := newRecordingPair(t, 24710, config.Recording{}, func(node int, c *config.Config) { c.Media.Recording.All = node == 0 })
	plain, console := m.leg(t, "scscf|plain|trunk", 0, core.MediaOptions{}), m.leg(t, "scscf|console|trunk", 0, core.MediaOptions{})
	rule := m.leg(t, "scscf|rule|trunk", 0, core.MediaOptions{Record: true})
	m.copied(t, plain, console, rule)
	if _, err := m.nodes[0].Env.MediaLegOf(console.key).Record(); err != nil {
		t.Fatal(err)
	}
	m.recordedOf(t, 0, "console plain rule")
	copied := func(l *recordedLeg) string { it, _ := m.nodes[1].Cluster.Get(NSMedia, l.key); return string(it.Data) }
	eventuallyApp(t, "the operator's reason in the copy", func() bool { return strings.Contains(copied(console), `"on":true,"why":"console"`) })
	m.move(t, 0, pairAddrs[0])
	m.recordedOf(t, 1, "console rule")
	m.move(t, 1, pairAddrs[0])
	m.recordedOf(t, 0, "console plain rule")
	all := func(node int, on bool) {
		t.Helper()
		cfg := m.nodes[node].Env.Cfg().Clone()
		cfg.Media.Recording.All = on
		if _, err := m.nodes[node].Apply(cfg); err != nil {
			t.Fatal(err)
		}
	}
	all(0, false)
	m.recordedOf(t, 0, "console rule")
	if said := m.nodes[0].Events.Recent(10, "call.recording", ""); len(said) != 1 || !strings.HasPrefix(said[0].Text, "Recording of every call was switched off: 1 recordings") {
		t.Errorf("the events at the first node say %+v", said)
	}
	if _, err := m.nodes[0].Env.MediaLegOf(plain.key).PassFrom(t.Context(), core.SDPOffer, true, "from", pcmaSDPAt("127.0.0.1", portOf(plain.ends[0]), "sendonly"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	all(1, true)
	eventuallyApp(t, "the end of the mark in the copy", func() bool { return !strings.Contains(copied(plain), `"on":true`) })
	m.recordedOf(t, 0, "console rule")
	m.move(t, 0, pairAddrs[0])
	m.recordedOf(t, 1, "console rule")
	if said := m.nodes[1].Events.Recent(10, "call.recording", ""); len(said) != 0 {
		t.Errorf("the events at the next node say %+v", said)
	}
}

// recordedOf waits until a node carries the calls on and records these of them,
// by their Call-IDs, and sees that it stays so.
func (m *recordingPair) recordedOf(t *testing.T, node int, want string) {
	t.Helper()
	going := func() string {
		live, _ := m.nodes[node].relay.Load().RelayCounts()
		if live == 0 {
			return "nothing: the calls are elsewhere"
		}
		_, files := m.recordings(node)
		for i, f := range files {
			_, id, _ := strings.Cut(f, "-")
			files[i], _, _ = strings.Cut(id, ".")
			files[i], _, _ = strings.Cut(files[i], "-") // another part of the same second
		}
		slices.Sort(files)
		return strings.Join(files, " ")
	}
	eventuallyApp(t, "recordings at the node of: "+want, func() bool { return going() == want })
	time.Sleep(100 * time.Millisecond)
	if got := going(); got != want {
		t.Errorf("%s records %s, want %s", m.nodes[node].Cluster.Name(), got, want)
	}
}

// TestRecordingFromEarlierVersion: the copies are of a node that does not say
// whether it records a call. The next one goes by its settings and by the
// routing rule, as before. A call with two sessions is recorded once.
func TestRecordingFromEarlierVersion(t *testing.T) {
	for _, all := range []bool{false, true} {
		t.Run(fmt.Sprintf("every call %v", all), func(t *testing.T) {
			m := newRecordingPair(t, 24710, config.Recording{All: all})
			phone, rule := m.leg(t, "pcscf|rule|orig", 1, core.MediaOptions{}), m.leg(t, "scscf|rule|trunk", 0, core.MediaOptions{Record: true})
			other := m.leg(t, "scscf|other|trunk", 0, core.MediaOptions{})
			m.copied(t, phone, rule, other)
			for _, l := range []*recordedLeg{phone, rule, other} {
				rec := dialogRecord{Call: calls.Call{Key: l.key}, Trunk: &scscf.TrunkLeg{Record: l == rule}}
				if _, err := m.nodes[0].Cluster.Put(NSDlg, l.key, rec, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				eventuallyApp(t, "the leg's record", func() bool { _, ok := m.nodes[1].Cluster.Get(NSDlg, l.key); return ok })
				snap, ok := m.nodes[0].relay.Load().Snapshot(l.key)
				if !ok || snap.Recording == nil {
					t.Fatalf("the copy says %+v of the recording", snap.Recording)
				}
				snap.Recording = nil
				r := m.nodes[1].relay.Load()
				if !r.DropStandby(l.key) {
					t.Fatal("no copy")
				}
				if err := r.Restore(snap); err != nil {
					t.Fatal(err)
				}
			}
			m.move(t, 0, pairAddrs[:]...)
			want := 1
			if all {
				want = 2
			}
			eventuallyApp(t, "the recordings at the next node", func() bool { _, going := m.recordings(1); return len(going) == want })
			time.Sleep(200 * time.Millisecond)
			if _, going := m.recordings(1); len(going) != want || !strings.Contains(strings.Join(going, " "), "rule") {
				t.Errorf("recorded at the next node: %v", going)
			}
		})
	}
}

// TestRecordingThatCannotGoOn: the next node cannot record. It says so once for
// each call that was being recorded, whatever happens to the call later, and
// not of others.
func TestRecordingThatCannotGoOn(t *testing.T) {
	for _, tc := range []struct{ name, why string }{
		{"recording is off there", "recording is off at this node (media.recording.enabled)"},
		{"no directory at either node", "not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			off := tc.why != "not a directory"
			file := filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			m := newRecordingPair(t, 24710, config.Recording{}, func(node int, c *config.Config) {
				if off {
					c.Media.Recording.Enabled = node == 0
				} else {
					c.Media.Recording.Dir = filepath.Join(file, "recordings")
				}
			})
			// Without a directory at the first node, each session of the first
			// call is still to be recorded.
			a, b := m.leg(t, "pcscf|c1|orig", 0, core.MediaOptions{Record: true}), m.leg(t, "scscf|c1|trunk", 1, core.MediaOptions{Record: true})
			c, d := m.leg(t, "accounts|c2|orig", 0, core.MediaOptions{Record: true}), m.leg(t, "accounts|c3|orig", 0, core.MediaOptions{})
			m.copied(t, a, b, c, d)
			next := m.nodes[1]
			r := next.relay.Load()
			eventuallyApp(t, "the other node knows what is to be recorded", func() bool {
				n := 0
				for _, l := range []*recordedLeg{a, b, c, d} {
					if on, _ := r.Recorded(l.key); on {
						n++
					}
				}
				return n == map[bool]int{true: 2, false: 3}[off]
			})
			m.move(t, 0, pairAddrs[:]...)
			said := func() []events.Event { return next.Events.Recent(20, "call.recording", "") }
			eventuallyApp(t, "the events", func() bool { return len(said()) == 2 })
			if n := len(m.nodes[0].Events.Recent(20, "call.recording", "")); n != map[bool]int{true: 0, false: 2}[off] {
				t.Errorf("%d events at the first node", n)
			}
			next.Calls.Start(&calls.Call{Key: b.key, CallID: "c1", Function: "scscf", Leg: "trunk", State: "answered", Answered: time.Now(), Media: "builtin", FromTag: "from", ToTag: "to"})
			if next.Env.ResumeLeg(b.key, core.MediaOptions{Record: true}) == nil {
				t.Fatal("the leg did not get its session")
			}
			time.Sleep(200 * time.Millisecond)
			about := map[string]int{}
			for _, e := range said() {
				_, rest, _ := strings.Cut(e.Subject, "|")
				id, _, _ := strings.Cut(rest, "|")
				about[id]++
				if !strings.HasSuffix(e.Text, tc.why) {
					t.Errorf("the event says %q", e.Text)
				}
			}
			if about["c1"] != 1 || about["c2"] != 1 || len(about) != 2 {
				t.Errorf("events by call: %v", about)
			}
		})
	}
}

// TestRecordingIsNamedWhereTheCallEnds: a call has gone to another node with two
// sessions, the phone's edge and the trunk. The recorder is with the phone's,
// and only the leg to the carrier has a record there. It names both parts of the
// recording. So does an event, once the phone's session has ended without a
// record: with an edge alone there is nothing else that would. Of another call,
// which has no record there at all, one event names what there is: nobody was
// heard at the first node. Where the next node cannot record, what the first one
// has is named all the same.
func TestRecordingIsNamedWhereTheCallEnds(t *testing.T) {
	for _, off := range []bool{false, true} {
		t.Run(fmt.Sprintf("recording off at the next node %v", off), func(t *testing.T) {
			m := newRecordingPair(t, 24710, config.Recording{All: true}, func(node int, c *config.Config) { c.Media.Recording.Enabled = !off || node == 0 })
			phone, trunk := m.leg(t, "pcscf|c1|orig", 0, core.MediaOptions{}), m.leg(t, "scscf|c1|trunk", 0, core.MediaOptions{})
			phone2, trunk2 := m.leg(t, "pcscf|c2|orig", 0, core.MediaOptions{}), m.leg(t, "scscf|c2|trunk", 0, core.MediaOptions{})
			m.copied(t, phone, trunk, phone2, trunk2)
			m.talk(t, 0, phone, 50)
			want, only := []string{"rec-1"}, "rec-2"
			if off {
				m.talk(t, 0, phone2, 50)
				only = "rec-1"
			}
			next := m.nodes[1]
			r := next.relay.Load()
			for _, l := range []*recordedLeg{phone, phone2} {
				eventuallyApp(t, "a copy that names what there is", func() bool {
					it, _ := next.Cluster.Get(NSMedia, l.key)
					return strings.Contains(string(it.Data), ".wav") == (l == phone || off)
				})
			}
			m.move(t, 0, pairAddrs[0])
			eventuallyApp(t, "the calls at the next node", func() bool { live, _ := r.RelayCounts(); return live == 4 })
			if !off {
				want = append(want, "rec-2")
				eventuallyApp(t, "both recorded there", func() bool { _, going := m.recordings(1); return len(going) == 2 })
			}
			m.talk(t, 1, phone, 50)
			m.talk(t, 1, phone2, 50)
			next.Calls.Start(&calls.Call{Key: trunk.key, CallID: "c1", Function: "scscf", Leg: "trunk", State: "answered", Answered: time.Now(), Media: "builtin", FromTag: "from", ToTag: "to"})
			if next.Env.ResumeLeg(trunk.key, core.MediaOptions{}) == nil {
				t.Fatal("the leg did not get its session")
			}
			c, ok := next.Calls.End(trunk.key, 200, "BYE", "caller")
			if !ok || c.MediaStats == nil || len(c.MediaStats.RecordingParts) != len(want) || c.MediaStats.Recording != "" {
				t.Fatalf("the call's record has %+v", c.MediaStats)
			}
			names := ""
			for i, p := range c.MediaStats.RecordingParts {
				if p.Node != want[i] {
					t.Errorf("the call's record names %+v", c.MediaStats)
				}
				names += ", " + p.File + " at " + p.Node
			}
			r.SetTimeouts(100*time.Millisecond, time.Hour)
			eventuallyApp(t, "the end of the other sessions", func() bool { live, _ := r.RelayCounts(); return live == 0 })
			for _, p := range c.MediaStats.RecordingParts {
				eventuallyApp(t, p.File, func() bool { _, err := os.Stat(p.File); return err == nil })
			}
			var said []events.Event
			for _, e := range next.Events.Recent(20, "call.recording", "") {
				if strings.Contains(e.Text, ".wav") {
					said = append(said, e)
				}
			}
			slices.SortFunc(said, func(a, b events.Event) int { return strings.Compare(a.Subject, b.Subject) })
			if len(said) != 2 || said[0].Subject != phone.key || said[1].Subject != phone2.key || !strings.HasSuffix(said[0].Text, names[2:]) ||
				strings.Count(said[1].Text, ".wav") != 1 || !strings.HasSuffix(said[1].Text, ".wav at "+only) {
				t.Errorf("the events say %+v, want %s, and one file at %s", said, names[2:], only)
			}
		})
	}
}
