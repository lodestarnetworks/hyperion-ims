package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// edgeIMS is an IMS on one node, whose edge is on a floating address that it has.
// Two of its phones talk to each other: callee is the one that was called.
func edgeIMS(t *testing.T) (a *App, call func(ctx context.Context) (caller, callee *ua.UA, d *ua.Dialog)) {
	t.Helper()
	fi := &fakeInterface{}
	fi.install(t)
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMSWith(t, hss, func(c *config.Config) {
		c.Listeners[1].Address, c.Listeners[2].Address = "127.0.0.3:24060", "127.0.0.3:26060"
		c.PCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 36400, 36499
		c.Node.Name, c.Node.Site = "n-b", "leeds"
		c.Cluster = config.Cluster{Enabled: true, Listen: "127.0.0.1:0", Heartbeat: config.D(100 * time.Millisecond),
			DeadAfter: config.D(700 * time.Millisecond), FailoverTimeout: config.D(time.Second),
			Floating: []config.FloatingAddress{{Address: "127.0.0.1/8", Interface: "lo", Priority: 100}}, RecoverMobileCalls: true}
		if err := cluster.Init(filepath.Join(c.Data.Dir, "cluster"), "test", "n-b"); err != nil {
			t.Fatal(err)
		}
	}, func(a *App) { a.mediaEvery = 50 * time.Millisecond })
	eventuallyApp(t, "this node holds the address", func() bool { return a.float.holds(netip.MustParseAddr("127.0.0.1")) })
	return a, func(ctx context.Context) (*ua.UA, *ua.UA, *ua.Dialog) {
		t.Helper()
		alice, bob := newUE("001010000000001"), newUE("001010000000002")
		for _, u := range []*ua.UA{alice, bob} {
			if err := u.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
		}
		d, res, err := alice.Call(ctx, "tel:+447700900102")
		if err != nil {
			t.Fatalf("%v %s", err, statusOf(res))
		}
		return alice, bob, d
	}
}

// TestEdgeCallsShared: the nodes that stand by for an edge have a record of each
// leg of a call when the caller has the answer. The record says nothing to anybody
// without the cluster's secret, and weighs little. Once the call is over, all that
// is left of it is that it is.
func TestEdgeCallsShared(t *testing.T) {
	a, call := edgeIMS(t)
	ns := a.edge.calls.ns
	other, core := joinCluster(t, a.Cluster, "n-a"), joinCluster(t, a.Cluster, "core")
	other.SetLocal([]string{"pcscf"}, nil, []string{ns}, "")
	core.SetLocal([]string{"scscf"}, nil, []string{NSReg}, "")
	eventuallyApp(t, "what the others keep", func() bool {
		b, _ := a.Cluster.Member("n-a")
		c, _ := a.Cluster.Member("core")
		return b.WantsNS(ns) && len(c.Wants) > 0
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	alice, _, d := call(ctx)
	told := a.Cluster.Items(ns)
	if len(told) != 2 {
		t.Fatalf("%d records when the caller has the answer", len(told))
	}
	eventuallyApp(t, "the records at the node that stands by", func() bool { return len(other.Items(ns)) == 2 })
	for _, it := range other.Items(ns) {
		data, err := a.edge.calls.unsealed(it)
		if err != nil || !strings.Contains(string(data), "447700900102") {
			t.Fatalf("a record cannot be read: %v %s", err, data)
		}
		for _, secret := range []string{"447700900", "001010000", "sip:", "127.0.0.1", d.CallID} {
			if strings.Contains(string(it.Data)+it.Key, secret) {
				t.Errorf("a record shows %q", secret)
			}
		}
		if len(it.Data) > 2500 {
			t.Errorf("a record of %d bytes", len(it.Data))
		}
		it.Key = "x"
		if _, err := a.edge.calls.unsealed(it); err == nil {
			t.Error("a record is good under another name")
		}
	}
	if n := len(core.Items(ns)); n != 0 {
		t.Errorf("%d records at a node that has nothing to do with the address", n)
	}
	if _, err := alice.Hangup(ctx, d); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "the legs over", func() bool {
		return !slices.ContainsFunc(other.Items(ns), func(it cluster.Item) bool { return len(it.Data) > 200 })
	})
}

// TestHoldSharedBeforeItsAnswer: the copies of a call's audio say that it is on hold
// when the phone that has put it there hears so. They do not wait for what is told of
// other changes, which is beside the call.
func TestHoldSharedBeforeItsAnswer(t *testing.T) {
	a, call := edgeIMS(t)
	r := a.relay.Load()
	other := r.OnChange
	r.OnChange = func(key string, deleted bool) { time.Sleep(500 * time.Millisecond); other(key, deleted) }
	a.Env.SetConfig(a.Env.Cfg().Clone()) // what is read after this sees the line above
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	alice, bob, d := call(ctx)
	held := func() (n int) {
		for _, it := range a.Cluster.Items(NSMedia) {
			var snap media.Snapshot
			if !it.Del && json.Unmarshal(it.Data, &snap) == nil && snap.Held {
				n++
			}
		}
		return n
	}
	sdp := func(u *ua.UA, dir string) []byte {
		return bytes.Replace(u.SDP(40000), []byte("a=sendrecv"), []byte("a="+dir), 1)
	}
	answer := ""
	bob.MediaSDP = func(int) []byte { return sdp(bob, answer) }
	bob.SetOnReinvite(func(m *sip.Message) { // before that
		if answer = "sendrecv"; bytes.Contains(m.Body, []byte("a=sendonly")) {
			answer = "recvonly"
		}
	})
	for i, dir := range []string{"sendonly", "sendrecv"} {
		res, err := alice.Send(ctx, d, sip.MethodInvite, "application/sdp", sdp(alice, dir))
		if n, want := held(), 2-2*i; err != nil || res.StatusCode != 200 || n != want {
			t.Errorf("%d copies are of a call on hold as the phone has the answer to %s, want %d (%v %s)", n, dir, want, err, statusOf(res))
		}
	}
}

// TestCallWithoutItsAudio: the calls have come with the address, and the audio of
// this one has not, as that of a browser's never does. Nothing at the relay falls
// silent then. The call ends all the same, for both phones and for the cores.
func TestCallWithoutItsAudio(t *testing.T) {
	a, call := edgeIMS(t)
	vip := netip.MustParseAddr("127.0.0.1")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, bob, d := call(ctx)
	a.P.LeavePhones(false)
	r := a.relay.Load()
	for _, key := range r.Standby(vip) {
		r.DropStandby(key)
	}
	a.P.TakePhones(0)
	a.P.ServePhones()
	eventuallyApp(t, "the call's legs at the node with the address", func() bool { return len(a.Calls.LegsOf("pcscf", d.CallID)) == 2 })
	time.Sleep(200 * time.Millisecond)
	if n := len(a.Calls.LegsOf("pcscf", d.CallID)); n != 2 {
		t.Fatalf("%d legs left before the time that a call may be silent for", n)
	}
	cfg := a.Env.Cfg().Clone()
	cfg.Media.Builtin.Timeout = config.D(300 * time.Millisecond)
	a.Env.SetConfig(cfg)
	for who, ended := range map[string]chan struct{}{"caller": d.Ended, "callee": bob.Dialog(d.CallID).Ended} {
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Errorf("the %s was not told that the call is over", who)
		}
	}
	eventuallyApp(t, "every leg of the call ended", func() bool { return a.Calls.LiveCount() == 0 })
	eventuallyApp(t, "a record of it that says why", func() bool { // a moment after the leg
		return slices.ContainsFunc(a.Calls.Recent(10, ""), func(c calls.Call) bool { return c.Function == "pcscf" && c.EndedBy == "media" })
	})
}

// TestAudioOfACallInDoubtStays: a call has fallen silent here, and another node may have
// it as well, with the audio. Where silent calls only lose their audio at the relay
// (media.builtin.timeout_action: release), this one keeps it until it is certain that
// no other node has the call: this node may be the one that goes on with it.
func TestAudioOfACallInDoubtStays(t *testing.T) {
	a, call := edgeIMS(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, _, d := call(ctx)
	other, relay := joinCluster(t, a.Cluster, "n-a"), a.relay.Load()
	other.SetFloating([]failover.Claim{{Address: "127.0.0.1", Held: true, Since: 1}}) // it has had it for longer, and gives way
	eventuallyApp(t, "another node with the address", func() bool { return a.edge.holder(a.Cluster.Members()) == "n-a" })
	cfg := a.Env.Cfg().Clone()
	cfg.Media.Builtin.TimeoutAction = "release"
	a.Env.SetConfig(cfg)
	relay.SetTimeouts(100*time.Millisecond, time.Hour)
	time.Sleep(500 * time.Millisecond) // it is looked at every 50 ms
	if n, _ := relay.RelayCounts(); n != 2 {
		t.Errorf("%d relay sessions left of a call that another node may have", n)
	}
	other.SetFloating([]failover.Claim{{Address: "127.0.0.1"}})
	eventuallyApp(t, "the end of the audio", func() bool { n, _ := relay.RelayCounts(); return n == 0 })
	if n := len(a.Calls.LegsOf("pcscf", d.CallID)); n != 2 {
		t.Errorf("%d legs left of a call that was only to lose its audio", n)
	}
}

// TestCallsOfANodeOutOfSight: in a cluster of two, a node that is out of sight may
// have the address as well, and the calls that were up when it was heard last. It has
// none that began later, and none at all once its process has ended, or where the
// other nodes settle who has the address. One that is back and says that it has the
// address may have any call, until the election has settled it.
func TestCallsOfANodeOutOfSight(t *testing.T) {
	a := testEdge(t, "n1", nil)
	lost := time.Now().Add(-time.Hour)
	m := func(name, state string, change func(m *cluster.Member)) cluster.Member {
		m := cluster.Member{Name: name, State: state, Self: name == "n1", Lost: lost, Floating: []failover.Claim{{Address: edgeVIP}}}
		if change != nil {
			change(&m)
		}
		return m
	}
	self := m("n1", "alive", nil)
	has := func(m *cluster.Member) { m.Floating[0].Held = true }
	for _, tc := range []struct {
		name   string
		others []cluster.Member
		want   bool
	}{
		{"in sight", []cluster.Member{m("n2", "alive", nil)}, false},
		{"out of sight", []cluster.Member{m("n2", "dead", nil)}, true},
		{"its process has ended", []cluster.Member{m("n2", "dead", func(m *cluster.Member) { m.Stopped = true })}, false},
		{"it has said goodbye", []cluster.Member{m("n2", "left", nil)}, false},
		{"it does not list the address", []cluster.Member{m("n2", "dead", func(m *cluster.Member) { m.Floating = nil })}, false},
		{"beside a third node", []cluster.Member{m("n2", "dead", nil), m("core", "alive", func(m *cluster.Member) { m.Floating = nil })}, false},
	} {
		members := append([]cluster.Member{self}, tc.others...)
		if got := a.edge.mayHave(members, lost); got != tc.want {
			t.Errorf("%s: it may have a call that was up: %v", tc.name, got)
		}
		if a.edge.mayHave(members, lost.Add(time.Minute)) {
			t.Errorf("%s: it may have a call that began later", tc.name)
		}
	}
	for _, others := range [][]cluster.Member{{m("n2", "alive", has)}, {m("n2", "alive", has), m("core", "alive", nil)}} {
		if !a.edge.mayHave(append([]cluster.Member{self}, others...), time.Now()) {
			t.Errorf("of %d nodes another one has the address as well, and can have no call", 1+len(others))
		}
	}
	a.Env.Cfg().Cluster.Quorum = "on"
	if a.edge.mayHave([]cluster.Member{self, m("n2", "dead", nil)}, lost) {
		t.Error("two nodes that need each other to have the address may both have it")
	}
}

// policyLog is a policy server that takes everything, or nothing.
type policyLog struct {
	mu     sync.Mutex
	broken error
	said   []string
}

func (p *policyLog) AAR(_ context.Context, a *rx.AAR) (string, rx.Result, error) {
	return a.SessionID, rx.Result{Code: 2001}, p.note(fmt.Sprintf("update %s of %s", a.SessionID, a.UE))
}

func (p *policyLog) STR(_ context.Context, sid string, _ uint32) error { return p.note("end " + sid) }

func (p *policyLog) note(what string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.said = append(p.said, what)
	return p.broken
}

func (p *policyLog) heard() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.said)
}

// slowPolicy is a policy server that grants everything, once it may answer.
type slowPolicy struct{ answers chan struct{} }

func (p slowPolicy) AAR(_ context.Context, a *rx.AAR) (string, rx.Result, error) {
	<-p.answers
	return "bearer of " + a.Subscriber, rx.Result{Code: 2001}, nil
}

func (p slowPolicy) STR(context.Context, string, uint32) error { return nil }

// TestStopWaitsForThePolicyServer: an edge is stopped as the policy server has not
// answered yet for a call that has just begun. The edge has given the address up, and
// waits for the answer: the next one has to hear which bearers the call has got.
func TestStopWaitsForThePolicyServer(t *testing.T) {
	a, call := edgeIMS(t)
	p := slowPolicy{make(chan struct{})}
	a.P.Rx = p
	cfg := a.Env.Cfg().Clone()
	cfg.PCSCF.Rx.Enabled = true
	a.Env.SetConfig(cfg)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	call(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); a.P.LeavePhones(true); a.finishEdgeCalls() }()
	select {
	case <-stopped:
		t.Error("the node stops before the policy server has answered")
	case <-time.After(100 * time.Millisecond):
	}
	close(p.answers)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("the node does not stop once the policy server has answered")
	}
	told := 0
	for _, it := range a.Cluster.Items(a.edge.calls.ns) {
		if data, err := a.edge.calls.unsealed(it); err == nil && strings.Contains(string(data), "bearer of ") {
			told++
		}
	}
	if told != 2 {
		t.Errorf("the others know the bearers of %d legs, want both", told)
	}
}

// TestStopWaitsForTheNextEdge: an edge is stopped as another one that stands by lacks
// many of its phones, or cannot take the address yet. It goes on serving the phones
// until that one has them, for a while at most. It does not wait where nobody stands by,
// or where somebody can take the address now.
func TestStopWaitsForTheNextEdge(t *testing.T) {
	a, call := edgeIMS(t)
	var said bytes.Buffer
	stopping := &App{Log: slog.New(slog.NewTextHandler(&said, nil)), Env: a.Env, Cluster: a.Cluster, P: a.P, float: a.float, edge: a.edge}
	stops := func() (took time.Duration) { at := time.Now(); stopping.awaitNext(); return time.Since(at) }
	if took := stops(); took > time.Second {
		t.Errorf("it waits for %v with nobody to wait for", took)
	}
	other := joinCluster(t, a.Cluster, "n-a")
	claims := func(c failover.Claim) {
		t.Helper()
		c.Address = "127.0.0.1"
		other.SetFloating([]failover.Claim{c})
		eventuallyApp(t, "the claim of the other edge", func() bool {
			m, _ := a.Cluster.Member("n-a")
			return len(m.Floating) == 1 && m.Floating[0] == c
		})
	}
	behind := failover.Claim{Priority: failover.Rank(200, failover.LacksMany), Behind: failover.LacksMany}
	// A large site can allow a minute. Simulate having used ten seconds:
	// the old fixed eight-second wait would already have given up.
	cfg := a.Env.Cfg().Clone()
	cfg.Cluster.MobileHandoverWait = config.D(time.Minute)
	a.Env.SetConfig(cfg)
	for _, c := range []failover.Claim{behind, {Priority: 200, Waiting: true}} {
		claims(c)
		told := time.Now().Add(-10 * time.Second)
		stopping.stopping.Store(&told)
		stopped := make(chan struct{})
		go func() { defer close(stopped); stopping.awaitNext() }()
		select {
		case <-stopped:
			t.Errorf("it stops as the only other edge claims %+v", c)
		case <-time.After(200 * time.Millisecond):
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		call(ctx)
		cancel()
		claims(failover.Claim{Priority: 200})
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Fatal("it does not stop though the other edge has all of its phones")
		}
	}
	claims(failover.Claim{Priority: failover.Rank(200, failover.LacksFew), Behind: failover.LacksFew})
	if took := stops(); took > time.Second {
		t.Errorf("it waits for %v though the other edge lacks only a few phones", took)
	}
	claims(behind)
	said.Reset()
	budget := cfg.Cluster.MobileHandoverWait.Duration
	deadline := time.Now().Add(300 * time.Millisecond)
	told := deadline.Add(-budget)
	stopping.stopping.Store(&told)
	if took := stops(); time.Now().Before(deadline) || took > 2300*time.Millisecond {
		t.Errorf("it waits for %v for an edge that does not catch up", took)
	}
	phones, _ := a.P.Count()
	if warns := fmt.Sprintf("phones=%d at_the_next_node=0\n", phones); phones == 0 || !strings.Contains(said.String(), "level=WARN") || !strings.HasSuffix(said.String(), warns) {
		t.Errorf("with %d phones it says of that:\n%s", phones, said.String())
	}
	// What the console has taken before that counts as well.
	expired := time.Now().Add(-budget)
	stopping.stopping.Store(&expired)
	if took := stops(); took > time.Second {
		t.Errorf("it waits for %v, a minute after it was told to stop", took)
	}
}

// A slow standby must not add its own one-second RPC timeout to the
// handover deadline. The simulated peer answers only after the test.
func TestHandoverProbeDeadline(t *testing.T) {
	a := testEdge(t, "edge-a", nil)
	b := testEdge(t, "edge-b", a.Cluster)
	ns := a.edge.calls.ns
	var peer cluster.Member
	eventuallyApp(t, "a peer that keeps the calls", func() bool {
		peer, _ = a.Cluster.Member("edge-b")
		return peer.State == "alive" && len(peer.Wants) > 0 && peer.WantsNS(ns)
	})
	release := make(chan struct{})
	defer close(release)
	asked := make(chan struct{}, 1)
	b.Cluster.HandleRPC("cluster.parts", func(ctx context.Context, _ string, _ json.RawMessage) (any, error) {
		select {
		case asked <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if a.edge.has(ctx, a.Cluster, peer) || ctx.Err() == nil {
		t.Fatal("silent peer check did not wait for the handover deadline")
	}
	if took := time.Since(start); took > 800*time.Millisecond {
		t.Errorf("peer check took %s with only 150ms left", took)
	}
	select {
	case <-asked:
	case <-time.After(time.Second):
		t.Error("no peer check was sent")
	}
}

// policyEdge is a testEdge with a name and a connection of its own at the policy
// server.
func policyEdge(t *testing.T, name string, join *cluster.Cluster) (*App, *policyLog) {
	t.Helper()
	a, p := testEdge(t, name, join), &policyLog{}
	a.Env.Cfg().PCSCF.Rx.Enabled = true
	a.P.SetDiameter(diameter.NewNode(diameter.Config{OriginHost: "pcscf-" + name + ".ims.test", Logger: a.Log}))
	a.P.Rx = p
	a.edge.nameAtPolicy(a.Cluster)
	return a, p
}

// TestEdgesSpeakForEachOther: what an edge has to say to the policy server about a
// session that another one has opened goes there in that one's name, as long as it
// is there. What the policy server says about it goes the other way. A session that
// nobody else could end is ended by the one whose name it has, once that one can.
func TestEdgesSpeakForEachOther(t *testing.T) {
	a, atA := policyEdge(t, "edge-a", nil)
	b, atB := policyEdge(t, "edge-b", a.Cluster)
	const session = "pcscf-edge-a.ims.test;17;1"
	eventuallyApp(t, "the names at the policy server", func() bool {
		x, _ := a.Cluster.Member("edge-b")
		y, _ := b.Cluster.Member("edge-a")
		return x.PolicyName == "pcscf-edge-b.ims.test" && y.PolicyName == "pcscf-edge-a.ims.test"
	})
	ask := pcscf.RxAsk{Session: session, AAR: &rx.AAR{UE: netip.MustParseAddr("198.51.100.7")}}
	if res, err := b.edge.through(t.Context(), "PCSCF-edge-a.ims.test", ask); err != nil || res.Code != 2001 {
		t.Errorf("%v %v", res, err)
	}
	if want := []string{"update " + session + " of 198.51.100.7"}; !slices.Equal(atA.heard(), want) {
		t.Errorf("said %q in the other's name, want %q", atA.heard(), want)
	}
	if _, err := b.edge.through(t.Context(), "pcscf-edge-c.ims.test", ask); err == nil {
		t.Error("somebody spoke in the name of a node that there is not")
	}
	if _, err := a.edge.through(t.Context(), "pcscf-edge-b.ims.test", ask); err == nil || len(atB.heard()) > 0 {
		t.Errorf("a node spoke of a session that was opened in another name than its own: %v, %q", err, atB.heard())
	}

	told := make(chan string, 4)
	b.Cluster.HandleRPC(policyLostRPC, func(_ context.Context, from string, body json.RawMessage) (any, error) {
		told <- from + " " + string(body)
		return nil, nil
	})
	time.AfterFunc(200*time.Millisecond, func() { b.Cluster.SetFloating([]failover.Claim{{Address: edgeVIP, Held: true}}) })
	a.edge.lost(session, 1) // while the address moves
	select {
	case got := <-told:
		if want := `edge-a {"session":"` + session + `","cause":1}`; got != want {
			t.Errorf("the node with the address was told %s, want %s", got, want)
		}
	default:
		t.Error("the node with the address was not told of the end of a session")
	}

	atA.mu.Lock()
	atA.broken, atA.said = errors.New("no connection yet"), nil
	atA.mu.Unlock()
	b.edge.owe(session)
	eventuallyApp(t, "the first try", func() bool { return len(atA.heard()) == 1 })
	atA.mu.Lock()
	atA.broken = nil
	atA.mu.Unlock()
	eventuallyApp(t, "the second try", func() bool { return len(atA.heard()) == 2 })
	key := owedItem + b.edge.name(session)
	eventuallyApp(t, "the word that nothing is owed any more", func() bool {
		it, _ := b.Cluster.Get(b.edge.calls.ns, key)
		data, err := b.edge.calls.unsealed(it)
		return err == nil && string(data) == "{}"
	})
	if want := []string{"end " + session, "end " + session}; !slices.Equal(atA.heard(), want) || len(atB.heard()) > 0 {
		t.Errorf("the policy server was told %q by the one and %q by the other", atA.heard(), atB.heard())
	}
}

// TestPreferredEdgeCatchesUp: an edge that is preferred asks another one for the
// address only once it has all that the other one has. If it cannot tell, it asks
// after a while all the same.
func TestPreferredEdgeCatchesUp(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := testEdge(t, "n1", nil)
	a.Env.Cfg().Cluster.Floating[0].Preempt = true
	a.float = newFloating(a.Env.Cfg())
	vip := netip.MustParseAddr(edgeVIP)
	a.float.carries(vip)
	asks := func() bool { a.float.mu.Lock(); defer a.float.mu.Unlock(); return a.float.copies[vip].asks }
	claim := func() failover.Claim { return a.float.claims()[0] }
	if c := claim(); asks() || c.Preempt || c.Behind != 0 {
		t.Errorf("before it knows who has the address it claims %+v", c)
	}
	all, slow := []string{a.edge.phones.ns, a.edge.calls.ns, NSMedia}, make(chan struct{})
	a.Cluster.SetLocal([]string{"pcscf"}, nil, all, "")
	a.Cluster.Handle(NSMedia, func(cluster.Item) { <-slow }) // it takes its time over the first copy
	holder := joinCluster(t, a.Cluster, "n2")
	holder.SetLocal([]string{"pcscf"}, nil, all[:1], "") // of a version that does not keep calls
	holder.SetFloating([]failover.Claim{{Address: edgeVIP, Held: true}})
	for i := range 100 {
		_, _ = holder.Put(NSMedia, fmt.Sprint("session ", i), i, time.Time{})
	}
	catchUp := func(patience time.Duration) (stop func()) {
		a.edge.patience = patience
		a.float.stop = make(chan struct{})
		stopped := make(chan struct{})
		go func() { defer close(stopped); a.edge.catchUp(a.Cluster, 20*time.Millisecond) }()
		return func() { close(a.float.stop); <-stopped }
	}
	stop, at := catchUp(700*time.Millisecond), time.Now()
	eventuallyApp(t, "the end of its patience", asks)
	if waited := time.Since(at); waited < a.edge.patience {
		t.Errorf("it waited for %v", waited)
	}
	// The other one is gone, and comes back with all that it should have.
	holder.SetFloating([]failover.Claim{{Address: edgeVIP}})
	eventuallyApp(t, "nobody to ask", func() bool { return !asks() })
	stop()
	stop = catchUp(time.Hour)
	defer func() { stop() }()
	holder.SetFloating([]failover.Claim{{Address: edgeVIP, Held: true}})
	time.Sleep(200 * time.Millisecond)
	if asks() || claim().Behind != failover.LacksMany {
		t.Errorf("it asks for the address of a node that does not say what it has: %v, and claims %+v", asks(), claim())
	}
	holder.SetLocal([]string{"pcscf"}, nil, all, "")
	time.Sleep(300 * time.Millisecond)
	if asks() {
		t.Errorf("it asks for the address with %d of 100 relay sessions", len(a.Cluster.Items(NSMedia)))
	}
	a.elect(a.Cluster)
	select {
	case <-a.float.kick:
	default:
	}
	close(slow)
	eventuallyApp(t, "the node to have caught up", asks)
	if n := len(a.Cluster.Items(NSMedia)); n != 100 {
		t.Errorf("it asks for the address with %d of 100 relay sessions", n)
	}
	select {
	case <-a.float.kick:
	default:
		t.Error("no election is due, which would tell the holder")
	}
	// First the others are to know that it is not behind any more. If it asked at
	// once, a third node could take the address that the holder gives up for it.
	if a.elect(a.Cluster); claim().Behind != 0 || claim().Preempt {
		t.Errorf("as soon as it has caught up it claims %+v", claim())
	}
	eventuallyApp(t, "the word at the holder", func() bool {
		a.elect(a.Cluster)
		m, _ := holder.Member("n1")
		return len(m.Floating) == 1 && m.Floating[0].Preempt && m.Floating[0].Behind == 0
	})
	// It keeps the claim while it has the address, and begins anew after that.
	a.float.mu.Lock()
	a.float.held[vip] = true
	a.float.mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	if !claim().Preempt || asks() {
		t.Errorf("with the address it claims %+v, and it would ask for it without having caught up when it has lost it: %v", claim(), asks())
	}
}

func TestPeerMayHaveMediaAtOneAddress(t *testing.T) {
	vip := netip.MustParseAddr("2001:db8::10")
	lost := time.Now()
	cfg := &config.Cluster{Quorum: "auto", DeadAfter: config.D(time.Second)}
	members := []cluster.Member{
		{Name: "local", Self: true, State: "alive", Floating: []failover.Claim{{Address: vip.String(), Held: true}}},
		{Name: "remote", State: "dead", Lost: lost, Floating: []failover.Claim{{Address: "192.0.2.10"}, {Address: vip.String()}}},
	}
	if !peerMayHave(vip, members, cfg, lost) || peerMayHave(netip.MustParseAddr("192.0.2.99"), members, cfg, lost) {
		t.Fatal("the quiet relay must match the lost peer's address")
	}
	if peerMayHave(vip, members, cfg, lost.Add(time.Second)) {
		t.Fatal("a new session was protected after the peer stopped hearing this node")
	}
	members = append(members, cluster.Member{State: "alive", Name: "other"})
	if peerMayHave(vip, members, cfg, lost) {
		t.Fatal("automatic quorum still protects the address")
	}
	cfg.Quorum = "off"
	if !peerMayHave(vip, members, cfg, lost) {
		t.Fatal("a third node cannot settle ownership with quorum off")
	}
	members[1].Stopped = true
	if peerMayHave(vip, members, cfg, lost) {
		t.Fatal("a confirmed stop kept the relay in doubt")
	}
}
