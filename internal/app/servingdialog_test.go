package app

import (
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// legNode is what of a node takes part in sharing answered S-CSCF legs.
type legNode struct {
	*App
	dir string
}

func startLegNode(t *testing.T, dir, name string, peers ...string) *legNode {
	t.Helper()
	return startLegNodeVia(t, nil, dir, name, peers...)
}

// startLegNodeVia starts a node whose cluster port the others reach over via.
func startLegNodeVia(t *testing.T, via *clusterPath, dir, name string, peers ...string) *legNode {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	opt := cluster.Options{Dir: dir, Node: name, Listen: "127.0.0.1:0", Peers: peers, Log: log,
		Heartbeat: 50 * time.Millisecond, DeadAfter: 400 * time.Millisecond, AntiEntropy: 200 * time.Millisecond}
	if via != nil {
		opt.Listen, opt.Advertise = via.to, via.addr()
	}
	cl, err := cluster.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	cl.SetLocal([]string{"scscf", "pcscf"}, map[string][]string{"pcscf": {"udp:192.0.2." + strconv.Itoa(int(name[0]-'a'+1)) + ":5060"}}, nil, "")
	a := &App{Log: log, Cluster: cl, Calls: calls.NewTable(100, ""), TL: &txn.Layer{}}
	a.Env = core.NewEnv(config.Default(), log, nil, events.NewBus(10), a.Calls)
	a.S = &scscf.SCSCF{Env: a.Env}
	a.replicateDialogs(cl, config.Default())
	a.watchGone(cl)
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Stop)
	return &legNode{App: a, dir: dir}
}

func twoLegNodes(t *testing.T) (owner, other *legNode) {
	t.Helper()
	return twoLegNodesVia(t, nil, nil)
}

func twoLegNodesVia(t *testing.T, toOwner, toOther *clusterPath) (owner, other *legNode) {
	t.Helper()
	base := t.TempDir()
	da, db := filepath.Join(base, "a"), filepath.Join(base, "b")
	if err := cluster.Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	owner = startLegNodeVia(t, toOwner, da, "a")
	tok, err := cluster.NewToken(da, owner.Cluster.Addr(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Join(db, "b", tok, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	other = startLegNodeVia(t, toOther, db, "b", owner.Cluster.Addr())
	eventuallyApp(t, "the two nodes", func() bool { return owner.Cluster.Alive("b") && other.Cluster.Alive("a") })
	return owner, other
}

var legKey = calls.Key("scscf", "call-1", "orig")

// answered sets a leg up and answers it, and waits until the others have it.
func (n *legNode) answered(t *testing.T, others ...*legNode) {
	t.Helper()
	n.Calls.Start(&calls.Call{Key: legKey, CallID: "call-1", Function: "scscf", Leg: "orig", Caller: "+441", Callee: "+442", FromTag: "f"})
	n.Calls.Answer(legKey, "t")
	for _, o := range others {
		eventuallyApp(t, "the leg shared", func() bool { it, ok := o.Cluster.Get(NSDlg, legKey); return ok && !it.Del })
	}
}

// carry does what the S-CSCF does with a request for a leg it does not have.
func (n *legNode) carry(t *testing.T) *calls.Call {
	t.Helper()
	leg, ok := n.S.ReplicaDialog(legKey)
	if !ok {
		t.Fatal("no leg to carry on")
	}
	c := n.Calls.Start(&leg.Call)
	if c.Guest == "" {
		n.S.LegChanged(legKey)
	}
	return c
}

func (n *legNode) records() []calls.Call { return n.Calls.Recent(100, "") }

// TestLegHasOneRecord: a call's BYE comes to another core while the one that
// set the call up goes on. That one ends its leg, with its charging and its
// media, and writes the only record.
func TestLegHasOneRecord(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	released := make(chan struct{}, 1)
	owner.Calls.OnCleanup(legKey, func(*calls.Call) { released <- struct{}{} })
	if c := other.carry(t); c.Guest != "a" {
		t.Fatalf("carried along for %q, want a", c.Guest)
	}
	other.Calls.End(legKey, 200, "", "callee")
	eventuallyApp(t, "the owner's record", func() bool { return len(owner.records()) == 1 })
	<-released
	if r := owner.records()[0]; r.State != "ended" || r.Code != 200 || r.EndedBy != "callee" {
		t.Errorf("the record: %s %d ended by %q", r.State, r.Code, r.EndedBy)
	}
	eventuallyApp(t, "the leg withdrawn everywhere", func() bool {
		a, _ := owner.Cluster.Get(NSDlg, legKey)
		b, _ := other.Cluster.Get(NSDlg, legKey)
		return a.Del && b.Del
	})
	if n := len(other.records()); n != 0 || owner.Calls.LiveCount()+other.Calls.LiveCount() != 0 {
		t.Errorf("%d records at the other core, %d and %d legs left", n, owner.Calls.LiveCount(), other.Calls.LiveCount())
	}
}

// TestGuestLegGoesWithItsOwner: the call passes through the other core once,
// and ends at its own. The other one lets go of it without a record.
func TestGuestLegGoesWithItsOwner(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	other.carry(t)
	owner.Calls.End(legKey, 200, "", "caller")
	eventuallyApp(t, "the guest leg gone", func() bool { return other.Calls.LiveCount() == 0 })
	if len(owner.records()) != 1 || len(other.records()) != 0 {
		t.Errorf("%d and %d records", len(owner.records()), len(other.records()))
	}
}

// TestGuestLegInherited: a request of the call passed through the other core
// before the owner died. That core makes the leg its own by itself, so that it
// can end the call, and any core that comes to it later is its guest.
func TestGuestLegInherited(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	if c := other.carry(t); c.Guest != "a" {
		t.Fatalf("carried along for %q, want a", c.Guest)
	}
	owner.Cluster.Stop()
	eventuallyApp(t, "the leg claimed", func() bool {
		c, ok := other.Calls.Snapshot(legKey)
		it, _ := other.Cluster.Get(NSDlg, legKey)
		return ok && c.Guest == "" && c.Adopted && it.Node == "b"
	})
	other.Calls.End(legKey, 200, "", "caller")
	if r := other.records(); len(r) != 1 || r[0].Code != 200 {
		t.Errorf("records %+v", r)
	}
}

// TestAnswersGoWithTheirLeg: two phones have answered a call. Another core that gets
// a hang-up knows which of them it is for, also after the first has gone and the leg
// goes on with the second.
func TestAnswersGoWithTheirLeg(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	set := func(toTag string, tags ...string) {
		owner.Calls.Update(legKey, func(c *calls.Call) { c.ToTag, c.Data[core.DataAnswers] = toTag, core.AnswersOf(tags) })
		owner.S.LegChanged(legKey)
	}
	set("t", "t", "u")
	eventuallyApp(t, "both answers", func() bool { leg, _ := other.S.ReplicaDialog(legKey); return len(leg.Answers) == 2 })
	leg, _ := other.S.ReplicaDialog(legKey)
	other.S.CarryOn(leg, false)
	bye := func(tag string) *sip.Message {
		m := &sip.Message{Method: sip.MethodBye}
		m.Add(sip.HdrFrom, "<sip:a@test>;tag=f")
		m.Add(sip.HdrTo, "<sip:b@test>;tag="+tag)
		return m
	}
	if !other.S.OtherAnswer(legKey, bye("u")) || other.S.OtherAnswer(legKey, bye("t")) {
		t.Error("the other core does not know the second answer from the first")
	}
	set("u", "u", "t")
	eventuallyApp(t, "the leg with the second answer", func() bool { return other.S.OtherAnswer(legKey, bye("t")) })
	if ends, _ := other.S.HungUp(legKey, bye("t")); ends {
		t.Error("the hang-up of a phone that has gone ends the leg")
	}
	if ends, _ := other.S.HungUp(legKey, bye("u")); !ends {
		t.Error("the leg goes on without a phone")
	}
}

// TestLegRecordedElsewhere: a core that could not hear the owner took the leg
// over, and the call has ended there. Once the owner hears of it, it lets go of
// what it holds for the call, and writes no second record hours later.
func TestLegRecordedElsewhere(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	released := make(chan struct{}, 1)
	owner.Calls.OnCleanup(legKey, func(*calls.Call) { released <- struct{}{} })
	leg, _ := other.S.ReplicaDialog(legKey)
	leg.Call.Guest, leg.Call.Adopted = "", true // as if the owner had looked dead
	other.Calls.Start(&leg.Call)
	other.Calls.End(legKey, 200, "", "callee")
	eventuallyApp(t, "the owner's leg gone", func() bool { return owner.Calls.LiveCount() == 0 })
	<-released
	if len(owner.records()) != 0 || len(other.records()) != 1 {
		t.Errorf("%d records at the owner and %d at the other core, want 0 and 1", len(owner.records()), len(other.records()))
	}
}

// TestTrunkLegSharedBeforeItsAnswer: the core that has placed a call to a carrier
// shares its leg before the answer goes on to the caller. Should it fail in that
// moment, the next holder of the trunk's address knows what the carrier knows.
func TestTrunkLegSharedBeforeItsAnswer(t *testing.T) {
	owner, _ := twoLegNodes(t)
	owner.float = new(floating)
	late := map[string]int{}
	for i := range 200 {
		for _, c := range []calls.Call{{Leg: "exit", Trunk: "carrier"}, {Leg: "orig", Trunk: "carrier"}, {Leg: "term"}} {
			c.CallID, c.Function, c.FromTag = "call-"+strconv.Itoa(i), "scscf", "f"
			c.Key = calls.Key(c.Function, c.CallID, c.Leg)
			owner.Calls.Start(&c)
			owner.Calls.Answer(c.Key, "t")
			if _, ok := owner.Cluster.Get(NSDlg, c.Key); !ok {
				late[c.Leg]++
			}
		}
	}
	if late["exit"]+late["orig"] > 0 {
		t.Errorf("of 200 calls each, %v had not been shared when the answer went on", late)
	}
}

// TestMediaOfALegEndedElsewhere: the audio of a call has come to another core with
// its address. The core that set the call up goes on, ends the call, and sends
// the hang-up through the other one, which may no longer find the call by then.
// Its relay lets go of the audio. A hang-up while the call is still in the
// cluster's records changes nothing: it is of another dialog.
func TestMediaOfALegEndedElsewhere(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	r, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 38400, 38409, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other.relay.Store(r)
	if _, err := r.Offer(t.Context(), media.SDP{Key: legKey, CallID: "call-1", FromCaller: true, Body: []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\n")}); err != nil {
		t.Fatal(err)
	}
	bye := &sip.Message{Method: sip.MethodBye, Headers: []sip.Header{{Name: sip.HdrFrom, Value: "<sip:a@x>;tag=x"}, {Name: sip.HdrTo, Value: "<sip:b@x>;tag=y"}}}
	if other.S.UnknownBye([]string{legKey}, bye); !r.Carries(legKey) {
		t.Error("the audio of a call that goes on was cut")
	}
	owner.Calls.End(legKey, 200, "", "operator")
	eventuallyApp(t, "the leg withdrawn", func() bool { it, _ := other.Cluster.Get(NSDlg, legKey); return it.Del })
	if other.S.UnknownBye([]string{legKey}, bye); r.Carries(legKey) {
		t.Error("the audio of the ended call is still here")
	}
}

// TestLegTakenOverFromDeadNode: the owner is gone. The other core takes the
// leg over, says so, and writes the record.
func TestLegTakenOverFromDeadNode(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	owner.Cluster.Stop()
	eventuallyApp(t, "the owner gone", func() bool { return !other.Cluster.Alive("a") })
	if c := other.carry(t); c.Guest != "" || !c.Adopted {
		t.Fatalf("taken over: guest of %q, adopted %v", c.Guest, c.Adopted)
	}
	eventuallyApp(t, "the leg claimed", func() bool { it, _ := other.Cluster.Get(NSDlg, legKey); return it.Node == "b" })
	other.Calls.End(legKey, 200, "", "caller")
	if r := other.records(); len(r) != 1 || r[0].Code != 200 {
		t.Errorf("records %+v", r)
	}
}

// TestLegOfAnEarlierLife: a core that crashed and started again under its
// own name finds the call it set up in the cluster's records and carries it
// on. A leg it has ended in this life it does not.
func TestLegOfAnEarlierLife(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	addr := other.Cluster.Addr()
	owner.Cluster.Stop()
	back := startLegNode(t, owner.dir, "a", addr)
	eventuallyApp(t, "the node back", func() bool { return back.Cluster.Alive("b") && other.Cluster.Alive("a") })
	if c := back.carry(t); c.Guest != "" || !c.Adopted {
		t.Fatalf("its own earlier leg: guest of %q, adopted %v", c.Guest, c.Adopted)
	}
	back.Calls.End(legKey, 200, "", "caller")
	if len(back.records()) != 1 {
		t.Error("no record of the call")
	}
	eventuallyApp(t, "the ended leg no longer offered", func() bool { _, ok := back.S.ReplicaDialog(legKey); return !ok })
}

// TestOriginalLegStands: a core took a leg over although its owner had only
// been out of sight. The owner still has the leg, its charging and its
// media, and keeps it: the other becomes its guest.
func TestOriginalLegStands(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	leg, _ := other.S.ReplicaDialog(legKey)
	leg.Call.Guest, leg.Call.Adopted = "", true // as if the owner had looked dead
	other.Calls.Start(&leg.Call)
	other.S.LegChanged(legKey)
	eventuallyApp(t, "the other a guest", func() bool { c, ok := other.Calls.Snapshot(legKey); return ok && c.Guest == "a" })
	other.Calls.End(legKey, 200, "", "callee")
	eventuallyApp(t, "the owner's record", func() bool { return len(owner.records()) == 1 })
	if len(other.records()) != 0 {
		t.Error("a second record")
	}
}

// oneRecord checks that a call was recorded at one node, once.
func oneRecord(t *testing.T, at, not *legNode) calls.Call {
	t.Helper()
	eventuallyApp(t, "a record of the call", func() bool { return len(at.records()) > 0 })
	time.Sleep(100 * time.Millisecond)
	if len(at.records()) != 1 || len(not.records()) != 0 {
		t.Fatalf("%d records at %s and %d at %s, want 1 and 0", len(at.records()), at.Cluster.Name(), len(not.records()), not.Cluster.Name())
	}
	return at.records()[0]
}

// TestEndHandedToVanishedOwner: the owner's host loses power. The other nodes
// take it for alive until dead_after has passed, and its callers hang up in
// just that time. The node that got the hang-up records it once it knows.
func TestEndHandedToVanishedOwner(t *testing.T) {
	toOwner, toOther := newClusterPath(t), newClusterPath(t)
	owner, other := twoLegNodesVia(t, toOwner, toOther)
	owner.answered(t, other)
	toOwner.hang()
	toOther.hang()
	if c := other.carry(t); c.Guest != "a" {
		t.Fatalf("carried along for %q, want a", c.Guest)
	}
	at := time.Now()
	other.Calls.End(legKey, 200, "", "callee")
	if len(other.records()) != 0 || !other.Cluster.Alive("a") {
		t.Fatal("the owner was not taken for alive: this proves nothing")
	}
	r := oneRecord(t, other, owner)
	if r.EndedBy != "callee" || r.Ended.Sub(at).Abs() > 50*time.Millisecond {
		t.Errorf("ended by %q, %v after the hang-up", r.EndedBy, r.Ended.Sub(at))
	}
}

// TestEndHandedToStoppingOwner: the owner stops before it has acted on an end
// that was handed to it.
func TestEndHandedToStoppingOwner(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	owner.Cluster.Handle(NSDlg, func(cluster.Item) {}) // it does not get to it
	other.carry(t)
	other.Calls.End(legKey, 200, "", "caller")
	if len(other.records()) != 0 {
		t.Fatal("the end was not handed over")
	}
	owner.Cluster.Stop()
	oneRecord(t, other, owner)
}

// TestGuestLegEndsAsItsNodeStops: a call ends at a node that is leaving. It can
// tell nobody any more and records the call itself.
func TestGuestLegEndsAsItsNodeStops(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	other.carry(t)
	other.Cluster.Stop()
	other.Calls.End(legKey, 200, "", "caller")
	if len(other.records()) != 1 {
		t.Error("no record of the call")
	}
}

// TestEndTimeHandedOver: the owner hears of the end late, and records the time
// the call really ended.
func TestEndTimeHandedOver(t *testing.T) {
	owner, other := twoLegNodes(t)
	owner.answered(t, other)
	c, _ := owner.Calls.Snapshot(legKey)
	other.carry(t)
	at := time.Now()
	time.Sleep(300 * time.Millisecond)
	live, _ := other.Calls.Get(legKey)
	other.Calls.EndOwnedAt(legKey, live, 200, "", "caller", at)
	if r := oneRecord(t, owner, other); r.Ended.Sub(at).Abs() > time.Millisecond || r.Duration > at.Sub(c.Answered).Seconds()+0.01 {
		t.Errorf("recorded %v after the hang-up, %.3f s long", r.Ended.Sub(at), r.Duration)
	}
}

// TestByeBeforeTheRecord: a core that has just come back gets the hang-up of a
// call that was set up while it was away. When it learns of the call, it tells
// the owner. A hang-up that is not of this dialog changes nothing.
func TestByeBeforeTheRecord(t *testing.T) {
	for _, tc := range []struct{ name, from, to, by string }{{"the caller's", "f", "t", "caller"}, {"the callee's", "t", "f", "callee"}, {"another call's", "f", "x", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			owner, other := twoLegNodes(t)
			bye := &sip.Message{Method: sip.MethodBye}
			bye.Add(sip.HdrCallID, "call-1")
			bye.Add(sip.HdrFrom, "<sip:a@test>;tag="+tc.from)
			bye.Add(sip.HdrTo, "<sip:b@test>;tag="+tc.to)
			owner.Calls.Start(&calls.Call{Key: legKey, CallID: "call-1", Function: "scscf", Leg: "orig", FromTag: "f"})
			owner.Calls.Update(legKey, func(c *calls.Call) {
				c.Answered, c.State, c.ToTag = time.Now().Add(-time.Minute).UTC(), "answered", "t"
			})
			at := time.Now()
			other.S.UnknownBye([]string{legKey}, bye)
			owner.S.LegChanged(legKey) // the record comes now
			if tc.by == "" {
				eventuallyApp(t, "the leg shared", func() bool { it, ok := other.Cluster.Get(NSDlg, legKey); return ok && !it.Del })
				time.Sleep(200 * time.Millisecond)
				if owner.Calls.LiveCount() != 1 {
					t.Error("the hang-up of another call ended this one")
				}
				return
			}
			if r := oneRecord(t, owner, other); r.EndedBy != tc.by || r.Ended.Sub(at).Abs() > 50*time.Millisecond {
				t.Errorf("ended by %q, %v after the hang-up", r.EndedBy, r.Ended.Sub(at))
			}
		})
	}
}

// TestBothEndsAtOnce: the call ends at its owner and at the other core at the
// same moment. It is recorded once, and nothing of it stays behind for a later
// failure to bring back.
func TestBothEndsAtOnce(t *testing.T) {
	owner, other := twoLegNodes(t)
	const rounds = 60
	for i := range rounds {
		owner.answered(t, other)
		other.carry(t)
		done := make(chan struct{})
		go func() { other.Calls.End(legKey, 200, "", "callee"); close(done) }()
		time.Sleep(time.Duration(i%6) * time.Millisecond)
		owner.Calls.End(legKey, 200, "", "caller")
		<-done
		eventuallyApp(t, "the record withdrawn at both", func() bool {
			a, _ := owner.Cluster.Get(NSDlg, legKey)
			b, _ := other.Cluster.Get(NSDlg, legKey)
			other.legs.mu.Lock()
			defer other.legs.mu.Unlock()
			return a.Del && b.Del && len(other.legs.handed) == 0
		})
	}
	if a, b := len(owner.records()), len(other.records()); a != rounds || b != 0 {
		t.Errorf("%d and %d records of %d calls", a, b, rounds)
	}
}

// clusterPath is the way to a node's cluster port. It can go silent (nothing
// passes and nothing closes, as when a host loses power) or be cut
// (connections close, new ones are closed at once).
type clusterPath struct {
	ln    net.Listener
	to    string
	mu    sync.Mutex
	hung  bool
	cut   bool
	conns map[net.Conn]bool
}

func newClusterPath(t *testing.T) *clusterPath {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	to := free.Addr().String()
	free.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &clusterPath{ln: ln, to: to, conns: map[net.Conn]bool{}}
	t.Cleanup(func() { ln.Close(); p.sever(true) })
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			hung, cut := p.hung, p.cut
			if hung {
				p.conns[a] = true // taken by nobody
			}
			p.mu.Unlock()
			if hung {
				continue
			}
			if cut {
				a.Close()
				continue
			}
			b, err := net.Dial("tcp", p.to)
			if err != nil {
				a.Close()
				continue
			}
			p.mu.Lock()
			p.conns[a], p.conns[b] = true, true
			p.mu.Unlock()
			go p.copy(a, b)
			go p.copy(b, a)
		}
	}()
	return p
}

func (p *clusterPath) copy(dst, src net.Conn) {
	defer dst.Close()
	defer src.Close()
	b := make([]byte, 32<<10)
	for {
		n, err := src.Read(b)
		p.mu.Lock()
		hung := p.hung
		p.mu.Unlock()
		if n > 0 && !hung {
			if _, werr := dst.Write(b[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if hung {
				time.Sleep(time.Minute) // nobody hears of it
			}
			return
		}
	}
}

func (p *clusterPath) hang() { p.mu.Lock(); p.hung = true; p.mu.Unlock() }

func (p *clusterPath) sever(cut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cut = cut
	if cut {
		for c := range p.conns {
			c.Close()
			delete(p.conns, c)
		}
	}
}

func (p *clusterPath) addr() string { return p.ln.Addr().String() }
