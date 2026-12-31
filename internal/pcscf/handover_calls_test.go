package pcscf

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// policyServer is the PCRF that several edges ask, each under a name of its own.
type policyServer struct {
	strict bool // it takes what is said of a session from the name that opened it alone

	mu   sync.Mutex
	open map[string]string // the sessions, with the name that opened each
	said []string          // what it was told of them, in order
	n    int
	// The answers to an end, and to who asks for a session, wait for these.
	holdEnd, holdOpen chan struct{}
}

func (s *policyServer) heard() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.said)
}

type policyClient struct {
	s    *policyServer
	name string
}

func (c policyClient) AAR(_ context.Context, a *rx.AAR) (string, rx.Result, error) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if wait := c.s.holdOpen; wait != nil {
		c.s.mu.Unlock()
		<-wait
		c.s.mu.Lock()
	}
	sid := a.SessionID
	if sid == "" {
		c.s.n++
		sid = fmt.Sprintf("%s;1;%d", c.name, c.s.n)
		c.s.open[sid] = c.name
		return sid, rx.Result{Code: 2001}, nil
	}
	if name, ok := c.s.open[sid]; !ok || c.s.strict && name != c.name {
		return sid, rx.Result{Code: 5002}, nil
	}
	c.s.said = append(c.s.said, "update "+sid+" from "+c.name)
	return sid, rx.Result{Code: 2001}, nil
}

func (c policyClient) End(_ context.Context, sid string, _ uint32) (bool, error) {
	c.s.mu.Lock()
	wait := c.s.holdEnd
	c.s.mu.Unlock()
	if wait != nil {
		<-wait
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if name, ok := c.s.open[sid]; !ok || c.s.strict && name != c.name {
		c.s.said = append(c.s.said, "end of an unknown session "+sid+" from "+c.name)
		return false, nil
	}
	delete(c.s.open, sid)
	c.s.said = append(c.s.said, "end "+sid+" from "+c.name)
	return true, nil
}

func (c policyClient) STR(ctx context.Context, sid string, cause uint32) error {
	_, err := c.End(ctx, sid, cause)
	return err
}

// callEdges are edges with one address and one policy server.
func callEdges(t *testing.T, names ...string) (*policyServer, []*sharedEdge) {
	t.Helper()
	s := &policyServer{open: map[string]string{}}
	var edges []*sharedEdge
	for _, name := range names {
		e := newSharedEdge(t, func(c *config.Config) { c.PCSCF.Rx.PCRFHost = "pcrf.test" })
		connect(t, e.PCSCF)
		e.Dia = diameter.NewNode(diameter.Config{OriginHost: name})
		e.Rx = policyClient{s, name}
		edges = append(edges, e)
	}
	return s, edges
}

// connect gives a P-CSCF what it sends requests with.
func connect(t *testing.T, p *PCSCF) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	p.Node = proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil).NewNode(p, proxy.NodeConfig{})
}

const legID = "a-call@192.0.2.7"

// answer has a leg answered at an edge as a call that a phone gets is: its
// caller has withheld the number. The leg holds something since it was set up.
func (e *sharedEdge) answer(t *testing.T, id, leg string, holds ...func(*calls.Call)) string {
	t.Helper()
	key := calls.Key("pcscf", id, leg)
	c := &calls.Call{Key: key, CallID: id, Function: "pcscf", Leg: leg, Caller: "sip:+447700900123@ims.test", Callee: "sip:+447700900124@ims.test", FromTag: "from", UE: "198.51.100.7"}
	if e.Calls.Start(c) != c {
		t.Fatal("there is a leg with that key")
	}
	reg := handsetRegistration{contactKey("sip:bob@198.51.100.7:5060"), "bob@ims.test", netip.MustParseAddr("198.51.100.7")}
	for _, release := range holds {
		e.Calls.OnCleanup(key, release)
	}
	d := e.Node.RestoreDialog(id, &proxy.DialogState{CallerTag: "from",
		Caller: proxy.SideState{From: "<sip:bob@ims.test>;tag=to", To: "<sip:anonymous@anonymous.invalid>;tag=from", Target: "sip:alice@192.0.2.9:5060", Routes: []string{"<sip:192.0.2.20:6060;lr;term>"}, CSeq: 4},
		Callee: proxy.SideState{From: "<sip:anonymous@anonymous.invalid>;tag=from", To: "<sip:bob@ims.test>;tag=to", Target: "sip:bob@198.51.100.7:5060", CSeq: 7}})
	e.reachPhone(d, false, reg)
	e.Calls.Update(key, func(c *calls.Call) {
		c.Data["dialog"] = d
		c.Data[dataPhone+"to"] = handsetDialog{fromTag: "from", registration: reg}
		c.Data[dataFrom] = [2]string{`"+447700900123" <sip:+447700900123@ims.test>;tag=from`, "<sip:anonymous@anonymous.invalid>;tag=from"}
		c.Data[dataCalled] = "sip:+447700900124@ims.test"
	})
	e.Calls.Answer(key, "to")
	e.shareLeg(key)
	return key
}

// ask has the edge ask for the bearer of a leg, and waits for it.
func (e *sharedEdge) ask(t *testing.T, key string) string {
	t.Helper()
	e.askFor(key)
	eventually(t, "the bearer", func() bool { return e.Calls.Value(key, "rx") != nil })
	return e.Calls.Value(key, "rx").(string)
}

func (e *sharedEdge) askFor(key string) {
	sdp := func(ip string) []byte { return bearerTestSDP(netip.MustParseAddr(ip), 50010) }
	e.aar(key, nil, "", sdp("198.51.100.7"), sdp("192.0.2.10"), true, "")
}

// leg is what the edge has said last of a leg.
func (e *sharedEdge) leg(key string) word {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.legs["of "+key]
}

// hearsLeg passes the last word of another edge about a leg on.
func (e *sharedEdge) hearsLeg(t *testing.T, w word) (again bool) {
	t.Helper()
	if w.data == nil {
		t.Fatal("nothing was said of the leg")
	}
	again, err := e.KeepLeg(w.name, w.data, w.rev, w.until)
	if err != nil {
		t.Fatal(err)
	}
	return again
}

// take has an edge take the address, with the calls carried on when it returns.
func (e *sharedEdge) take(after int64) {
	e.TakePhones(after)
	e.serveCalls(e.hand.turn)
}

func (e *sharedEdge) records() []calls.Call { return e.Calls.Recent(100, "") }

func (e *sharedEdge) liveLegs() int { n, _ := e.Calls.Count(); return n }

// TestLegsFollowTheAddress: a node that stands by has the leg ready and no part
// of the call. When it takes the address, it has all of the leg that the node
// before it had. That one has none of it any more when it gives the address up,
// and neither has released, recorded or ended anything.
func TestLegsFollowTheAddress(t *testing.T) {
	s, e := callEdges(t, "a", "b")
	a, b := e[0], e[1]
	a.take(0)
	key := a.answer(t, legID, "term")
	early := a.leg(key)
	if early.data == nil || strings.Contains(string(early.data), `"bearer"`) {
		t.Fatalf("the leg's first record: %s", early.data)
	}
	sid := a.ask(t, key)
	eventually(t, "the bearer in the record", func() bool { return strings.Contains(string(a.leg(key).data), sid) })
	b.hearsLeg(t, early)
	b.hearsLeg(t, a.leg(key))
	if n := b.liveLegs(); n != 0 || b.StandbyLegs() != 1 {
		t.Fatalf("standing by: %d legs live, %d kept", n, b.StandbyLegs())
	}
	was, _ := a.Calls.Snapshot(key)
	b.take(0)
	is, ok := b.Calls.Snapshot(key)
	if !ok || b.StandbyLegs() != 0 {
		t.Fatal("the leg was not carried on")
	}
	is.Adopted = false
	if !reflect.DeepEqual(was, is) {
		t.Errorf("the leg is %+v, was %+v", is, was)
	}
	for _, what := range []string{dataPhone + "to", dataFrom, dataCalled, "rx"} {
		if x, y := a.Calls.Value(key, what), b.Calls.Value(key, what); x == nil || !reflect.DeepEqual(x, y) {
			t.Errorf("%s: %v, was %v", what, y, x)
		}
	}
	d, was2 := b.Calls.Value(key, "dialog").(*proxy.Dialog), a.Calls.Value(key, "dialog").(*proxy.Dialog)
	if x, y := was2.Export(), d.Export(); !reflect.DeepEqual(x, y) || !d.Shared || d.Callee.Resolve == nil || d.Caller.Resolve != nil {
		t.Errorf("the dialog is %+v, was %+v; the phone's side is looked up: %v", y, x, d.Callee.Resolve != nil)
	}
	if v, ok := b.rxMap.Load(sid); !ok || v != key {
		t.Errorf("the bearer is %v's", v)
	}
	// It is found by where the phone is registered now.
	b.register("198.51.100.7:5060", "sip:bob@198.51.100.7:5060", "bob@ims.test", 600)
	if u := b.dialogUE(key, legRequest("from", "to"), "sip:bob@198.51.100.7:5060"); u == nil || u.IMPI != "bob@ims.test" {
		t.Errorf("a request to the phone goes to %+v", u)
	}

	a.LeavePhones(false)
	if n := a.liveLegs(); n != 0 || a.StandbyLegs() != 1 {
		t.Errorf("the last holder has %d legs live and keeps %d", n, a.StandbyLegs())
	}
	if _, ok := a.rxMap.Load(sid); ok {
		t.Error("the last holder still acts on the bearer's session")
	}
	if n := len(a.records()) + len(b.records()); n != 0 || len(s.heard()) != 0 {
		t.Errorf("%d records of a call that goes on, and the policy server was told %q", n, s.heard())
	}
	// It takes the address back: the same leg goes on, with what the other said.
	a.take(b.hand.since)
	if again, ok := a.Calls.Snapshot(key); !ok || !again.Answered.Equal(was.Answered) {
		t.Error("the leg did not come back with the address")
	}
}

// TestAnswersGoWithTheirLeg: two phones have answered a call. The next edge knows of
// both, so that a hang-up of one leaves the call with the other.
func TestAnswersGoWithTheirLeg(t *testing.T) {
	_, e := callEdges(t, "a", "b")
	a, b := e[0], e[1]
	a.take(0)
	key := a.answer(t, legID, "orig")
	a.Calls.Update(key, func(c *calls.Call) { c.Data[core.DataAnswers] = core.AnswersOf([]string{"to", "too"}) })
	a.shareLeg(key)
	b.hearsLeg(t, a.leg(key))
	b.take(0)
	if ends, _ := b.HungUp(key, legRequest("from", "too")); ends {
		t.Error("the leg ends with the phone that answered second")
	}
	if ends, _ := b.HungUp(key, legRequest("from", "to")); !ends {
		t.Error("the leg does not end with the last phone")
	}
}

func legRequest(from, to string) *sip.Message {
	m := &sip.Message{Method: sip.MethodBye}
	m.Set(sip.HdrFrom, "<sip:x@ims.test>;tag="+from)
	m.Set(sip.HdrTo, "<sip:y@ims.test>;tag="+to)
	return m
}

// oneRecord looks for the one record of a leg among edges, and what it says.
func oneRecord(t *testing.T, key string, answered, ended time.Time, by string, edges ...*sharedEdge) {
	t.Helper()
	var all []calls.Call
	for _, e := range edges {
		for _, c := range e.records() {
			if c.Key == key {
				all = append(all, c)
			}
		}
	}
	if len(all) != 1 {
		t.Fatalf("%d records of the leg: %+v", len(all), all)
	}
	c := all[0]
	if c.State != "ended" || c.Code != 200 || c.EndedBy != by || !c.Answered.Equal(answered) || c.Ended.Sub(ended).Abs() > 100*time.Millisecond ||
		math.Abs(c.Duration-c.Ended.Sub(c.Answered).Seconds()) > 0.001 {
		t.Errorf("the record is %+v, want one answered %v and ended %v by %s", c, answered, ended, by)
	}
}

// TestLegEndsOnce: a leg has one record and its bearer is released once,
// wherever the node that has it is lost on the way.
func TestLegEndsOnce(t *testing.T) {
	const ue = "ue"
	setUp := func(t *testing.T) (*policyServer, *sharedEdge, *sharedEdge, string, time.Time) {
		s, e := callEdges(t, "a", "b")
		a, b := e[0], e[1]
		a.take(0)
		key := a.answer(t, legID, "term")
		sid := a.ask(t, key)
		eventually(t, "the bearer in the record", func() bool { return strings.Contains(string(a.leg(key).data), sid) })
		b.hearsLeg(t, a.leg(key))
		c, _ := a.Calls.Snapshot(key)
		return s, a, b, key, c.Answered
	}
	hangUp := func(e *sharedEdge, key string) { e.Calls.End(key, 200, "", ue) }
	once := func(t *testing.T, s *policyServer, by string) {
		t.Helper()
		eventually(t, "the release", func() bool { return len(s.heard()) > 0 })
		if said := s.heard(); len(said) != 1 || said[0] != "end a;1;1 from "+by {
			t.Errorf("the policy server was told %q, want one end from %s", said, by)
		}
	}
	due := func(e *sharedEdge) time.Time { return time.Now().Add(e.endedWait() + time.Second) }

	t.Run("at the node that has set it up", func(t *testing.T) {
		s, a, b, key, answered := setUp(t)
		up := a.leg(key)
		hangUp(a, key)
		ended := time.Now()
		b.hearsLeg(t, a.leg(key))
		if b.StandbyLegs() != 0 {
			t.Error("the leg is still kept for the address")
		}
		b.take(0)
		b.settleEnded(due(b))
		if !b.hearsLeg(t, up) { // from a third node, and the last to come
			t.Error("the word that the leg is over does not go out again")
		}
		oneRecord(t, key, answered, ended, ue, a, b)
		once(t, s, "a")
		if b.liveLegs() != 0 {
			t.Error("a leg that is over came back")
		}
	})
	t.Run("at the next node", func(t *testing.T) {
		s, a, b, key, answered := setUp(t)
		b.take(0)
		hangUp(b, key)
		oneRecord(t, key, answered, time.Now(), ue, a, b)
		once(t, s, "b")
		if b.LegsEnding() {
			t.Error("the leg is still being seen to")
		}
	})
	t.Run("the node is lost before it has released the bearer", func(t *testing.T) {
		s, a, b, key, answered := setUp(t)
		wait := make(chan struct{})
		s.holdEnd = wait
		go hangUp(a, key)
		eventually(t, "the word that it has ended", func() bool { return strings.Contains(string(a.leg(key).data), `"state":"ended"`) })
		ended := time.Now()
		b.hearsLeg(t, a.leg(key))
		b.take(0)
		if b.liveLegs() != 0 {
			t.Fatal("a leg that has ended is carried on")
		}
		b.settleEnded(time.Now())
		if len(b.records()) != 0 {
			t.Fatal("recorded before the other node had the time to")
		}
		s.mu.Lock()
		s.holdEnd = nil
		s.mu.Unlock()
		b.settleEnded(due(b))
		b.settleEnded(due(b))
		oneRecord(t, key, answered, ended, ue, b)
		once(t, s, "b")
		close(wait) // what is left of the first test's own node
		eventually(t, "the end of the other node", func() bool { return !a.LegsEnding() })
	})
	t.Run("the node is lost, and its word comes late", func(t *testing.T) {
		s, a, b, key, answered := setUp(t)
		wait := make(chan struct{})
		s.holdEnd = wait
		b.take(0)
		go hangUp(a, key)
		eventually(t, "the word that it has ended", func() bool { return strings.Contains(string(a.leg(key).data), `"state":"ended"`) })
		ended := time.Now()
		b.hearsLeg(t, a.leg(key))
		if b.liveLegs() != 0 || len(b.records()) != 0 {
			t.Fatalf("%d legs live, %d records: it had ended at the other node", b.liveLegs(), len(b.records()))
		}
		close(wait)
		eventually(t, "the word that it is over", func() bool { return !strings.Contains(string(a.leg(key).data), `"leg"`) })
		b.hearsLeg(t, a.leg(key))
		b.settleEnded(due(b))
		oneRecord(t, key, answered, ended, ue, a, b)
		once(t, s, "a")
	})
	t.Run("the node is lost before it has written the record", func(t *testing.T) {
		_, e := callEdges(t, "a", "b")
		a, b := e[0], e[1]
		dir := filepath.Join(t.TempDir(), "cdr")
		if err := os.WriteFile(dir, nil, 0o600); err != nil { // its disk takes nothing
			t.Fatal(err)
		}
		a.Env.Calls = calls.NewTable(64, dir)
		defer a.Env.Calls.Close()
		a.ShareWith(a.hand.Handover)
		a.take(0)
		key := a.answer(t, legID, "term")
		answered, _ := a.Calls.AnsweredAt(key)
		hangUp(a, key)
		ended := time.Now()
		time.Sleep(50 * time.Millisecond)
		if !a.LegsEnding() {
			t.Error("the call is over without a record")
		}
		b.hearsLeg(t, a.leg(key))
		b.take(0)
		b.settleEnded(due(b))
		oneRecord(t, key, answered, ended, ue, b)
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the record on the disk", func() bool { return !a.LegsEnding() })
	})
	t.Run("the node is lost while it lets go of the audio", func(t *testing.T) {
		_, e := callEdges(t, "a")
		a := e[0]
		a.take(0)
		var told string
		key := a.answer(t, legID, "term", func(c *calls.Call) { told = string(a.leg(c.Key).data) })
		hangUp(a, key)
		if !strings.Contains(told, `"state":"ended"`) {
			t.Errorf("the others do not know yet that the call is over: %s", told)
		}
	})
	t.Run("while the address goes", func(t *testing.T) {
		s, a, b, key, answered := setUp(t)
		wait := make(chan struct{})
		s.holdEnd = wait
		go hangUp(a, key)
		eventually(t, "the word that it has ended", func() bool { return strings.Contains(string(a.leg(key).data), `"state":"ended"`) })
		ended := time.Now()
		a.LeavePhones(true)
		if !a.LegsEnding() || a.StandbyLegs() != 0 {
			t.Error("a node that stops does not wait for the leg that it sees to")
		}
		b.hearsLeg(t, a.leg(key))
		b.take(a.hand.since)
		close(wait)
		eventually(t, "the word that it is over", func() bool { return !strings.Contains(string(a.leg(key).data), `"leg"`) })
		b.hearsLeg(t, a.leg(key))
		b.settleEnded(due(b))
		oneRecord(t, key, answered, ended, ue, a, b)
		once(t, s, "a")
		if a.LegsEnding() {
			t.Error("the leg is still being seen to")
		}
	})
}

// TestLateLeg: the record of a leg comes when the address is here already. The
// leg is carried on, also if this node has never heard of it. If its hang-up has
// passed meanwhile, it has ended then. A leg that ended here long ago is not taken
// for a new one.
func TestLateLeg(t *testing.T) {
	setUp := func(t *testing.T) (*sharedEdge, *sharedEdge, string) {
		_, e := callEdges(t, "a", "b")
		e[0].take(0)
		return e[0], e[1], e[0].answer(t, legID, "term")
	}
	t.Run("in the call", func(t *testing.T) {
		a, b, key := setUp(t)
		b.take(a.hand.since)
		if b.hearsLeg(t, a.leg(key)) || b.liveLegs() != 1 {
			t.Errorf("%d legs live", b.liveLegs())
		}
		if !b.hearsLeg(t, word{a.leg(key).name, a.leg(key).data, a.leg(key).rev + 1, a.leg(key).until}) || b.liveLegs() != 1 {
			t.Error("an older word of a leg that is live here was not answered")
		}
	})
	t.Run("a request waits for it", func(t *testing.T) {
		a, b, key := setUp(t)
		b.take(a.hand.since)
		go func() {
			time.Sleep(50 * time.Millisecond)
			_, _ = b.KeepLeg(a.leg(key).name, a.leg(key).data, a.leg(key).rev, a.leg(key).until)
		}()
		if at := time.Now(); !b.awaitLeg(key) || time.Since(at) > time.Second {
			t.Errorf("the leg was not found, after %v", time.Since(at))
		}
		b.hand.took = time.Now().Add(-lateRecordWait)
		if at := time.Now(); b.awaitLeg("another") || time.Since(at) > time.Second {
			t.Errorf("a leg that nobody has: %v", time.Since(at))
		}
	})
	t.Run("after the hang-up", func(t *testing.T) {
		a, b, key := setUp(t)
		answered, _ := a.Calls.AnsweredAt(key)
		b.take(a.hand.since)
		b.missBye(key, legRequest("to", "from"), "ue")
		b.missBye(calls.Key("pcscf", "another", "term"), legRequest("to", "from"), "ue")
		at := time.Now()
		time.Sleep(200 * time.Millisecond)
		b.hearsLeg(t, a.leg(key))
		eventually(t, "the end of the leg", func() bool { return len(b.records()) == 1 })
		oneRecord(t, key, answered, at, "ue", b)
	})
	t.Run("after the hang-up of another call with the same Call-ID", func(t *testing.T) {
		a, b, key := setUp(t)
		b.take(a.hand.since)
		b.missBye(key, legRequest("to", "someone"), "ue")
		b.hearsLeg(t, a.leg(key))
		time.Sleep(20 * time.Millisecond)
		if b.liveLegs() != 1 {
			t.Error("the leg ended with the hang-up of another one")
		}
	})
	t.Run("of a leg that ended here long ago", func(t *testing.T) {
		a, b, key := setUp(t)
		up := a.leg(key)
		a.Calls.End(key, 200, "", "ue")
		a.sweepShared(time.Now().Add(overLegKept + time.Minute))
		if len(a.hand.legs) != 0 {
			t.Fatal("the leg is not forgotten")
		}
		if !a.hearsLeg(t, up) || a.liveLegs() != 0 {
			t.Error("a leg of this node's own came back from the dead")
		}
		b.take(a.hand.since)
		b.ues.mu.Lock()
		b.hand.took = time.Now().Add(-lateLegTime - time.Second)
		b.ues.mu.Unlock()
		old := mustLeg(t, up)
		old.Answered = b.hand.took.Add(-time.Hour)
		old.Leg.Call.Answered = old.Answered
		if !b.hearsLeg(t, old.word(t, up)) || b.liveLegs() != 0 {
			t.Error("a leg from before this node had the address came back long after that")
		}
	})
	t.Run("of a leg that began while two nodes had the address", func(t *testing.T) {
		a, b, key := setUp(t)
		b.take(a.hand.since)
		b.ues.mu.Lock()
		b.hand.took = time.Now().Add(-lateLegTime - time.Second)
		b.ues.mu.Unlock()
		if b.hearsLeg(t, a.leg(key)) || b.liveLegs() != 1 {
			t.Error("it was not carried on by the one that keeps the address")
		}
	})
}

// TestTwoHoldersOfACall: two nodes that could not hear each other have both taken
// the address, and carry the same call. Neither ends it at the other when they hear
// each other again, and they do not go on answering each other. What the one says
// that keeps the address counts at a third node, whichever took it later.
func TestTwoHoldersOfACall(t *testing.T) {
	for _, later := range []bool{true, false} {
		t.Run(fmt.Sprintf("the later holder keeps it %v", later), func(t *testing.T) {
			_, e := callEdges(t, "a", "b", "c")
			a, b, c := e[0], e[1], e[2]
			a.take(0)
			key := a.answer(t, legID, "term")
			b.hearsLeg(t, a.leg(key))
			c.hearsLeg(t, a.leg(key))
			b.take(a.hand.since)
			for _, x := range []*sharedEdge{a, b} {
				x.shareLeg(key)
			}
			said := 0
			for _, first := range [][2]*sharedEdge{{a, b}, {b, a}} {
				for from, to := first[0], first[1]; ; from, to = to, from {
					c.hearsLeg(t, from.leg(key))
					if said++; !to.hearsLeg(t, from.leg(key)) || said > 10 {
						break
					}
					to.hand.TellLeg("of "+key, false)
				}
			}
			if said > 4 || a.liveLegs() != 1 || b.liveLegs() != 1 {
				t.Errorf("%d words, %d legs live at the one and %d at the other", said, a.liveLegs(), b.liveLegs())
			}
			keeps, gives := b, a
			if !later {
				keeps, gives = a, b
			}
			gives.LeavePhones(false)
			keeps.Calls.Update(key, func(c *calls.Call) { c.RxUpdate = "2001" })
			keeps.shareLeg(key)
			c.hearsLeg(t, keeps.leg(key))
			gives.hearsLeg(t, keeps.leg(key))
			for who, x := range map[string]*sharedEdge{"a third node": c, "the one that gave way": gives} {
				if l := x.hand.legs["of "+key]; !l.standing() || l.kept.Call.RxUpdate != "2001" {
					t.Errorf("%s has %+v of the call", who, l)
				}
			}
			if n := len(a.records()) + len(b.records()); n != 0 || keeps.liveLegs() != 1 || gives.liveLegs() != 0 {
				t.Errorf("%d records, %d legs live at the one that keeps the address, %d at the other", n, keeps.liveLegs(), gives.liveLegs())
			}
		})
	}
}

func mustLeg(t *testing.T, w word) *legRecord {
	t.Helper()
	var r legRecord
	if err := json.Unmarshal(w.data, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

// word is a record as another node would tell it, a moment after an earlier word.
func (r *legRecord) word(t *testing.T, after word) word {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return word{after.name, data, after.rev + 1, after.until}
}

// TestBearerFindsItsLeg: the policy server's answer comes when the leg has gone
// to another node, or the word of it when the leg is live there, or has ended.
func TestBearerFindsItsLeg(t *testing.T) {
	setUp := func(t *testing.T) (s *policyServer, a, b *sharedEdge, key string) {
		s, e := callEdges(t, "a", "b")
		e[0].take(0)
		return s, e[0], e[1], e[0].answer(t, legID, "term")
	}
	t.Run("answered when the address had gone", func(t *testing.T) {
		s, a, b, key := setUp(t)
		wait := make(chan struct{})
		s.holdOpen = wait
		a.askFor(key)
		b.hearsLeg(t, a.leg(key))
		a.LeavePhones(false)
		b.take(a.hand.since)
		close(wait)
		eventually(t, "the bearer in the record", func() bool { return strings.Contains(string(a.leg(key).data), `"bearer"`) })
		const sid = "a;1;1"
		b.hearsLeg(t, a.leg(key))
		eventually(t, "the bearer at the next node", func() bool { v, ok := b.rxMap.Load(sid); return ok && v == key })
		if is, _ := b.Calls.Snapshot(key); !is.Rx || is.RxInitial != "2001" || len(s.heard()) != 0 {
			t.Errorf("the leg has %+v, the policy server was told %q", is, s.heard())
		}
		b.Calls.End(key, 200, "", "ue")
		if said := s.heard(); len(said) != 1 || said[0] != "end "+sid+" from b" {
			t.Errorf("the policy server was told %q", said)
		}
	})
	t.Run("the word of it comes when the leg has ended", func(t *testing.T) {
		s, a, b, key := setUp(t)
		b.hearsLeg(t, a.leg(key))
		sid := a.ask(t, key) // it is lost before the others have heard of this
		eventually(t, "the bearer in the record", func() bool { return strings.Contains(string(a.leg(key).data), sid) })
		b.take(a.hand.since)
		b.Calls.End(key, 200, "", "ue")
		b.hearsLeg(t, a.leg(key))
		eventually(t, "the release", func() bool { return len(s.heard()) == 1 })
		b.hearsLeg(t, word{a.leg(key).name, a.leg(key).data, a.leg(key).rev + 1, a.leg(key).until})
		time.Sleep(20 * time.Millisecond)
		if said := s.heard(); len(said) != 1 || said[0] != "end "+sid+" from b" {
			t.Errorf("the policy server was told %q", said)
		}
	})
	t.Run("no other node has the leg", func(t *testing.T) {
		_, a, _, key := setUp(t)
		c, _ := a.Calls.Get(key)
		a.Calls.End(key, 200, "", "ue")
		if a.handOnBearer(key, c, nil, "a;1;1", "2001") {
			t.Error("the bearer of a call that is over was handed on")
		}
	})
}

// TestBearerThroughTheBSF: a bearer can be at a PCF that only the node knows that
// has asked for it, as the BSF named it there. The next node goes on with it by that
// node's word. What it finds on its own disk it does not believe.
func TestBearerThroughTheBSF(t *testing.T) {
	_, e := callEdges(t, "a")
	a := e[0]
	a.N5 = n5.New(n5.Config{BSF: "http://bsf.test"}, nil)
	const sid = "n5-1234567890abcdef12345678"
	b := &sharedBearer{Session: sid, Backend: "n5", Resource: "http://192.0.2.77:7777/npcf-policyauthorization/v1/app-sessions/s1"}
	s := &savedUE{UE: UE{RxSession: sid}, Backend: b.Backend, Resource: b.Resource}
	if a.restorePolicy(s, false) {
		t.Error("a session at any PCF was taken from the disk")
	}
	if !a.claimBearer(b) || a.N5.Resource(sid) != b.Resource {
		t.Error("the bearer of a call was not taken on")
	}
	a.forgetBearer(sid)
	if !a.restorePolicy(s, true) || a.N5.Sessions() != 1 {
		t.Error("the session of a phone was not taken on")
	}
}

// TestPCFAheadOfTheCall: the next node has just taken the address when the PCF says
// there that the bearer of a call is gone. The record of the call comes after that.
// The call ends all the same.
func TestPCFAheadOfTheCall(t *testing.T) {
	const pcf, sid = "http://pcf.test", "n5-1234567890abcdef12345678"
	_, e := callEdges(t, "a")
	a := e[0]
	a.Env.Cfg().PCSCF.Rx.PCF = pcf
	a.N5 = n5.New(n5.Config{PCF: pcf}, nil)
	a.N5.TakeOver(sid, pcf+"/npcf-policyauthorization/v1/app-sessions/s1")
	a.take(0)
	key := a.answer(t, legID, "term")
	a.Calls.Update(key, func(c *calls.Call) { c.Rx, c.Data["rx"] = true, sid })
	a.shareLeg(key)

	c := config.Default()
	c.PCSCF.Rx = config.Rx{Enabled: true, Interface: "n5", PCF: pcf, ReleaseOnAbort: true}
	b := New(core.NewEnv(c, slog.New(slog.DiscardHandler), nil, events.NewBus(64), calls.NewTable(64, "")), diameter.NewNode(diameter.Config{OriginHost: "b"}), nil)
	connect(t, b)
	b.ShareWith(Handover{Name: a.hand.Name, Tell: func([]string) {}, TellLeg: func(string, bool) {}})
	b.TakePhones(a.hand.since)
	w := a.leg(key)
	time.AfterFunc(50*time.Millisecond, func() { _, _ = b.KeepLeg(w.name, w.data, w.rev, w.until) })
	b.N5.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/n5/"+sid+"/terminate", strings.NewReader("{}")))
	eventually(t, "the end of the call", func() bool { return len(b.Calls.Recent(4, "")) == 1 })
	if got := b.Calls.Recent(4, "")[0]; got.EndedBy != "pcrf" || got.RxUpdate != "released" {
		t.Errorf("recorded as %+v", got)
	}
}

// TestEndsNoCallInDoubt: a process that has not run for a while may find that
// another node has its calls. The loss of a bearer ends a call only when it is
// certain that none has.
func TestEndsNoCallInDoubt(t *testing.T) {
	_, e := callEdges(t, "a")
	a := e[0]
	a.Env.Cfg().PCSCF.Rx.ReleaseOnAbort = true
	a.take(0)
	key := a.answer(t, legID, "term")
	sid := a.ask(t, key)
	var mu sync.Mutex
	sure := false
	a.hand.Sure = func() bool { mu.Lock(); defer mu.Unlock(); return sure }
	if a.MayEndCalls() || a.MayEnd(key) {
		t.Error("it may end calls")
	}
	a.onAbort(sid, 0)
	time.Sleep(100 * time.Millisecond)
	if a.liveLegs() != 1 {
		t.Fatal("the call was ended in doubt")
	}
	mu.Lock()
	sure = true
	mu.Unlock()
	eventually(t, "the end of the call", func() bool { return a.liveLegs() == 0 })

	key = a.answer(t, "another", "term")
	sid = a.ask(t, key)
	emergency := &calls.Call{Key: calls.Key("pcscf", "e", "orig"), CallID: "e", Function: "pcscf", Leg: "orig", FromTag: "from", Emergency: true}
	a.Calls.Start(emergency)
	a.Calls.Answer(emergency.Key, "to")
	lost := time.Now() // when a node was heard last that may have taken the address
	later := a.answer(t, "after that", "term")
	a.hand.MayHave = func(answered time.Time) bool { return answered.Before(lost) }
	if a.MayEnd(key) || !a.MayEnd(later) || !a.MayEnd(emergency.Key) {
		t.Errorf("it may end a call that another node can have: %v, one that it cannot have: %v, and an emergency call: %v", a.MayEnd(key), a.MayEnd(later), a.MayEnd(emergency.Key))
	}
	a.hand.LegsKept = func() bool { return false }
	if a.LeavePhones(false); !a.MayEnd(key) {
		t.Error("it may not end a call that has stayed with it, as the next node keeps none")
	}
	a.hand.LegsKept, a.hand.MayHave = nil, nil
	a.TakePhones(0)
	a.Calls.End(later, 200, "", "ue")
	a.Calls.End(emergency.Key, 200, "", "ue")

	mu.Lock()
	sure = false
	mu.Unlock()
	a.onAbort(sid, 0)
	time.Sleep(50 * time.Millisecond)
	a.LeavePhones(false) // the election has found another node with the address
	mu.Lock()
	sure = true
	mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	if len(a.records()) != 3 || a.StandbyLegs() != 1 {
		t.Errorf("%d calls ended, %d legs kept for the other node", len(a.records()), a.StandbyLegs())
	}
}

// TestLegsNotShared: nobody hears of an emergency call, or of one that is not
// answered yet, and both stay where they are when the address goes.
func TestLegsNotShared(t *testing.T) {
	_, e := callEdges(t, "a", "b")
	a, b := e[0], e[1]
	a.take(0)
	emergency := &calls.Call{Key: calls.Key("pcscf", "e", "orig"), CallID: "e", Function: "pcscf", Leg: "orig", FromTag: "from", Emergency: true}
	ringing := &calls.Call{Key: calls.Key("pcscf", "r", "orig"), CallID: "r", Function: "pcscf", Leg: "orig", FromTag: "from"}
	a.Calls.Start(emergency)
	a.Calls.Answer(emergency.Key, "to")
	a.Calls.Start(ringing)
	for _, c := range []*calls.Call{emergency, ringing} {
		a.shareLeg(c.Key)
		if w := a.leg(c.Key); w.data != nil {
			t.Errorf("told of %s: %s", c.Key, w.data)
		}
	}
	a.LeavePhones(false)
	if a.liveLegs() != 2 || a.StandbyLegs() != 0 {
		t.Errorf("%d legs left, %d kept for the next node", a.liveLegs(), a.StandbyLegs())
	}
	// A call that is answered when the address has gone is this node's own.
	a.Calls.Answer(ringing.Key, "to")
	a.shareLeg(ringing.Key)
	a.Calls.End(ringing.Key, 200, "", "ue")
	a.Calls.End(emergency.Key, 200, "", "ue")
	if len(a.legs) != 0 || len(a.records()) != 2 {
		t.Errorf("told of %d legs, recorded %d", len(a.legs), len(a.records()))
	}
	// Without the option nothing of this is there.
	b.hand, b.Calls.OnWritten = nil, nil
	key := b.answer(t, legID, "term")
	b.Calls.End(key, 200, "", "ue")
	if len(b.records()) != 1 || !b.MayEndCalls() || b.LegsEnding() || b.StandbyLegs() != 0 {
		t.Error("a P-CSCF that shares nothing does not behave as before")
	}
}

// audioAt gives an edge a relay on the address, and audioOf the audio of a leg
// there, as it comes from another node.
func (e *sharedEdge) audioAt(t *testing.T, at netip.Addr, ports int) *media.Relay {
	t.Helper()
	r, err := media.NewRelay([]media.Interface{{Bind: at}}, ports, ports+19, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.SetAnchors(map[string]media.Anchor{"builtin": r})
	t.Cleanup(func() {
		for _, s := range r.Sessions() {
			_, _ = r.Delete(context.Background(), s.Key)
		}
	})
	return r
}

func audioOf(t *testing.T, r *media.Relay, at netip.Addr, key, id string, port int) {
	t.Helper()
	err := r.Restore(media.Snapshot{Key: key, CallID: id, Incarnation: "0123456789abcdef0123456789abcdef", Addr: at, Answered: true,
		Streams: []media.StreamSnapshot{{Audio: true, Ports: [2]int{port, port + 2}}}})
	if err != nil {
		t.Fatal(err)
	}
	r.Activate(at)
}

// TestLegAndItsAudio: a leg that comes with the address takes the relay session
// that has come here before it, or comes after it, and lets go of it when it ends.
// One whose audio does not come is found: nobody else would end the call.
func TestLegAndItsAudio(t *testing.T) {
	at := netip.MustParseAddr("127.0.0.1")
	const port = 43600
	setUp := func(t *testing.T) (a, b *sharedEdge, r *media.Relay, key string, w word) {
		_, e := callEdges(t, "a", "b")
		a, b = e[0], e[1]
		a.take(0)
		key = calls.Key("pcscf", legID, "term")
		there := a.audioAt(t, at, port+100)
		audioOf(t, there, at, key, legID, port+100)
		a.answer(t, legID, "term")
		a.Calls.Update(key, func(c *calls.Call) { c.Media = "builtin" })
		a.shareLeg(key)
		return a, b, b.audioAt(t, at, port), key, a.leg(key)
	}
	none := func(t *testing.T, b *sharedEdge, r *media.Relay, key string) {
		t.Helper()
		if b.MediaLegOf(key) == nil || len(b.MuteLegs(0)) != 0 {
			t.Errorf("the leg has its audio: %v; without audio: %q", b.MediaLegOf(key) != nil, b.MuteLegs(0))
		}
		b.Calls.End(key, 200, "", "ue")
		if n, _ := r.RelayCounts(); n != 0 {
			t.Errorf("%d relay sessions left of a call that is over", n)
		}
	}
	t.Run("before the leg", func(t *testing.T) {
		_, b, r, key, w := setUp(t)
		b.hearsLeg(t, w)
		audioOf(t, r, at, key, legID, port)
		b.take(0)
		none(t, b, r, key)
	})
	t.Run("after the leg", func(t *testing.T) {
		_, b, r, key, w := setUp(t)
		b.hearsLeg(t, w)
		b.take(0)
		if got := b.MuteLegs(0); !slices.Equal(got, []string{key}) || len(b.MuteLegs(time.Minute)) != 0 {
			t.Errorf("the legs without audio are %q at once, and %q after a minute", got, b.MuteLegs(time.Minute))
		}
		audioOf(t, r, at, key, legID, port)
		b.MediaCame([]string{"scscf|another|orig", key})
		none(t, b, r, key)
	})
	t.Run("after a request in the call", func(t *testing.T) {
		_, b, r, key, w := setUp(t)
		b.hearsLeg(t, w)
		b.TakePhones(0)
		b.carryOn(key) // the relay has not been told of the address yet
		audioOf(t, r, at, key, legID, port)
		b.serveCalls(b.hand.turn)
		none(t, b, r, key)
	})
	t.Run("that comes back", func(t *testing.T) {
		a, b, _, key, w := setUp(t)
		there := a.Anchor("builtin").(*media.Relay)
		a.mediaHere(key)
		b.hearsLeg(t, w)
		a.LeavePhones(false)
		there.Standby(at)
		b.take(a.hand.since)
		b.LeavePhones(false)
		a.TakePhones(b.hand.since)
		there.Activate(at)
		a.serveCalls(a.hand.turn)
		if n, _ := there.RelayCounts(); n != 1 {
			t.Fatal("the audio of the call ended when it came back")
		}
		none(t, a, there, key)
	})
	t.Run("at the node after the next one", func(t *testing.T) {
		_, b, _, key, w := setUp(t)
		b.hearsLeg(t, w)
		b.take(0)
		b.shareLeg(key)
		b.LeavePhones(false)
		for what, s := range map[string]*sharedLeg{"told": mustLeg(t, b.leg(key)).Leg, "kept": b.hand.legs["of "+key].kept} {
			if !s.Relayed {
				t.Errorf("what is %s of the leg does not say that its audio is missing", what)
			}
		}
	})
	t.Run("with a leg that comes after the address", func(t *testing.T) {
		_, b, r, key, w := setUp(t)
		audioOf(t, r, at, key, legID, port)
		b.take(0)
		// What a leg needs once it is here waits for others. Nobody else's record
		// has to wait for that.
		b.hand.tying.Lock()
		b.hearsLeg(t, w)
		if b.liveLegs() != 1 {
			t.Error("the leg is not live yet")
		}
		b.hand.tying.Unlock()
		eventually(t, "the leg's audio", func() bool { return b.MediaLegOf(key) != nil })
		none(t, b, r, key)
	})
	t.Run("of a call that ends before it is tied to it", func(t *testing.T) {
		_, b, r, key, w := setUp(t)
		b.hearsLeg(t, w)
		b.TakePhones(0)
		audioOf(t, r, at, key, legID, port)
		b.MediaCame([]string{key})
		b.hand.tying.Lock()
		served := make(chan struct{})
		go func() { defer close(served); b.serveCalls(b.hand.turn) }()
		eventually(t, "the leg", func() bool { return b.liveLegs() == 1 })
		b.Calls.End(key, 200, "", "ue")
		b.hand.tying.Unlock()
		<-served
		if n, _ := r.RelayCounts(); n != 0 {
			t.Errorf("%d relay sessions left of a call that is over", n)
		}
	})
	t.Run("of a call that ended as its node was lost", func(t *testing.T) {
		a, b, r, key, _ := setUp(t)
		wait := make(chan struct{})
		defer close(wait)
		a.Calls.OnCleanup(key, func(*calls.Call) { <-wait })
		go a.Calls.End(key, 200, "", "ue")
		eventually(t, "the word that it has ended", func() bool { return strings.Contains(string(a.leg(key).data), `"state":"ended"`) })
		b.hearsLeg(t, a.leg(key))
		audioOf(t, r, at, key, legID, port)
		b.take(0)
		b.settleEnded(time.Now().Add(b.endedWait() + time.Second))
		if n, _ := r.RelayCounts(); n != 0 || len(b.records()) != 1 {
			t.Errorf("%d relay sessions left, %d records", n, len(b.records()))
		}
	})
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("of a call that ended where the address was no more, late %v", late), func(t *testing.T) {
			a, b, r, key, w := setUp(t)
			b.hearsLeg(t, w)
			b.TakePhones(0)
			if !late {
				audioOf(t, r, at, key, legID, port)
			}
			a.Calls.End(key, 200, "", "ue")
			b.hearsLeg(t, a.leg(key))
			if late {
				audioOf(t, r, at, key, legID, port)
				b.MediaCame([]string{key})
			}
			b.serveCalls(b.hand.turn)
			eventually(t, "the end of the relay session", func() bool { n, _ := r.RelayCounts(); return n == 0 })
			if b.liveLegs() != 0 || len(b.records()) != 0 {
				t.Errorf("%d legs live, %d records", b.liveLegs(), len(b.records()))
			}
		})
	}
	t.Run("final record first after audio", func(t *testing.T) {
		a, b, r, key, _ := setUp(t)
		if a.mediaHere(key) == nil {
			t.Fatal("the original holder did not tie the audio to its leg")
		}
		a.Calls.End(key, 200, "", "ue")
		final := a.leg(key)
		if mustLeg(t, final).Leg != nil || len(a.records()) != 1 {
			t.Fatal("the original holder did not finish the call")
		}
		// The new holder has the relay copy. It has never heard of
		// the leg: only the final word survived the loss of the old holder.
		b.take(0)
		audioOf(t, r, at, key, legID, port)
		b.MediaCame([]string{key})
		if _, ok := r.ActiveToken(key); !ok {
			t.Fatal("the audio ended before the final record")
		}
		b.hearsLeg(t, final)
		eventually(t, "the final record to release the orphaned audio and ports", func() bool {
			n, free, total, _ := r.Capacity()
			return n == 0 && free == total
		})
		if b.liveLegs() != 0 || len(b.records()) != 0 {
			t.Fatal("the new holder reopened or recorded a finished call")
		}
	})
	t.Run("final record before audio of a different generation", func(t *testing.T) {
		a, b, r, key, _ := setUp(t)
		a.Calls.End(key, 200, "", "ue")
		w := a.leg(key)
		final := mustLeg(t, w)
		if final.Audio == nil {
			t.Fatal("missing generation on final record")
		}
		final.Audio.Incarnation = "abcdef0123456789abcdef0123456789"
		b.hearsLeg(t, final.word(t, w))
		b.take(0)
		audioOf(t, r, at, key, legID, port)
		b.MediaCame([]string{key})
		if _, ok := r.ActiveToken(key); !ok {
			t.Fatal("old final record released a new generation")
		}
	})
	t.Run("mismatched final record cannot detach a live leg", func(t *testing.T) {
		a, b, r, key, before := setUp(t)
		b.hearsLeg(t, before)
		audioOf(t, r, at, key, legID, port)
		b.take(0)
		a.Calls.End(key, 200, "", "ue")
		w := a.leg(key)
		final := mustLeg(t, w)
		current, ok := r.ActiveToken(key)
		if !ok || final.Audio == nil || current != *final.Audio {
			t.Fatal("incorrect relay generation on final record")
		}
		for _, alter := range []func(*legRecord){
			func(x *legRecord) { x.Audio.Key = calls.Key("pcscf", legID, "orig") },
			func(x *legRecord) { x.Audio.Key = calls.Key("scscf", legID, "term") },
			func(x *legRecord) { x.Audio.CallID = "other" },
			func(x *legRecord) { x.Audio.Incarnation = "" },
			func(x *legRecord) { x.Audio.Addr = netip.Addr{} },
			func(x *legRecord) { x.Leg = mustLeg(t, before).Leg },
		} {
			bad := mustLeg(t, w)
			alter(bad)
			msg := bad.word(t, w)
			if _, err := b.KeepLeg(msg.name, msg.data, msg.rev, msg.until); err == nil {
				t.Fatalf("accepted invalid audio in %s", msg.data)
			}
		}
		final.Audio.Incarnation = "abcdef0123456789abcdef0123456789"
		b.hearsLeg(t, final.word(t, w))
		if b.liveLegs() != 1 || b.MediaLegOf(key) == nil {
			t.Fatal("a different generation detached the live leg")
		}
		b.hearsLeg(t, w)
		eventually(t, "the matching generation to end", func() bool { return r.FreePorts() == r.PortPairs() })
	})
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy final record, known leg %t", known), func(t *testing.T) {
			a, b, r, key, before := setUp(t)
			if known {
				b.hearsLeg(t, before)
			}
			b.take(0)
			audioOf(t, r, at, key, legID, port)
			a.Calls.End(key, 200, "", "ue")
			w := a.leg(key)
			old := mustLeg(t, w)
			old.Audio = nil
			b.hearsLeg(t, old.word(t, w))
			if !known {
				if _, ok := r.ActiveToken(key); !ok {
					t.Fatal("a nameless final record released an unknown leg")
				}
				b.hearsLeg(t, w) // a current peer still knows the generation
			}
			eventually(t, "the known audio to end", func() bool { return r.FreePorts() == r.PortPairs() })
		})
	}
	t.Run("of a call that had none at the relay", func(t *testing.T) {
		_, b, _, _, w := setUp(t)
		r := mustLeg(t, w)
		if !r.Leg.Relayed {
			t.Error("the record does not say that the relay has the audio")
		}
		r.Leg.Relayed = false
		b.hearsLeg(t, r.word(t, w))
		b.take(0)
		if got := b.MuteLegs(0); b.liveLegs() != 1 || len(got) != 0 {
			t.Errorf("%d legs live, %q taken for silent", b.liveLegs(), got)
		}
	})
}

// TestHangUpsForgotten: a hang-up of a call that the edge has no record of is kept for a
// minute, as the record may still come, and not for longer.
func TestHangUpsForgotten(t *testing.T) {
	_, e := callEdges(t, "a")
	a := e[0]
	a.take(0)
	a.missBye("pcscf|"+legID+"|orig", legRequest("from", "to"), "ue")
	for _, tc := range []struct {
		after time.Duration
		kept  int
	}{{missedByeKept - time.Second, 1}, {missedByeKept + time.Second, 0}} {
		if a.sweepShared(time.Now().Add(tc.after)); len(a.hand.byes) != tc.kept {
			t.Errorf("%v later: %d hang-ups kept, want %d", tc.after, len(a.hand.byes), tc.kept)
		}
	}
}

// TestAckAfterTheAddress: the ACK of a change that the node before had passed on is
// the first that comes. The phone is shown no more by it than by any other request.
func TestAckAfterTheAddress(t *testing.T) {
	_, e := callEdges(t, "a", "b")
	a, b := e[0], e[1]
	a.take(0)
	key := a.answer(t, legID, "term")
	b.hearsLeg(t, a.leg(key))
	b.TakePhones(a.hand.since)
	b.register("198.51.100.7:5060", "sip:bob@198.51.100.7:5060", "bob@ims.test", 600)
	b.Node.E.SetCore([]netip.Prefix{netip.MustParsePrefix("192.0.2.20/32")})
	ack := legRequest("from", "to")
	ack.Method = sip.MethodAck
	ack.Set(sip.HdrCallID, legID)
	ack.Set(sip.HdrFrom, `"+447700900123" <sip:+447700900123@ims.test>;tag=from`)
	ack.Recv = &sip.RecvInfo{Src: netip.MustParseAddrPort("192.0.2.20:6060")}
	ours, err := sip.ParseAddr("<sip:192.0.2.10:5060;lr;term>")
	if err != nil {
		t.Fatal(err)
	}
	out := &proxy.Ack{Node: b.Node, In: ack, Out: ack.Clone(), PoppedRoutes: []sip.Addr{ours}}
	b.OnAck(out)
	if from := out.Out.Get(sip.HdrFrom); strings.Contains(from, "447700900123") || b.liveLegs() != 1 {
		t.Errorf("the phone is shown %q, %d legs live", from, b.liveLegs())
	}
}

// TestReservationBetweenClocks: where more than one policy server is in use, a
// bearer changes only for the registration that it was asked for. The next node may
// have that registered a little earlier than the node before had: a node whose
// clock is slow takes nothing for later than now.
func TestReservationBetweenClocks(t *testing.T) {
	const contact, impi = "sip:bob@198.51.100.7:5060", "bob@ims.test"
	_, e := callEdges(t, "a", "b")
	a, b := e[0], e[1]
	// registered sets when an edge has the phone registered.
	registered := func(e *sharedEdge, at time.Time) (owner policyBinding) {
		e.ues.mu.Lock()
		defer e.unlockUEs()
		u := e.ues.byContact[contactKey(contact)]
		u.Registered = at
		e.ues.changedLocked(u)
		return bindingOf(u)
	}
	a.take(0)
	a.register("198.51.100.7:5060", contact, impi, 600)
	at := time.Now().Add(2 * time.Second) // by a clock that is fast
	owner := registered(a, at)
	key := a.answer(t, legID, "term")
	a.Calls.Update(key, func(c *calls.Call) { c.Data["rx"], c.Data["rx_owner"] = "a;1;1", owner })
	a.shareLeg(key)
	b.hears(t, a.toldOf("of "+impi))
	b.hearsLeg(t, a.leg(key))
	b.take(a.hand.since)
	if u := b.reservedFor(key); u == nil || u.IMPI != impi || u.Registered.Equal(at) {
		t.Errorf("the bearer is %+v's at the next node", u)
	}
	registered(b, at.Add(registeredApart+time.Second))
	registered(a, at.Add(time.Millisecond))
	if a.reservedFor(key) != nil || b.reservedFor(key) != nil {
		t.Error("the bearer goes on with another registration")
	}
}

// TestRxNames: a session is ended, and its audio changed, in the name that has
// opened it, as long as the node with that name is there. Else the next node
// tries it in its own name. If the policy server does not take that, the session
// is owed.
func TestRxNames(t *testing.T) {
	for _, strict := range []bool{false, true} {
		for _, there := range []bool{true, false} {
			t.Run(fmt.Sprintf("strict %v, the node with the name is there %v", strict, there), func(t *testing.T) {
				s, e := callEdges(t, "a", "b")
				a, b := e[0], e[1]
				s.strict = strict
				a.take(0)
				key := a.answer(t, legID, "term")
				sid := a.ask(t, key)
				eventually(t, "the bearer in the record", func() bool { return strings.Contains(string(a.leg(key).data), sid) })
				b.hearsLeg(t, a.leg(key))
				var owed []string
				b.hand.Owe = func(sid string) { owed = append(owed, sid) }
				b.hand.Through = func(ctx context.Context, name string, ask RxAsk) (rx.Result, error) {
					if raw, err := json.Marshal(ask); err != nil || json.Unmarshal(raw, &ask) != nil || name != "a" {
						t.Errorf("asked %q for %s, %v", name, raw, err)
					}
					if !there {
						return rx.Result{}, context.DeadlineExceeded
					}
					return a.SpeakRx(ctx, ask)
				}
				a.LeavePhones(false)
				b.take(a.hand.since)
				sdp := func(ip string) []byte { return bearerTestSDP(netip.MustParseAddr(ip), 50010) }
				b.aar(key, nil, "", sdp("198.51.100.7"), sdp("192.0.2.10"), true, sid)
				updated := func() string { c, _ := b.Calls.Snapshot(key); return c.RxUpdate }
				eventually(t, "the answer to the update", func() bool { return updated() != "" && updated() != "pending" })
				b.Calls.End(key, 200, "", "ue")
				from, want := "a", []string{"update a;1;1 from a", "end a;1;1 from a"}
				switch {
				case !there && !strict:
					from, want = "b", []string{"update a;1;1 from b", "end a;1;1 from b"}
				case !there:
					from, want = "nobody", []string{"end of an unknown session a;1;1 from b"}
				}
				if got := s.heard(); !slices.Equal(got, want) {
					t.Errorf("the policy server was told %q, want %q", got, want)
				}
				if (len(owed) == 1) != (from == "nobody") {
					t.Errorf("owed: %q", owed)
				}
				if b.Opened(sid) || !a.Opened(sid) {
					t.Error("the session is taken for one of another name")
				}
				if _, err := b.SpeakRx(t.Context(), RxAsk{Session: sid}); err == nil {
					t.Error("a node speaks in a name that is not its own")
				}
			})
		}
	}
}

// TestLossToldToTheOpener: the policy server tells the name that opened a session
// that its bearer is gone. The node with that name passes it on to the one that
// has the call, and that one ends the call.
func TestLossToldToTheOpener(t *testing.T) {
	_, e := callEdges(t, "a", "b")
	a, b := e[0], e[1]
	b.Env.Cfg().PCSCF.Rx.ReleaseOnAbort = true
	a.take(0)
	key := a.answer(t, legID, "term")
	sid := a.ask(t, key)
	eventually(t, "the bearer in the record", func() bool { return strings.Contains(string(a.leg(key).data), sid) })
	b.hearsLeg(t, a.leg(key))
	passed := 0
	a.hand.Lost = func(sid string, cause uint32) { passed++; b.PolicyLost(sid, cause) }
	a.hand.took = time.Now().Add(-lateRecordWait) // nothing is on its way any more
	a.onAbort("a;1;99", 0)
	if passed != 0 {
		t.Error("the node with the address passed on a session that it does not know")
	}
	a.LeavePhones(false)
	b.TakePhones(a.hand.since)
	time.AfterFunc(50*time.Millisecond, func() { b.serveCalls(b.hand.turn) })
	a.onAbort("b;1;5", 0)
	a.onAbort(sid, 0) // before that one has gone through the calls that came with the address
	if passed != 1 {
		t.Errorf("passed on %d times", passed)
	}
	eventually(t, "the end of the call", func() bool { return len(b.records()) == 1 })
	if c := b.records()[0]; c.EndedBy != "pcrf" || c.RxUpdate != "released" {
		t.Errorf("recorded as %+v", c)
	}

	// The node with the name takes the address back, and is told before it has
	// gone through the calls.
	a.Env.Cfg().PCSCF.Rx.ReleaseOnAbort = true
	b.LeavePhones(false)
	a.take(b.hand.since)
	sid = a.ask(t, a.answer(t, "another", "term"))
	a.LeavePhones(false)
	a.TakePhones(b.hand.since)
	time.AfterFunc(50*time.Millisecond, func() { a.serveCalls(a.hand.turn) })
	a.onAbort(sid, 0)
	eventually(t, "the end of the other call", func() bool { return len(a.records()) == 1 })
	if passed != 1 {
		t.Error("a node with the address passed on what it was told")
	}
}

// TestLegRecordForms: a record that this version cannot read, or that is not of
// the leg that it is named for, is refused.
func TestLegRecordForms(t *testing.T) {
	_, e := callEdges(t, "a", "b")
	a, b := e[0], e[1]
	a.take(0)
	w := a.leg(a.answer(t, legID, "term"))
	other := w
	other.name = "of another"
	of := func(change func(r *legRecord)) word { r := mustLeg(t, w); change(r); return r.word(t, w) }
	for what, bad := range map[string]word{
		"nothing": {name: w.name}, "no record": {name: w.name, data: []byte("[]")}, "another leg's": other,
		"of a later form": of(func(r *legRecord) { r.Version = 9 }), "without a time": of(func(r *legRecord) { r.Answered = time.Time{} }),
		"of another function": of(func(r *legRecord) { r.Leg.Call.Function = "scscf" }), "with two times": of(func(r *legRecord) { r.Leg.Call.Answered = time.Now() }),
	} {
		if _, err := b.KeepLeg(bad.name, bad.data, bad.rev, w.until); err == nil {
			t.Errorf("a record that is %s was kept", what)
		}
	}
	if len(b.hand.legs) != 0 {
		t.Errorf("%d legs kept", len(b.hand.legs))
	}
	if _, _, ok := b.LegRecord(w.name); ok {
		t.Error("a node that stands by has a record of a leg that it does not know")
	}
	b.hearsLeg(t, w)
	if _, _, ok := b.LegRecord(w.name); ok {
		t.Error("a node that stands by speaks for the one that has the leg")
	}
}
