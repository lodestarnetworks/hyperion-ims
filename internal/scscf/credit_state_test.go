package scscf

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ro"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// ccr is a credit request as the OCS got it.
type ccr struct {
	Session            string
	Type, Number, Used uint32
	Repeat             bool
}

func (r ccr) String() string {
	s := fmt.Sprintf("%s%d used %d", map[uint32]string{ro.Initial: "I", ro.Update: "U", ro.Termination: "T"}[r.Type], r.Number, r.Used)
	if r.Repeat {
		s += " again"
	}
	return s
}

// ocs is an OCS that grants what answer says, and says nothing for a code 0.
type ocs struct {
	mu     sync.Mutex
	got    []ccr
	adjust func(*d.Message)
	answer func(r ccr) (code, grant uint32, final bool)
}

func (o *ocs) seen() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for _, r := range o.got {
		out = append(out, r.String())
	}
	return out
}

// creditSCSCF is an S-CSCF with nothing but calls and a connection to an OCS.
func creditSCSCF(t *testing.T, o *ocs) *SCSCF {
	t.Helper()
	srv := d.NewNode(d.Config{OriginHost: "ocs.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: slog.New(slog.DiscardHandler)})
	srv.Handle(ro.App, d.CmdCreditControl, func(ctx context.Context, _ *d.Peer, m *d.Message) *d.Message {
		r := ccr{Session: m.Str(d.SessionID), Type: m.U32(d.CCRequestType), Number: m.U32(d.CCRequestNumber), Repeat: m.Flags&d.FlagRetransmitted != 0}
		if ms := m.Find(d.MultipleServicesCreditCtrl); ms != nil {
			r.Used = ms.Child(d.UsedServiceUnit).Child(d.CCTime).Uint32()
		}
		o.mu.Lock()
		o.got = append(o.got, r)
		code, grant, final := o.answer(r)
		o.mu.Unlock()
		if code == 0 {
			<-ctx.Done()
			return nil
		}
		mscc := []*d.AVP{d.ResultCode.U32(code), d.GrantedServiceUnit.Group(d.CCTime.U32(grant))}
		if final {
			mscc = append(mscc, d.FinalUnitIndication.Group(d.FinalUnitAction.U32(0)))
		}
		answer := m.Answer().Add(d.AuthApplicationID.U32(d.AppCreditControl), d.CCRequestType.U32(r.Type),
			d.CCRequestNumber.U32(r.Number), d.MultipleServicesCreditCtrl.Group(mscc...)).Result(d.ResultSuccess)
		if o.adjust != nil {
			o.adjust(answer)
		}
		return answer
	})
	addr, err := srv.Listen("tcp", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	cfg := config.Default()
	cfg.SCSCF.Charging = config.Charging{Enabled: true, Interim: config.D(time.Hour), FailPolicy: "continue"}
	cfg.Diameter.RequestTimeout = config.D(100 * time.Millisecond)
	table := calls.NewTable(16, "")
	n := d.NewNode(d.Config{OriginHost: "scscf.test", OriginRealm: "test", RequestTimeout: 100 * time.Millisecond, Logger: slog.New(slog.DiscardHandler),
		Peers: []d.PeerConfig{{Host: "ocs.test", Realm: "test", Address: addr.String(), Transport: "tcp", Connect: true}}})
	n.Advertise(ro.App)
	n.Start()
	t.Cleanup(func() { n.Close(context.Background()); srv.Close(context.Background()) })
	waitCredit(t, "the OCS connected", func() bool { return n.OpenPeers() == 1 })
	return &SCSCF{Env: core.NewEnv(cfg, slog.New(slog.DiscardHandler), nil, events.NewBus(16), table), Ro: &ro.Client{Node: n, DestRealm: "test"},
		CreditSettle: 20 * time.Millisecond}
}

func waitCredit(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited 10 s for %s", what)
		}
	}
}

const creditKey = "scscf|credit-call|orig"

// takeOver makes a leg answered a while ago live here, with its credit session.
func takeOver(s *SCSCF, ago time.Duration, st CreditState) {
	st.Session, st.Served, st.Called = "scscf-gone;1;2", "sip:a@test", "+441"
	raw, _ := json.Marshal(st) // as it comes from the other nodes
	var got CreditState
	_ = json.Unmarshal(raw, &got)
	now := time.Now().UTC()
	s.CarryOn(SharedLeg{Credit: &got, Call: calls.Call{Key: creditKey, CallID: "credit-call", Function: "scscf", Leg: "orig", State: "answered",
		Created: now.Add(-ago), Answered: now.Add(-ago), Charged: true, Adopted: true}}, true)
}

func check(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: the OCS got %v, want %v", what, got, want)
	}
}

// TestCreditTakenOver: a node that takes a charged call over reports the time
// used since the last report in the same session, with numbers not used yet,
// when the grant runs out and when the call ends.
func TestCreditTakenOver(t *testing.T) {
	o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 3600, false }}
	s := creditSCSCF(t, o)
	takeOver(s, 100*time.Second+500*time.Millisecond, CreditState{Next: 2, Reported: 60, Granted: 40, At: time.Now().Add(-40 * time.Second)})
	waitCredit(t, "an update", func() bool { return len(o.seen()) == 1 })
	s.Calls.End(creditKey, 200, "", "caller")
	check(t, "a grant used up", o.seen(), "U3 used 40", "T4 used 0")
	if o.got[0].Session != "scscf-gone;1;2" || o.got[1].Session != o.got[0].Session {
		t.Errorf("sessions %q and %q", o.got[0].Session, o.got[1].Session)
	}
}

// TestCreditReportRepeated: the node that failed had sent a report and died
// before the answer. The report goes out again as it was, marked as a repeat,
// before anything else, whether the credit or the call ends first.
func TestCreditReportRepeated(t *testing.T) {
	for _, hangUp := range []bool{false, true} {
		o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 3600, false }}
		s := creditSCSCF(t, o)
		if hangUp {
			s.CreditSettle = time.Hour
		}
		takeOver(s, 100*time.Second+500*time.Millisecond, CreditState{Next: 3, Reported: 30, Granted: 40, At: time.Now().Add(-60 * time.Second),
			Open: &usageReport{Number: 2, Used: 30}})
		if !hangUp {
			waitCredit(t, "the repeat", func() bool { return len(o.seen()) == 1 })
			waitCredit(t, "its answer", func() bool { return s.Calls.Value(creditKey, "ro").(*roSession).state().Open == nil })
		}
		s.Calls.End(creditKey, 200, "", "caller")
		check(t, fmt.Sprintf("hung up first %v", hangUp), o.seen(), "U2 used 30 again", "T4 used 40")
	}
}

// TestCreditReportUnanswered: a report the OCS does not answer goes out again
// with its own number at the next step. Used time is neither lost nor counted
// twice, and when the OCS stays silent to the end it is left out.
func TestCreditReportUnanswered(t *testing.T) {
	for _, silent := range []int{1, 9} {
		misses := 0
		o := &ocs{answer: func(r ccr) (uint32, uint32, bool) {
			if r.Type == ro.Update && misses < silent {
				misses++
				return 0, 0, false
			}
			return d.ResultSuccess, 3600, false
		}}
		s := creditSCSCF(t, o)
		s.Calls.Start(&calls.Call{Key: creditKey, CallID: "credit-call", Function: "scscf", Leg: "orig"})
		rs := &roSession{id: "s", leg: creditKey, number: 1, granted: 3600}
		s.Calls.Update(creditKey, func(c *calls.Call) { c.Data["ro"] = rs })
		s.Calls.OnCleanup(creditKey, func(c *calls.Call) { s.chargeStop(rs, c) })
		s.Calls.Answer(creditKey, "t")
		rs.answered, rs.grantedAt = time.Now().Add(-10050*time.Millisecond), time.Now()
		s.chargeUpdate(rs)
		if st := rs.state(); st.Open == nil || st.Reported != 0 || st.Next != 2 {
			t.Fatalf("after no answer: %+v", st)
		}
		s.Calls.End(creditKey, 200, "", "caller")
		check(t, fmt.Sprintf("%d answers lost", silent), o.seen(), "U1 used 10", "U1 used 10 again", "T2 used 0")
	}
}

// TestCreditOneOwner: a node charges a call by itself only while it is the one
// to do so: not without a majority, not as a guest, and not once another node
// has the leg. Whoever closes the call closes the session, once.
func TestCreditOneOwner(t *testing.T) {
	o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 3600, false }}
	s := creditSCSCF(t, o)
	asked := make(chan bool, 16)
	s.MayCharge = func(adopted bool) bool { asked <- adopted; return false }
	used := CreditState{Next: 1, Granted: 5, At: time.Now().Add(-20 * time.Second)}
	takeOver(s, 20*time.Second+500*time.Millisecond, used)
	if !<-asked {
		t.Error("the leg was not said to be taken over")
	}
	time.Sleep(20 * time.Millisecond)
	check(t, "without a majority", o.seen())
	s.Calls.End(creditKey, 200, "", "caller")
	check(t, "hung up without a majority", o.seen(), "T2 used 20")

	s.MayCharge = nil
	s.CreditSettle = 100 * time.Millisecond
	takeOver(s, 20*time.Second, used)
	live, _ := s.Calls.Get(creditKey)
	s.Calls.Yield(creditKey, live, "other")
	time.Sleep(250 * time.Millisecond)
	check(t, "as a guest", o.seen(), "T2 used 20")
	s.LeaveCredit(creditKey)
	s.Calls.End(creditKey, 200, "", "caller")
	check(t, "ended as a guest", o.seen(), "T2 used 20")
}

// TestCreditReclaimed: another node charged the call for a while, as it could
// not see this one. This one goes on from there.
func TestCreditReclaimed(t *testing.T) {
	o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 3600, false }}
	s := creditSCSCF(t, o)
	s.CreditSettle = time.Hour
	takeOver(s, 100*time.Second+500*time.Millisecond, CreditState{Next: 1, Reported: 0, Granted: 3600, At: time.Now()})
	mine := s.Calls.Value(creditKey, "ro").(*roSession).state()
	s.ReclaimCredit(creditKey, &CreditState{Session: "another", Next: 9, Reported: 90})
	s.ReclaimCredit(creditKey, &CreditState{Session: mine.Session, Next: 1, Reported: 90})
	if st := s.Calls.Value(creditKey, "ro").(*roSession).state(); st.Next != mine.Next || st.Reported != 0 {
		t.Errorf("took over an older or another session: %+v", st)
	}
	s.ReclaimCredit(creditKey, &CreditState{Session: mine.Session, Next: 7, Reported: 90, Granted: 60, At: time.Now()})
	s.Calls.End(creditKey, 200, "", "caller")
	check(t, "reclaimed", o.seen(), "T8 used 10")
}

// TestCreditOfACallThatHasEndedGoesBack: a caller gives up, or this server stops,
// while the OCS is being asked for credit. The session that it opens is closed
// again.
func TestCreditOfACallThatHasEndedGoesBack(t *testing.T) {
	o := &ocs{}
	s := creditSCSCF(t, o)
	o.mu.Lock()
	o.answer = func(r ccr) (uint32, uint32, bool) {
		if r.Type == ro.Initial {
			s.Calls.End(creditKey, 487, "Cancelled", "caller")
		}
		return d.ResultSuccess, 600, false
	}
	o.mu.Unlock()
	s.Calls.Start(&calls.Call{Key: creditKey, CallID: "credit-call", Function: "scscf", Leg: "orig"})
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "tel:+441", Headers: []sip.Header{{Name: sip.HdrCallID, Value: "credit-call"}}}
	s.chargeStart(&proxy.Request{In: in, Ctx: t.Context()}, creditKey, "sip:a@test", "+441")
	waitCredit(t, "the session closed", func() bool { return slices.Equal(o.seen(), []string{"I0 used 0", "T1 used 0"}) })
}
