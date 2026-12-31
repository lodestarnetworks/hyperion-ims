package app

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestMaintenanceLiveCall keeps the same RTP sockets and sequence space
// while a second call is refused at the P-CSCF. Nothing is force-released.
func TestMaintenanceLiveCall(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMSWith(t, hss, func(c *config.Config) {
		c.PCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 33000, 33999
	}, nil)
	timers := a.TL.Timers()
	timers.Linger = 500 * time.Millisecond
	a.TL.SetTimers(timers)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	x, y := rtpSocket(t), rtpSocket(t)
	alice.MediaPort = x.LocalAddr().(*net.UDPAddr).Port
	offers := make(chan []byte, 4)
	bob.SetOnInvite(func(_ *ua.Dialog, m *sip.Message) (int, []byte) {
		offers <- m.Body
		return 200, bob.SDP(y.LocalAddr().(*net.UDPAddr).Port)
	})
	const dest = "tel:+447700900102"
	for round := range 2 {
		d, answer, err := alice.Call(ctx, dest)
		if err != nil || answer.StatusCode != 200 {
			t.Fatalf("call %d: %v", round, err)
		}
		var offer []byte
		select {
		case offer = <-offers:
		case <-ctx.Done():
			t.Fatal("callee did not see the offer")
		}
		toBob, toAlice := sdpTarget(t, answer.Body), sdpTarget(t, offer)
		var seq uint16
		rtpBetween(t, x, y, toBob, toAlice, 12, &seq)
		if round == 0 {
			s, ok := a.SetMaintenance(true, a.Maintenance().Expected, "operator")
			if !ok || s.Quiet || s.ActiveLegs != 4 || s.AnsweredLegs != 4 || s.ActiveRelays != 2 || s.InviteTransactions < 1 {
				t.Fatalf("live call %+v", s)
			}
			if d2, r, err := alice.Call(ctx, dest); err == nil || d2 != nil || r == nil || r.StatusCode != 503 {
				t.Fatalf("second setup %v %v", err, r)
			}
			if err := bob.Register(ctx, 600); err != nil {
				t.Fatal("registration refresh", err)
			}
			if s := a.Maintenance(); s.Quiet || s.ActiveLegs != 4 || s.ActiveRelays != 2 || s.Rejected != 1 {
				t.Fatalf("unexpected drain: %+v", s)
			}
		}
		rtpBetween(t, x, y, toBob, toAlice, 12, &seq)
		if bye, err := alice.Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
			t.Fatalf("release: %v", err)
		}
		eventuallyApp(t, "local transactions and records", func() bool {
			s := a.Maintenance()
			return s.InviteTransactions == 0 && s.ActiveLegs == 0 && s.ActiveRelays == 0 && s.PendingRecords == 0 && !s.RecordsDegraded && s.Quiet == (round == 0)
		})
		n, media := 0, 0
		for _, c := range a.Calls.Recent(20, "") {
			if c.CallID != d.CallID {
				continue
			}
			n++
			if c.State != "ended" {
				t.Fatalf("failed leg %s", c.Leg)
			}
			if c.Function == "pcscf" && c.MediaStats != nil && c.MediaStats.FromCaller.Packets == 24 && c.MediaStats.FromCallee.Packets == 24 {
				media++
			}
		}
		if n != 4 || media != 2 {
			t.Fatalf("%d leg records, %d complete media records", n, media)
		}
		t.Logf("round=%d four released legs, two anchors, 24 packets each way, quiet=%t", round, a.Maintenance().Quiet)
		if round == 0 {
			if s, ok := a.SetMaintenance(false, a.Maintenance().Expected, "operator"); !ok || s.Draining || s.Quiet {
				t.Fatalf("resume %+v", s)
			}
		}
	}
}

// Simulate a slow local rating helper. BYE and call record completion
// must not be mistaken for acknowledgement of the final duration.
func TestMaintenanceWaitsForSettlement(t *testing.T) {
	dir := t.TempDir()
	const helper = `case "$1" in
    authorize) printf 'ALLOW\tfixture\t0\n';;
    complete) test -f "$0/allow" || exit 1
              echo "$3" >> "$0/seconds"; echo OK;;
    esac`
	a, newUE, _ := tasOwnRig(t, func(c *config.Config) {
		c.TAS.Rating = config.Rating{For: "all", Command: []string{"/bin/sh", "-c", helper, dir}, DurableCompletion: true, TrackGrants: true, MaxOutstanding: 8}
	})
	timers := a.TL.Timers()
	timers.Linger = 150 * time.Millisecond
	a.TL.SetTimers(timers)
	alice, _ := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	d, r, err := alice.Call(ctx, "tel:+442079460000")
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("rated setup: %v", err)
	}
	s, ok := a.SetMaintenance(true, a.Maintenance().Expected, "lab")
	if !ok || !s.RatingEnabled || s.RatingActive != 1 || s.Quiet {
		t.Fatalf("active grant: %+v", s)
	}
	if bye, err := alice.Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
		t.Fatal("release failed", err)
	}
	eventuallyApp(t, "one failed completion awaiting retry", func() bool {
		m := a.Maintenance()
		return m.InviteTransactions == 0 && m.ActiveLegs == 0 && m.PendingRecords == 0 && m.RatingActive == 0 && m.RatingPending == 1 && m.RatingDegraded
	})
	if a.Maintenance().Quiet {
		t.Fatal("drain cleared before local acknowledgement")
	}
	if err := os.WriteFile(filepath.Join(dir, "allow"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "local acknowledgement", func() bool { return a.Maintenance().Quiet })
	if st := a.T.RatingStatus(); st.Completed != 1 || st.Pending != 0 || st.Degraded || st.Unresolved != 0 || st.CompletionFailures < 1 {
		t.Fatalf("unexpected rating state %+v", st)
	}
	t.Log("deferred completion held drain after signalling settled, one acknowledged retry cleared it")
}

// drainRig is a core that holds the address of a trunk, with elections held by hand.
type drainRig struct {
	*App
	fi     *fakeInterface
	vip    netip.Addr
	others []cluster.Member
}

func newDrainRig(t *testing.T, others ...cluster.Member) *drainRig {
	t.Helper()
	r := &drainRig{fi: &fakeInterface{}, vip: netip.MustParseAddr("192.0.2.10"), others: others}
	r.fi.install(t)
	cfg := floatConfig("n1", 200)
	cfg.Cluster.Floating[0].Preempt = true
	cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: "198.51.100.5:5060", Listener: "trunk"}}
	r.App = floatApp(t, cfg)
	r.float.ready = time.Now()
	r.Calls = calls.NewTable(10, t.TempDir())
	t.Cleanup(r.Calls.Close)
	r.TL = txn.NewLayer(transport.NewManager(r.Log), r.Log)
	t.Cleanup(r.TL.TM.Close)
	r.Engine = proxy.NewEngine(r.TL, r.TL.TM, nil, r.Log)
	r.S = &scscf.SCSCF{Env: r.Env}
	r.S.Node = r.listen("trunk", "192.0.2.10:5080")
	if r.elect(); !r.float.holds(r.vip) {
		t.Fatal("the address was not taken")
	}
	return r
}

// listen makes a function with a listener at an address, by name alone.
func (r *drainRig) listen(name, at string) *proxy.Node {
	n := r.Engine.NewNode(r.S, proxy.NodeConfig{})
	n.SetListeners([]*transport.Listener{{Cfg: transport.ListenerConfig{Name: name, Proto: "UDP", Addr: netip.MustParseAddrPort(at)}}})
	return n
}

// elect holds an election, and returns what this node claims then.
func (r *drainRig) elect() failover.Claim {
	r.electAmong("n1", append([]cluster.Member{member("n1", true, r.float.holds(r.vip), 200)}, r.others...))
	return r.float.claims()[0]
}

// gives holds elections until this node has let go of the address. It may take its
// time for what is still going on there.
func (r *drainRig) gives() failover.Claim {
	c := r.elect()
	for until := time.Now().Add(3 * time.Second); c.Held && time.Now().Before(until); c = r.elect() {
		time.Sleep(5 * time.Millisecond)
	}
	return c
}

func (r *drainRig) drain(t *testing.T, want bool) {
	t.Helper()
	if _, ok := r.SetMaintenance(want, r.Maintenance().Expected, "operator"); !ok {
		t.Fatal("the drain was not changed")
	}
	select {
	case <-r.float.kick:
	default:
		t.Error("the change waits for the next election that is due")
	}
}

// Only the core at a trunk's address can place calls to the carrier, for the other
// cores too, and a drained one takes no calls. So the address goes to another core
// that can take it, and until then the calls that need it are let in. It comes back
// when the other one cannot keep it, and if it is wanted here (preempt) after the
// drain.
func TestDrainMovesATrunksAddress(t *testing.T) {
	waits, drained := member("n2", false, false, 100), member("n2", false, false, 0)
	waits.Floating[0].Waiting = true
	silent := member("n2", false, false, 100)
	silent.State = "dead"
	for what, other := range map[string]cluster.Member{"is not ready": waits, "is drained as well": drained, "is dead": silent} {
		r := newDrainRig(t, other)
		if r.drain(t, true); r.elect() != r.elect() || !r.float.holds(r.vip) || r.stillTakes(&sip.Message{Recv: &sip.RecvInfo{Local: netip.AddrPortFrom(r.vip, 5080)}}) {
			t.Errorf("the other core %s: moves %s", what, r.fi.list())
		}
		if ev := r.Env.Events.Recent(1, "cluster.floating", ""); !strings.Contains(ev[0].Text, "stays at this node during the drain: no other node") {
			t.Errorf("the other core %s: the operator was told %q", what, ev[0].Text)
		}
	}

	r := newDrainRig(t, member("n2", false, false, 100))
	at := func(local string, m *sip.Message) *sip.Message {
		m.Recv = &sip.RecvInfo{Local: netip.MustParseAddrPort(local), Src: netip.MustParseAddrPort("192.0.2.2:6060")}
		return m
	}
	r.Engine.SetCore([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	inbound, plain := at("192.0.2.10:5080", new(sip.Message)), at("192.0.2.1:6060", new(sip.Message))
	handed := at("192.0.2.1:6060", &sip.Message{Headers: []sip.Header{{Name: core.HdrExit, Value: "x"}}})
	outsiders := at("192.0.2.1:6060", &sip.Message{Headers: handed.Headers})
	outsiders.Recv.Src = netip.MustParseAddrPort("198.51.100.5:5060")
	release, asked := r.float.release, false
	r.float.release = func(a failover.Address) error {
		asked = true
		for what, tc := range map[string]struct {
			m    *sip.Message
			want bool
		}{"a carrier's call": {inbound, true}, "another core's call to the carrier": {handed, true}, "a phone's call": {plain, false}, "an outsider's call": {outsiders, false}} {
			if r.stillTakes(tc.m) != tc.want {
				t.Errorf("before the address has gone, %s is let in: %v", what, !tc.want)
			}
		}
		return release(a)
	}
	if c := r.elect(); c.Priority != 200 || !c.Preempt || r.fi.list() != "take" {
		t.Fatalf("before the drain: %+v, moves %s", c, r.fi.list())
	}
	r.drain(t, true)
	if !r.stillTakes(inbound) || !r.stillTakes(handed) || r.stillTakes(plain) {
		t.Error("the calls that need the address are not let in until the next election")
	}
	if c := r.gives(); c.Priority != 0 || c.Preempt || c.Waiting || c.Held || !strings.HasSuffix(r.fi.list(), "give") || !asked {
		t.Errorf("drained: %+v, moves %s", c, r.fi.list())
	}
	if c := r.elect(); c.Held || r.stillTakes(inbound) || r.stillTakes(handed) {
		t.Errorf("the address has gone: moves %s, calls let in %v, %v", r.fi.list(), r.stillTakes(inbound), r.stillTakes(handed))
	}
	r.others[0].Floating = nil // it could not add it to its interface (withdrawFloating)
	if c := r.elect(); !c.Held || c.Priority != 0 {
		t.Errorf("the other core has no use for it: %+v", c)
	}
	r.others[0] = member("n2", false, false, 100)
	if c := r.gives(); c.Held {
		t.Errorf("the other core can take it again: %+v", c)
	}
	r.others[0] = member("n2", false, true, 100)
	r.elect()
	r.drain(t, false)
	if c := r.elect(); c.Held || c.Priority != 200 || !c.Preempt {
		t.Errorf("after the drain: %+v", c)
	}
}

// What would not go on at another core keeps its address there during a drain, and
// the operator is told why.
func TestDrainLeavesAnAddress(t *testing.T) {
	for _, tc := range []struct {
		why  string
		what func(r *drainRig)
	}{
		{"not for carriers alone", func(r *drainRig) { r.P = &pcscf.PCSCF{Env: r.Env} }},
		{"not for carriers alone", func(r *drainRig) { r.listen("tas", "192.0.2.10:7060") }},
		{"emergency calls need it", func(r *drainRig) { r.Env.NoteEmergency("441632960000") }},
	} {
		r := newDrainRig(t, member("n2", false, false, 100))
		tc.what(r)
		r.drain(t, true)
		if c := r.elect(); !c.Held || c.Priority != 200 || !c.Preempt || r.stillTakes(&sip.Message{Recv: &sip.RecvInfo{Local: netip.AddrPortFrom(r.vip, 5080)}}) {
			t.Errorf("%s: %+v", tc.why, c)
		}
		if ev := r.Env.Events.Recent(1, "cluster.floating", ""); !strings.Contains(ev[0].Text, tc.why) {
			t.Errorf("the operator was told %q, not %q", ev[0].Text, tc.why)
		}
	}
}
