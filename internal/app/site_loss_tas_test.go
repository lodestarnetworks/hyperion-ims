package app

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// tasCall is an answered call between two phones behind one edge. The core
// that serves them, a process of its own, and the TAS on it, which the call
// passes as every subscriber's does, can be killed. The other core stays.
type tasCall struct {
	ctx        context.Context
	first      *exec.Cmd // core-a
	edge, b    *App
	alice, bob *ua.UA
	dialog     *ua.Dialog // the caller's
	entries    int        // of the TAS on the caller's route
	byes       map[*ua.UA]chan *sip.Message
}

func newTASCall(t *testing.T) *tasCall {
	t.Helper()
	return newLossCall(t, &fakeHSS{}, false)
}

func newLossCall(t *testing.T, hss *fakeHSS, charged bool) *tasCall {
	t.Helper()
	const tas = "sip:127.0.0.1:24763" // core-a's
	criteria := func(prio, sessionCase string) string {
		return `<InitialFilterCriteria><Priority>` + prio + `</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>` +
			`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>` +
			`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><SessionCase>` + sessionCase + `</SessionCase></SPT></TriggerPoint>` +
			`<ApplicationServer><ServerName>` + tas + `</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>`
	}
	extraIFCs.Store(criteria("21", "0") + criteria("22", "1"))
	t.Cleanup(func() { extraIFCs.Store("") })
	hss.start(t)
	n := &tasCall{byes: map[*ua.UA]chan *sip.Message{}}
	n.b = clusterNode(t, hss, "core-b", "beta", "core", 24771, nil, func(c *config.Config) {
		if charged {
			chargedCore(c)
		}
	})
	n.b.S.CreditSettle = 50 * time.Millisecond
	n.edge = clusterNode(t, hss, "access", "alpha", "edge", 25761, n.b)
	n.first = startSiteLossCore(t, hss, n.b, func(s *siteLossCore) { s.TAS, s.Charged = true, charged })
	prefersCoreA(t, n.edge, n.b)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	t.Cleanup(cancel)
	n.ctx = ctx
	phone := func(imsi string) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort("127.0.0.1:25761")})
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		byes := make(chan *sip.Message, 4)
		n.byes[u] = byes
		u.SetHooks(nil, func(m *sip.Message) { byes <- m })
		return u
	}
	n.alice, n.bob = phone("001010000000001"), phone("001010000000002")
	acked := make(chan struct{}, 1)
	n.bob.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { return 200, pcmaSDP(40000) })
	n.bob.SetOnAck(func(*sip.Message) { acked <- struct{}{} })
	d, res, err := n.alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(40002))
	if err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("the call: %v %s", err, statusOf(res))
	}
	<-acked
	n.dialog = d
	for _, r := range d.RouteSet {
		if a, err := sip.ParseAddr(r); err == nil && a.URI.HasParam("tas") {
			n.entries++
		}
	}
	if n.entries == 0 {
		t.Fatalf("the call does not pass the TAS: %v", d.RouteSet)
	}
	eventuallyApp(t, "the call's legs shared", func() bool {
		shared := 0
		for _, it := range n.b.Cluster.Items(NSDlg) {
			if !it.Del {
				shared++
			}
		}
		return shared == 2
	})
	return n
}

// lose kills the first core, and waits until the others know.
func (n *tasCall) lose(t *testing.T, wait bool) {
	t.Helper()
	if err := n.first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if wait {
		eventuallyApp(t, "the loss known", func() bool { return !n.edge.Cluster.Alive("core-a") && !n.b.Cluster.Alive("core-a") })
	}
}

// bye waits for the hang-up a phone is told of.
func (n *tasCall) bye(t *testing.T, u *ua.UA) *sip.Message {
	t.Helper()
	select {
	case m := <-n.byes[u]:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("a phone never heard that the call has ended")
		return nil
	}
}

// oneRecordEach checks that the surviving core has recorded both legs, once.
func (n *tasCall) oneRecordEach(t *testing.T) {
	t.Helper()
	eventuallyApp(t, "both legs ended", func() bool { return n.b.Calls.LiveCount() == 0 })
	legs := map[string]int{}
	for _, c := range n.b.Calls.Recent(10, n.dialog.CallID) {
		legs[c.Leg]++
	}
	if len(legs) != 2 || legs["orig"] != 1 || legs["term"] != 1 {
		t.Errorf("records of the surviving core: %v, want one of each leg", legs)
	}
}

// TestSiteLossTASInPath kills the core that serves a call and whose built-in
// services the call passes, as every subscriber's does. The TAS's route entry
// names that node. A hang-up must reach the other phone through the surviving
// core: when the loss is known, and when the hang-up was on its way already.
func TestSiteLossTASInPath(t *testing.T) {
	for _, tc := range []struct {
		name        string
		callee, now bool
	}{{"caller, loss known", false, false}, {"callee, loss known", true, false}, {"caller, at once", false, true}, {"callee, at once", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			n := newTASCall(t)
			n.lose(t, !tc.now)
			start := time.Now()
			from, to, dialog := n.alice, n.bob, n.dialog
			if tc.callee {
				if from, to, dialog = n.bob, n.alice, n.bob.Dialog(n.dialog.CallID); dialog == nil {
					t.Fatal("the called phone has no dialog")
				}
			}
			bye, err := from.Hangup(n.ctx, dialog)
			if err != nil || bye == nil || bye.StatusCode != 200 {
				t.Fatalf("hanging up after the loss: %v %s", err, statusOf(bye))
			}
			n.bye(t, to)
			t.Logf("%d entries of the TAS on the route; the other phone heard within %v", n.entries, time.Since(start))
			if d := time.Since(start); d > 6*time.Second {
				t.Errorf("hanging up took %v", d)
			}
			n.oneRecordEach(t)
		})
	}
}

// TestSiteLossEndedByNetwork: the core that set a call up has died, and the
// one that took it over ends it, as an operator or an exhausted credit does.
// Both phones hear of it, whichever leg is ended and whichever requests had
// passed each core before.
func TestSiteLossEndedByNetwork(t *testing.T) {
	for _, leg := range []string{"orig", "term"} {
		t.Run(leg, func(t *testing.T) {
			n := newTASCall(t)
			bobs := n.bob.Dialog(n.dialog.CallID)
			info := func(u *ua.UA, d *ua.Dialog) {
				t.Helper()
				if r, err := u.Send(n.ctx, d, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n")); err != nil || r == nil || r.StatusCode != 200 {
					t.Fatalf("a request inside the call: %v %s", err, statusOf(r))
				}
			}
			for range 3 { // the survivor has no part in these
				info(n.alice, n.dialog)
				info(n.bob, bobs)
			}
			n.lose(t, true)
			info(n.alice, n.dialog)
			key := calls.Key("scscf", n.dialog.CallID, leg)
			caller, callee, err := n.b.EndCall(key, "test")
			if err != nil || caller != 200 || callee != 200 {
				t.Fatalf("ending the call: %v, the caller's side answered %d, the called side %d", err, caller, callee)
			}
			for u, last := range map[*ua.UA]uint32{n.alice: uint32(bobs.CSeq), n.bob: uint32(n.dialog.CSeq)} {
				m := n.bye(t, u)
				if num, _, ok := m.CSeq(); !ok || num <= last {
					t.Errorf("BYE numbered %d after a request numbered %d", num, last)
				}
				if m.CallID() != n.dialog.CallID || !strings.Contains(m.Get(sip.HdrReason), "Call ended by the operator") {
					t.Errorf("a phone's BYE: Call-ID %q, reason %q", m.CallID(), m.Get(sip.HdrReason))
				}
			}
			n.oneRecordEach(t)
			for u, ch := range n.byes {
				if len(ch) != 0 {
					t.Errorf("%s was told twice", u.IMPU)
				}
			}
			if _, _, err := n.b.EndCall(key, "test"); err == nil {
				t.Error("the call could be ended twice")
			}
		})
	}
}
