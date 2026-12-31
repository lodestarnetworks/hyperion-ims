//go:build linux

package app

import (
	"context"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// unsharedFindings is what becomes of a call that the next edge has no record of:
// an emergency call, or one that an edge of an earlier version has set up. What the
// parties send is passed on, and the audio stays as it is.
var unsharedFindings = lossFindings{
	{"the audio goes on, on the same ports", "true", "true", ""},
	{"a phone's hold", "200 OK", "488 Not Acceptable Here (the media of a call taken over stays as it is)", ""},
	{"the audio goes on after the hold", "true", "true", ""},
	{"the BYE", "200 OK", "200 OK", ""},
	{"the other side hears of it", "true", "true", ""},
	{"media sessions of the ended call at the edge", "0", "1", ""}, // until it has been silent for as long as is allowed
	{"the edge's records of the call", "1", "0", ""},
}

// TestSiteLossEdgeUnshared uses the isolated runner documented on
// TestSiteLossProtectedMedia. An emergency call goes from the edge to an E-CSCF
// that the carrier stands for. It is not among the calls that go with the address:
// when the edge is lost, its parties have what they had before calls did. So have
// those of a call at an edge of the version before.
func TestSiteLossEdgeUnshared(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct{ name, how, ends string }{
		{"emergency, nothing lost", "", "service"},
		{"emergency, edge killed, phone hangs up", "killed", "phone"},
		{"emergency, edge killed, the service hangs up", "killed", "service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGround(t)
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Emergency: true}
			holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
			g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, service := g.phone(t, 1, groundEdgeVIP), g.emergencyService(t)
			lossCheck(t, alice.Register(ctx, 600))
			d := alice.callEmergency(t, ctx, service)
			eventuallyApp(t, "the call's audio copied to the standby", func() bool {
				st := spare.look(t)
				return holder.look(t).answered("pcscf", d.CallID) == 1 && st.Copies == 1 && st.Kept == 1
			})
			now, see := groundLose(t, tc.how, holder, spare, &alice.lossEnd, &service.lossEnd, unsharedFindings)
			see("a phone's hold", statusOf(alice.hold(t, ctx, d)))
			talk := startLossTalk(&alice.lossEnd, &service.lossEnd)
			see("the audio goes on after the hold", talk.both(0, 50, 5*time.Second))
			talk.end(t, 2*time.Second)
			var from lossParty = alice
			far := &service.lossEnd
			if tc.ends == "service" {
				from, far = service, &alice.lossEnd
			}
			bye, told := groundHangUp(t, ctx, d.CallID, from, far)
			see("the BYE", bye)
			see("the other side hears of it", told)
			see("media sessions of the ended call at the edge", func() any { return now.look(t).Relays })
			see("the edge's records of the call", func() any { return now.look(t).recorded("pcscf", d.CallID) })
		})
	}
	t.Run("the edge killed is of the version before", func(t *testing.T) {
		g := newLossGround(t)
		role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Earlier: true}
		holder := g.add(t, "edge-a", 200, role)
		role.Earlier = false
		spare := g.add(t, "edge-b", 100, role)
		g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
		g.ready(t, holder)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
		for _, p := range []*lossMobile{alice, bob} {
			lossCheck(t, p.Register(ctx, 600))
		}
		d := alice.call(t, ctx, bob)
		eventuallyApp(t, "the phones and the audio at the standby", func() bool { st := spare.look(t); return st.Copies == 2 && st.Kept == 2 })
		if n := spare.look(t).Legs; n != 0 {
			t.Fatalf("%d legs from an edge that shares none", n)
		}
		findings := unsharedFindings.with("media sessions of the ended call at the edge", "0", "2")
		now, see := groundLose(t, "killed", holder, spare, &alice.lossEnd, &bob.lossEnd, findings)
		see("a phone's hold", statusOf(alice.hold(t, ctx, d)))
		talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
		see("the audio goes on after the hold", talk.both(0, 50, 5*time.Second))
		talk.end(t, 2*time.Second)
		bye, told := groundHangUp(t, ctx, d.CallID, bob, &alice.lossEnd)
		see("the BYE", bye)
		see("the other side hears of it", told)
		see("media sessions of the ended call at the edge", func() any { return now.look(t).Relays })
		see("the edge's records of the call", func() any { return now.look(t).recorded("pcscf", d.CallID) })
	})
	// The edge goes on when the address moves, and so does what it has of the call:
	// the bearer, and the record that it writes when the call is over.
	t.Run("emergency, address taken back", func(t *testing.T) {
		g := newLossGround(t)
		policy := g.policy(t, "rx")
		role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Emergency: true, Policy: "rx", Silence: 10 * time.Second}
		first := g.add(t, "edge-b", 100, role)
		g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
		g.ready(t, first)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		alice, service := g.phone(t, 1, groundEdgeVIP), g.emergencyService(t)
		lossCheck(t, alice.Register(ctx, 600))
		d := alice.callEmergency(t, ctx, service)
		eventuallyApp(t, "the call's bearer", func() bool { return len(policy.voice()) == 1 })
		talk := startLossTalk(&alice.lossEnd, &service.lossEnd)
		if !talk.both(0, 50, 10*time.Second) {
			t.Fatal("no audio")
		}
		talk.lose()
		role.Preempt = true
		second := g.add(t, "edge-a", 200, role)
		eventuallyApp(t, "the address at the preferred edge", func() bool { return second.look(t).Holds })
		if !talk.end(t, 2*time.Second) {
			t.Error("the audio did not go on")
		}
		if n := first.look(t).answered("pcscf", d.CallID); n != 1 || len(policy.voice()) != 1 {
			t.Errorf("%d legs at the edge that set the call up, %d bearers", n, len(policy.voice()))
		}
		if bye, told := groundHangUp(t, ctx, d.CallID, alice, &service.lossEnd); bye != "200 OK" || !told {
			t.Errorf("the BYE got %s, the other side was told: %v", bye, told)
		}
		for until := time.Now().Add(25 * time.Second); first.look(t).answered("pcscf", d.CallID) > 0 && time.Now().Before(until); {
			time.Sleep(100 * time.Millisecond)
		}
		eventuallyApp(t, "the bearer released", func() bool { return len(policy.voice()) == 0 })
		if a, b := first.look(t).recorded("pcscf", d.CallID), second.look(t).recorded("pcscf", d.CallID); a != 1 || b != 0 {
			t.Errorf("%d records at the edge that set the call up and %d at the other", a, b)
		}
	})
}

// emergencyService is a carrier that takes every call as it comes.
func (g *lossGround) emergencyService(t *testing.T) *lossCarrier {
	t.Helper()
	c := g.carrier(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open = true
	return c
}

// callEmergency has a phone call the emergency services.
func (p *lossMobile) callEmergency(t *testing.T, ctx context.Context, service *lossCarrier) *ua.Dialog {
	t.Helper()
	d, res, err := p.Call(ctx, "urn:service:sos")
	if err != nil {
		t.Fatalf("the emergency call: %v %s", err, statusOf(res))
	}
	if id := groundNext(t, ctx, service.acks, "ACK"); id != d.CallID {
		t.Fatal("another call reached the service")
	}
	p.through(t, res.Body, p.Cfg.PCSCF.Addr())
	offer := service.last(sip.MethodInvite)
	service.through(t, offer.Body, offer.Recv.Src.Addr())
	return d
}
