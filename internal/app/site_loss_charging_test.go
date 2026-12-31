package app

import (
	"fmt"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// chargedCore has a core charge every call online and offline, and go on with
// the charging of the calls it takes over.
func chargedCore(c *config.Config) {
	c.Diameter.Peers[0].Applications = []string{"Cx", "Ro", "Rf"}
	c.SCSCF.Charging.Enabled, c.SCSCF.Charging.Scope, c.SCSCF.Charging.Interim = true, "all", config.D(time.Second)
	c.SCSCF.Charging.Offline = config.OfflineCharging{Enabled: true, Interim: config.D(500 * time.Millisecond), Legs: []string{"orig"}}
	c.Cluster.RecoverCharging = true
}

// oneSession checks that all of a call's requests belong to one session, that
// no number was used twice but to repeat a request as it was, marked as such,
// and that the last one, and only that, closed it. It returns the seconds of
// use reported, and who sent the last request.
func oneSession(t *testing.T, app string, got []charge, final uint32) (used uint32, last string) {
	t.Helper()
	if len(got) == 0 {
		t.Fatalf("%s: no requests", app)
	}
	numbers := map[uint32]charge{}
	for i, c := range got {
		first, seen := numbers[c.Number]
		if c.Session != got[0].Session || seen && (!c.Repeat || c.Type != first.Type || c.Used != first.Used) ||
			i > 0 && c.Number < got[i-1].Number || (c.Type == final) != (i == len(got)-1) {
			t.Errorf("%s: request %d is %+v; all of them: %+v", app, i, c, got)
			return 0, ""
		}
		if numbers[c.Number] = c; !seen {
			used += c.Used
		}
	}
	return used, got[len(got)-1].From
}

// TestSiteLossCharging kills the core that charges a call. The one that takes
// the call over goes on in the same credit and accounting sessions, and closes
// both when the call ends: the OCS and the CDF learn of all the time used, once.
func TestSiteLossCharging(t *testing.T) {
	const from = "scscf-core-b." + testDomain
	for _, atOnce := range []bool{false, true} {
		t.Run(fmt.Sprintf("hung up at once %v", atOnce), func(t *testing.T) {
			hss := &fakeHSS{}
			hss.grant.Store(600)
			n := newLossCall(t, hss, true)
			answered := time.Now()
			eventuallyApp(t, "reports of the first core", func() bool { return len(hss.chargesOf("Ro")) >= 2 && len(hss.chargesOf("Rf")) >= 2 })
			n.lose(t, true)
			if !atOnce {
				if r, err := n.alice.Send(n.ctx, n.dialog, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\n")); err != nil || r == nil || r.StatusCode != 200 {
					t.Fatalf("a request inside the call: %v %s", err, statusOf(r))
				}
				eventuallyApp(t, "reports of the second core", func() bool {
					ro, rf := hss.chargesOf("Ro"), hss.chargesOf("Rf")
					return ro[len(ro)-1].From == from && ro[len(ro)-1].Type == 2 && rf[len(rf)-1].From == from && rf[len(rf)-1].Type == 3
				})
			}
			if r, err := n.alice.Hangup(n.ctx, n.dialog); err != nil || r == nil || r.StatusCode != 200 {
				t.Fatalf("hanging up: %v %s", err, statusOf(r))
			}
			talked := time.Since(answered).Seconds()
			n.oneRecordEach(t)
			eventuallyApp(t, "both sessions closed", func() bool {
				ro, rf := hss.chargesOf("Ro"), hss.chargesOf("Rf")
				return ro[len(ro)-1].Type == 3 && rf[len(rf)-1].Type == 4
			})
			time.Sleep(700 * time.Millisecond) // nothing comes after
			used, last := oneSession(t, "Ro", hss.chargesOf("Ro"), 3)
			_, stopped := oneSession(t, "Rf", hss.chargesOf("Rf"), 4)
			if last != from || stopped != from {
				t.Errorf("the sessions were closed by %s and %s", last, stopped)
			}
			if float64(used) > talked+0.5 || float64(used) < talked-1.5 {
				t.Errorf("%d seconds reported of a call of %.1f", used, talked)
			}
			t.Logf("%.1f s talked, %d s reported in %d requests, %d accounting records", talked, used, len(hss.chargesOf("Ro")), len(hss.chargesOf("Rf")))
		})
	}
}

// TestSiteLossCreditEnds: the call's credit ends after the loss of its core.
// The core that took the call over cuts it off, and both phones hear of it.
func TestSiteLossCreditEnds(t *testing.T) {
	hss := &fakeHSS{}
	hss.grant.Store(600)
	n := newLossCall(t, hss, true)
	n.lose(t, true)
	hss.grant.Store(0) // no more credit
	if r, err := n.alice.Send(n.ctx, n.dialog, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\n")); err != nil || r == nil || r.StatusCode != 200 {
		t.Fatalf("a request inside the call: %v %s", err, statusOf(r))
	}
	n.bye(t, n.alice)
	n.bye(t, n.bob)
	n.oneRecordEach(t)
	eventuallyApp(t, "the credit session closed", func() bool { ro := hss.chargesOf("Ro"); return ro[len(ro)-1].Type == 3 })
	oneSession(t, "Ro", hss.chargesOf("Ro"), 3)
}
