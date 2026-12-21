package app

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// recallCatcher answers INVITEs and keeps them.
type recallCatcher struct {
	mu   sync.Mutex
	invs []*sip.Message
	dlgs []*ua.Dialog
	got  chan struct{}
}

func catchCalls(u *ua.UA, port int) *recallCatcher {
	c := &recallCatcher{got: make(chan struct{}, 8)}
	u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		c.mu.Lock()
		c.invs = append(c.invs, inv)
		c.dlgs = append(c.dlgs, d)
		c.mu.Unlock()
		c.got <- struct{}{}
		return 200, pcmaSDP(port)
	})
	return c
}

func (c *recallCatcher) wait(t *testing.T, what string, d time.Duration) (*sip.Message, *ua.Dialog) {
	t.Helper()
	select {
	case <-c.got:
	case <-time.After(d):
		t.Fatalf("%s: no call arrived", what)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.invs[len(c.invs)-1], c.dlgs[len(c.dlgs)-1]
}

func waitRequests(t *testing.T, a *App, what string, ok func([]tas.CCRequest) bool) []tas.CCRequest {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		reqs := a.T.CCRequests("")
		if ok(reqs) {
			return reqs
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: call completion requests %+v", what, reqs)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestTASCallCompletionBusy (CCBS, TS 24.642): Alice calls Bob while he
// talks to Carol; the TAS offers a call back and Alice presses 5. When
// Carol hangs up, Alice's phone rings showing Bob's number (Call-Info
// purpose=call-completion;m=BS); she answers and the TAS calls Bob as
// Alice, then forgets the request.
func TestTASCallCompletionBusy(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.CallCompletion.Enabled = true })
	alice, aliceRTP := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Forwarding = tas.Forwarding{}; s.CallWaiting = false })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	bobCalls := catchCalls(bob, 41000)
	talk, res, err := carol.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("Carol's call: %v %+v", err, res)
	}
	bobCalls.wait(t, "Carol's call", 5*time.Second)

	// Busy: the failed call is answered with the offer; 5 accepts it.
	offer, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("Alice's call was not answered with the offer: %v %+v", err, res)
	}
	time.Sleep(1200 * time.Millisecond) // the offer prompt (a pip without speech)
	var seq uint16 = 100
	sendDigit(aliceRTP, sdpTarget(t, res.Body), '5', &seq, 4000)
	waitEnded(t, "offer after 5", offer.Ended, 10*time.Second)
	reqs := waitRequests(t, a, "after accepting", func(r []tas.CCRequest) bool { return len(r) == 1 })
	if r := reqs[0]; r.Kind != "busy" || r.Caller != alicePhone || r.Callee != bobPhone || r.State != "queued" {
		t.Fatalf("request: %+v", r)
	}

	// Bob becomes free: the recall rings Alice as Bob.
	aliceCalls := catchCalls(alice, aliceRTP.LocalAddr().(*net.UDPAddr).Port)
	if _, err := carol.Hangup(ctx, talk); err != nil {
		t.Fatal(err)
	}
	recall, recallDlg := aliceCalls.wait(t, "recall", 15*time.Second)
	if pai := strings.Join(recall.Values(sip.HdrPAssertedIdentity), ","); !strings.Contains(pai, bobPhone) {
		t.Fatalf("recall P-Asserted-Identity %q", pai)
	}
	if ci := recall.Get(sip.HdrCallInfo); !strings.Contains(ci, "purpose=call-completion") || !strings.Contains(ci, "m=BS") {
		t.Fatalf("recall Call-Info %q", ci)
	}
	// Answered: the TAS calls Bob for Alice.
	inv, _ := bobCalls.wait(t, "call completion call", 15*time.Second)
	if pai := strings.Join(inv.Values(sip.HdrPAssertedIdentity), ","); !strings.Contains(pai, alicePhone) {
		t.Fatalf("call completion call P-Asserted-Identity %q", pai)
	}
	if ci := inv.Get(sip.HdrCallInfo); !strings.Contains(ci, "purpose=call-completion") || !strings.Contains(ci, "m=BS") {
		t.Fatalf("call completion call Call-Info %q", ci)
	}
	waitRequests(t, a, "after completion", func(r []tas.CCRequest) bool { return len(r) == 0 })
	if _, err := alice.Hangup(ctx, recallDlg); err != nil {
		t.Fatal(err)
	}
}

// TestTASCallCompletionNoReply (CCNR): Bob does not answer and there is
// no offer; Alice dials *37# afterwards. Bob then makes a call; when it
// ends Alice is called back and connected. *37#, *#37# and #37# manage
// the requests.
func TestTASCallCompletionNoReply(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		off := false
		cfg.TAS.CallCompletion.Enabled = true
		cfg.TAS.CallCompletion.Offer = &off
		cfg.Timers.Ringing = config.D(3 * time.Second)
	})
	alice, aliceRTP := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Forwarding = tas.Forwarding{}; s.CallWaiting = false })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 0, nil }) // rings
	if _, res, err := alice.Call(ctx, "tel:+"+bobPhone); err == nil || res == nil || (res.StatusCode != 408 && res.StatusCode != 487) {
		t.Fatalf("unanswered call: %v %+v", err, res)
	}
	code := func(dial string) {
		t.Helper()
		d, res, err := alice.Call(ctx, "sip:"+strings.ReplaceAll(dial, "#", "%23")+"@"+testDomain)
		if err != nil {
			t.Fatalf("%s: %v %+v", dial, err, res)
		}
		waitEnded(t, dial, d.Ended, 10*time.Second)
	}
	code("*37#")
	reqs := waitRequests(t, a, "after *37#", func(r []tas.CCRequest) bool { return len(r) == 1 })
	if r := reqs[0]; r.Kind != "no-reply" || r.Used || r.Callee != bobPhone {
		t.Fatalf("request: %+v", r)
	}

	// Bob uses his phone: when that call ends, Alice is called back.
	catchCalls(carol, 41002)
	bobsCall, res, err := bob.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("Bob's call: %v %+v", err, res)
	}
	waitRequests(t, a, "Bob in a call", func(r []tas.CCRequest) bool { return len(r) == 1 && r[0].Used })
	aliceCalls := catchCalls(alice, aliceRTP.LocalAddr().(*net.UDPAddr).Port)
	bobCalls := catchCalls(bob, 41000)
	if _, err := bob.Hangup(ctx, bobsCall); err != nil {
		t.Fatal(err)
	}
	recall, recallDlg := aliceCalls.wait(t, "recall", 15*time.Second)
	if ci := recall.Get(sip.HdrCallInfo); !strings.Contains(ci, "m=NR") {
		t.Fatalf("recall Call-Info %q", ci)
	}
	bobCalls.wait(t, "call completion call", 15*time.Second)
	waitRequests(t, a, "after completion", func(r []tas.CCRequest) bool { return len(r) == 0 })
	_, _ = alice.Hangup(ctx, recallDlg)

	// The last failure is remembered: *37# again, then #37# cancels.
	code("*37#")
	waitRequests(t, a, "second *37#", func(r []tas.CCRequest) bool { return len(r) == 1 })
	code("*#37#")
	code("#37#")
	waitRequests(t, a, "after #37#", func(r []tas.CCRequest) bool { return len(r) == 0 })
}
