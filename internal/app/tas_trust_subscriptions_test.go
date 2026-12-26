package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestTASTrustDiversionSubscriptions (TAS-10): diversion notification
// subscriptions are not calls, and a phone that keeps subscribing afresh
// holds a bounded number of them, the oldest ending first.
func TestTASTrustDiversionSubscriptions(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	var mu sync.Mutex
	rejected := 0
	alice.SetOnNotify(func(m *sip.Message) {
		if strings.Contains(m.Get(sip.HdrSubscriptionState), "reason=rejected") {
			mu.Lock()
			rejected++
			mu.Unlock()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const n = 10
	for i := 0; i < n; i++ {
		res, err := alice.Subscribe(ctx, "sip:+"+alicePhone+"@"+testDomain, "comm-div-info", "application/comm-div-info+xml", 600)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("SUBSCRIBE comm-div-info %d: %v %+v", i, err, res)
		}
	}
	if got := a.T.DiversionSubscriptions(alicePhone); got != 4 {
		t.Fatalf("%d diversion subscriptions held, want 4", got)
	}
	if calls := a.T.Status().Calls; calls != 0 {
		t.Fatalf("subscriptions counted as %d calls", calls)
	}
	eventuallyApp(t, "the replaced subscriptions ended", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rejected == n-4
	})
}

// TestTASTrustConference (TAS-06, TAS-10): only the owner adds parties,
// only parties and the owner watch the conference, a party that withheld
// its number is shown as anonymous, and the subscriptions end with the
// conference.
func TestTASTrustConference(t *testing.T) {
	// Without network transfer a party's REFER reaches the focus; with it,
	// the TAS carries it out as the party's own transfer.
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.Transfer = "off" })
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	bobIn := answerAll(bob, bob.MediaPort)
	aliceNotes := make(chan *sip.Message, 16)
	alice.SetOnNotify(func(m *sip.Message) { aliceNotes <- m })
	bobNotes := make(chan *sip.Message, 16)
	bob.SetOnNotify(func(m *sip.Message) { bobNotes <- m })
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	before := a.T.Dialogs()
	conf, res, err := alice.Call(ctx, "sip:mmtel@conf-factory."+testDomain)
	if err != nil {
		t.Fatalf("conference factory: %v %+v", err, res)
	}
	focus, err := sip.ParseAddr(res.First(sip.HdrContact))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := alice.Send(ctx, conf, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + bobPhone + ">"}); err != nil || r.StatusCode != 202 {
		t.Fatalf("Alice's REFER: %v %+v", err, r)
	}
	next(t, bobIn.got, "Bob's INVITE from the conference")
	for {
		m := next(t, aliceNotes, "REFER progress")
		if strings.Contains(m.Get(sip.HdrEvent), "refer") && strings.Contains(string(m.Body), "200 OK") {
			break
		}
	}

	// Carol is not in the conference: she may not watch it.
	if res, err := carol.Subscribe(ctx, focus.URI.String(), "conference", "application/conference-info+xml", 600); err != nil || res.StatusCode != 403 {
		t.Fatalf("SUBSCRIBE from outside the conference: %v %+v, want 403", err, res)
	}
	// Bob is: he may.
	if res, err := bob.Subscribe(ctx, focus.URI.String(), "conference", "application/conference-info+xml", 600); err != nil || res.StatusCode != 200 {
		t.Fatalf("Bob's SUBSCRIBE: %v %+v", err, res)
	}
	waitNotify := func(what string, ok func(m *sip.Message) bool) *sip.Message {
		t.Helper()
		for {
			m := next(t, bobNotes, what)
			if strings.Contains(m.Get(sip.HdrEvent), "conference") && ok(m) {
				return m
			}
		}
	}
	waitNotify("conference state", func(m *sip.Message) bool { return strings.Count(string(m.Body), "<user ") == 2 })

	// Carol calls in with her number withheld: the others see an
	// anonymous party.
	toConf, res, err := carol.CallWith(ctx, focus.URI.String(), sip.Header{Name: sip.HdrPrivacy, Value: "id"})
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("Carol's call into the conference: %v %+v", err, res)
	}
	m := waitNotify("three parties", func(m *sip.Message) bool { return strings.Count(string(m.Body), "<user ") == 3 })
	if body := string(m.Body); strings.Contains(body, carolPhone) || !strings.Contains(body, "anonymous@anonymous.invalid") {
		t.Fatalf("the conference state shows a withheld party:\n%s", body)
	}
	// Carol is a party but not the owner: the focus calls nobody for her.
	if r, err := carol.Send(ctx, toConf, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + bobPhone + ">"}); err != nil || r.StatusCode != 403 {
		t.Fatalf("REFER from a party who is not the owner: %v %+v, want 403", err, r)
	}
	select {
	case m := <-bobIn.got:
		t.Fatalf("the focus called Bob for Carol: %s", m.RequestURI)
	case <-time.After(time.Second):
	}

	// The owner leaves: the conference and Bob's subscription end.
	if bye, err := alice.Hangup(ctx, conf); err != nil || bye.StatusCode != 200 {
		t.Fatalf("leaving the conference: %v %+v", err, bye)
	}
	waitNotify("the end of the subscription", func(m *sip.Message) bool {
		return strings.HasPrefix(m.Get(sip.HdrSubscriptionState), "terminated")
	})
	eventuallyApp(t, "no dialogs left", func() bool { return a.T.Status().Calls == 0 && a.T.Dialogs() == before })
}
