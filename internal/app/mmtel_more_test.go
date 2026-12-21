package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const davePhone = "447700900104"

// seen collects the requests a test phone receives.
type seen struct {
	mu   sync.Mutex
	list []*sip.Message
	got  chan *sip.Message
}

func newSeen() *seen { return &seen{got: make(chan *sip.Message, 16)} }

func (s *seen) add(m *sip.Message) {
	s.mu.Lock()
	s.list = append(s.list, m)
	s.mu.Unlock()
	select {
	case s.got <- m:
	default:
	}
}

func (s *seen) next(t *testing.T, what string) *sip.Message {
	t.Helper()
	select {
	case m := <-s.got:
		return m
	case <-time.After(8 * time.Second):
		t.Fatalf("%s: nothing arrived", what)
	}
	return nil
}

func (s *seen) none(t *testing.T, what string, d time.Duration) {
	t.Helper()
	select {
	case m := <-s.got:
		t.Fatalf("%s: unexpected %s", what, m.Method)
	case <-time.After(d):
	}
}

func dialUE(digits string) string { return "tel:" + digits + ";phone-context=" + testDomain }

// TestUserToUserAndIdentities: user-to-user information (RFC 7433) passes
// between the parties in both directions, and a subscriber with further
// numbers of their own calls as one of them (multi-identity, TS 24.174),
// but not as a number that is not theirs.
func TestUserToUserAndIdentities(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	rang := answerAll(bob, bob.MediaPort)
	byes := newSeen()
	alice.SetHooks(nil, byes.add)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const uui = "56a390f3d2b7310023a2;encoding=hex;purpose=isdn-uui;content=isdn-uui"
	dlg, res, err := alice.CallWith(ctx, "tel:+"+bobPhone, sip.Header{Name: "User-to-User", Value: uui})
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	inv := <-rang.got
	if inv.Get("User-to-User") != uui {
		t.Fatalf("user-to-user information at the called phone: %q", inv.Get("User-to-User"))
	}
	if !strings.Contains(inv.Get(sip.HdrPAssertedIdentity), alicePhone) {
		t.Fatalf("an ordinary call asserts the caller's own number: %q", inv.Get(sip.HdrPAssertedIdentity))
	}
	// And back, in the BYE the called party sends.
	if _, err := bob.Send(ctx, bob.Dialog(dlg.CallID), sip.MethodBye, "", nil, sip.Header{Name: "User-to-User", Value: "00c81031;encoding=hex"}); err != nil {
		t.Fatal(err)
	}
	if bye := byes.next(t, "the called party's BYE"); bye.Get("User-to-User") != "00c81031;encoding=hex" {
		t.Fatalf("user-to-user information in the BYE: %q", bye.Get("User-to-User"))
	}

	// Alice has a second number and makes a call as it.
	setServices(t, a, alicePhone, func(s *tas.Services) { s.Identities = []string{"+447700900199"} })
	dlg, res, err = alice.CallWith(ctx, "tel:+"+bobPhone, sip.Header{Name: "Additional-Identity", Value: "<tel:+447700900199>"})
	if err != nil {
		t.Fatalf("call as a further identity: %v %+v", err, res)
	}
	inv = <-rang.got
	if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, "447700900199") || strings.Contains(pai, alicePhone) || inv.Has("Additional-Identity") {
		t.Fatalf("the called phone must be shown the chosen identity: P-Asserted-Identity %q, Additional-Identity %q", pai, inv.Get("Additional-Identity"))
	}
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	// A number that is not hers.
	if _, res, err := alice.CallWith(ctx, "tel:+"+bobPhone, sip.Header{Name: "Additional-Identity", Value: "<tel:+" + carolPhone + ">"}); err == nil || res == nil || res.StatusCode != 403 {
		t.Fatalf("calling as someone else's number: %v %+v, want 403", err, res)
	}
}

// TestSessionTimerAtServer: a caller that asks the application server for
// a session timer (RFC 4028) gets one with itself as the refresher; an
// interval under 90 seconds is refused with the minimum; a refresh keeps
// the call, and a call that is not refreshed is ended.
func TestSessionTimerAtServer(t *testing.T) {
	unit := tas.TimerUnit
	tas.TimerUnit = 10 * time.Millisecond // 90 "seconds" pass in 0.9 s
	t.Cleanup(func() { tas.TimerUnit = unit })
	_, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	ended := newSeen()
	alice.SetHooks(nil, ended.add)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mailbox := "tel:+" + alicePhone // one's own number: the mailbox

	if _, res, err := alice.CallWith(ctx, mailbox, sip.Header{Name: sip.HdrSessionExpires, Value: "60"}); err == nil || res == nil ||
		res.StatusCode != 422 || res.Get(sip.HdrMinSE) != "90" {
		t.Fatalf("an interval of 60: %v %+v, want 422 with Min-SE 90", err, res)
	}
	dlg, res, err := alice.CallWith(ctx, mailbox, sip.Header{Name: sip.HdrSessionExpires, Value: "90"})
	if err != nil {
		t.Fatalf("call with a session timer: %v %+v", err, res)
	}
	if se := res.Get(sip.HdrSessionExpires); se != "90;refresher=uac" || !res.HasOption(sip.HdrRequire, "timer") {
		t.Fatalf("the answer: Session-Expires %q, Require %q", se, res.Get(sip.HdrRequire))
	}
	// A refresh at half time keeps the call past the first interval.
	time.Sleep(450 * time.Millisecond)
	up, err := alice.Send(ctx, dlg, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrSupported, Value: "timer"},
		sip.Header{Name: sip.HdrSessionExpires, Value: "90;refresher=uac"})
	if err != nil || up.StatusCode != 200 || up.Get(sip.HdrSessionExpires) != "90;refresher=uac" {
		t.Fatalf("the refresh: %v %+v", err, up)
	}
	ended.none(t, "after a refresh", 700*time.Millisecond) // 1.15 s into the call: past the first interval
	// No further refresh: the server ends the call.
	if bye := ended.next(t, "the server's BYE when no refresh comes"); !strings.Contains(bye.Get(sip.HdrReason), "Session timer expired") {
		t.Fatalf("the BYE's reason: %q", bye.Get(sip.HdrReason))
	}
	// A caller that asks for no timer is given none.
	dlg, res, err = alice.Call(ctx, mailbox)
	if err != nil || res.Has(sip.HdrSessionExpires) {
		t.Fatalf("a call without a timer: %v, Session-Expires %q", err, res.Get(sip.HdrSessionExpires))
	}
	ended.none(t, "a call without a timer", 1200*time.Millisecond)
	_, _ = alice.Hangup(ctx, dlg)
}

// TestDiversionNotification: a phone subscribed to its own diversions (TS
// 24.604 §4.10) is told of each call forwarded for it: who called, where
// the call went and why; not who, when the caller withheld the number.
func TestDiversionNotification(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.CLIRPrefix = "141" })
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	answerAll(carol, carol.MediaPort)
	notes := newSeen()
	bob.SetOnNotify(notes.add)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := bob.Subscribe(ctx, "sip:+"+bobPhone+"@"+testDomain, "comm-div-info", "application/comm-div-info+xml", 600)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("SUBSCRIBE comm-div-info: %v %+v", err, res)
	}
	first := notes.next(t, "the first NOTIFY")
	if first.Get(sip.HdrEvent) != "comm-div-info" || !strings.HasPrefix(first.Get(sip.HdrSubscriptionState), "active") ||
		strings.Contains(string(first.Body), "comm-div-ntfy-info") || !strings.Contains(string(first.Body), "http://uri.etsi.org/ngn/params/xml/comm-div-info") {
		t.Fatalf("the first NOTIFY: %s\n%s", first.Get(sip.HdrSubscriptionState), first.Body)
	}
	// Someone else's diversions are not for Bob.
	if res, err := bob.Subscribe(ctx, "sip:+"+carolPhone+"@"+testDomain, "comm-div-info", "application/comm-div-info+xml", 600); err == nil && res.StatusCode == 200 {
		t.Fatal("a subscription to another subscriber's diversions was accepted")
	}

	setServices(t, a, bobPhone, func(s *tas.Services) { s.Forwarding.Unconditional = "+" + carolPhone })
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call to a forwarded number: %v %+v", err, res)
	}
	n := notes.next(t, "the NOTIFY of the diversion")
	body := string(n.Body)
	for _, want := range []string{"<originating-user-info><user-URI>", alicePhone, "<diverting-user-info>", bobPhone,
		"<diverted-to-user-info>tel:+" + carolPhone, "<diversion-reason-info>302<", "<diversion-time-info>20"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the diversion's NOTIFY lacks %q:\n%s", want, body)
		}
	}
	_, _ = alice.Hangup(ctx, dlg)

	// A caller who withholds the number is not named.
	dlg, res, err = alice.Call(ctx, dialUE("1410"+bobPhone[2:]))
	if err != nil {
		t.Fatalf("withheld call to a forwarded number: %v %+v", err, res)
	}
	n = notes.next(t, "the NOTIFY of the second diversion")
	if body := string(n.Body); strings.Contains(body, alicePhone) || strings.Contains(body, "originating-user-info") || !strings.Contains(body, carolPhone) {
		t.Fatalf("a withheld caller in the diversion's NOTIFY:\n%s", body)
	}
	_, _ = alice.Hangup(ctx, dlg)
}

const mcidRequest = `<?xml version="1.0" encoding="UTF-8"?>
<mcid xmlns="http://uri.etsi.org/ngn/params/xml/simservs/mcid"><request><McidRequestIndicator>1</McidRequestIndicator><HoldingIndicator>0</HoldingIndicator></request></mcid>`

// TestMaliciousCallIdentification (TS 24.616): the network keeps who
// called a subscriber, a withheld number included: for every call, or for
// the calls the subscriber marks, by a request inside the call (alone, or
// beside a session description) or by the code dialled afterwards. The
// other party is told nothing.
func TestMaliciousCallIdentification(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.CLIRPrefix, cfg.TAS.MCIDCode = "141", "1477" })
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	rang := answerAll(bob, bob.MediaPort)
	reinv := newSeen()
	alice.SetOnReinvite(reinv.add)
	infos := newSeen()
	alice.SetHooks(infos.add, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	withheldCall := func() *ua.Dialog {
		t.Helper()
		dlg, res, err := alice.Call(ctx, dialUE("1410"+bobPhone[2:]))
		if err != nil {
			t.Fatalf("withheld call: %v %+v", err, res)
		}
		if inv := <-rang.got; strings.Contains(inv.String(), alicePhone) {
			t.Fatalf("the withheld number reached the called phone:\n%s", inv.String())
		}
		return dlg
	}
	records := func() []tas.MCIDRecord { return a.T.MCIDRecords(bobPhone, 0) }

	// Without the service nothing is kept, and a request is refused.
	dlg := withheldCall()
	if res, err := bob.Send(ctx, bob.Dialog(dlg.CallID), sip.MethodInfo, "application/vnd.etsi.mcid+xml", []byte(mcidRequest)); err != nil || res.StatusCode != 403 {
		t.Fatalf("a request without the service: %v %+v", err, res)
	}
	_, _ = alice.Hangup(ctx, dlg)
	if n := len(records()); n != 0 {
		t.Fatalf("%d records without the service", n)
	}

	// Permanent: every call.
	setServices(t, a, bobPhone, func(s *tas.Services) { s.MCID = "permanent" })
	dlg = withheldCall()
	_, _ = alice.Hangup(ctx, dlg)
	rs := records()
	if len(rs) != 1 || !strings.Contains(rs[0].Caller, alicePhone) || !rs[0].Withheld || rs[0].How != "permanent" || rs[0].CallID != dlg.CallID {
		t.Fatalf("permanent identification: %+v", rs)
	}

	// Temporary: only what Bob marks. First in a request of its own.
	setServices(t, a, bobPhone, func(s *tas.Services) { s.MCID = "temporary" })
	dlg = withheldCall()
	if n := len(records()); n != 1 {
		t.Fatalf("temporary mode recorded a call nobody marked: %d records", n)
	}
	if res, err := bob.Send(ctx, bob.Dialog(dlg.CallID), sip.MethodInfo, "application/vnd.etsi.mcid+xml", []byte(mcidRequest)); err != nil || res.StatusCode != 200 {
		t.Fatalf("the request inside the call: %v %+v", err, res)
	}
	infos.none(t, "the other party during an identification request", 300*time.Millisecond)
	if rs = records(); len(rs) != 2 || rs[0].How != "request" || !strings.Contains(rs[0].Caller, alicePhone) || !rs[0].Withheld {
		t.Fatalf("after the request: %+v", rs)
	}
	// Then beside a session description, in a re-INVITE: the other party
	// gets the re-INVITE without the request.
	multi := &sip.Message{}
	multi.SetBody("application/sdp", pcmaSDP(bob.MediaPort))
	multi.SetPart("application/vnd.etsi.mcid+xml", []byte(mcidRequest))
	if res, err := bob.Send(ctx, bob.Dialog(dlg.CallID), sip.MethodInvite, multi.Get(sip.HdrContentType), multi.Body); err != nil || res.StatusCode != 200 {
		t.Fatalf("the request beside a session description: %v %+v", err, res)
	}
	got := reinv.next(t, "the re-INVITE at the other party")
	if strings.Contains(string(got.Body), "mcid") || got.ContentType() != "application/sdp" || !strings.Contains(string(got.Body), "m=audio") {
		t.Fatalf("the other party's re-INVITE: Content-Type %q\n%s", got.Get(sip.HdrContentType), got.Body)
	}
	if rs = records(); len(rs) != 3 || rs[0].How != "request" {
		t.Fatalf("after the request beside a session description: %+v", rs)
	}
	_, _ = alice.Hangup(ctx, dlg)

	// Afterwards, by the code.
	dlg = withheldCall()
	_, _ = alice.Hangup(ctx, dlg)
	code, res, err := bob.Call(ctx, dialUE("1477"))
	if err != nil {
		t.Fatalf("the code after the call: %v %+v", err, res)
	}
	waitEnded(t, "the announcement after the code", code.Ended, 15*time.Second)
	if rs = records(); len(rs) != 4 || rs[0].How != "code" || !strings.Contains(rs[0].Caller, alicePhone) || !rs[0].Withheld {
		t.Fatalf("after the code: %+v", rs)
	}
	// The records survive a restart of the store.
	if all := a.T.MCIDRecords("", 2); len(all) != 2 {
		t.Fatalf("the two newest records: %+v", all)
	}
}

func cugRequest(index int) (string, []byte) {
	m := &sip.Message{}
	m.SetBody("application/sdp", pcmaSDP(41000))
	m.SetPart("application/vnd.etsi.cug+xml", []byte(fmt.Sprintf(`<?xml version="1.0"?><cug xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap">`+
		`<cugCallOperation><outgoingAccessRequest>false</outgoingAccessRequest><cugIndex>%d</cugIndex></cugCallOperation></cug>`, index)))
	return m.Get(sip.HdrContentType), m.Body
}

// TestClosedUserGroup (TS 24.654): members of a group reach each other;
// a member without outgoing access reaches no one else, and one without
// incoming access is reached by no one else; a phone can name the group
// for a call; and no phone is sent the network's group information.
func TestClosedUserGroup(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	bobRang, carolRang := answerAll(bob, bob.MediaPort), answerAll(carol, carol.MediaPort)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	group := func(index int) tas.CUGGroup { return tas.CUGGroup{Index: index, Network: "0234", Interlock: 0x04D2} }
	setServices(t, a, alicePhone, func(s *tas.Services) { s.CUG = tas.CUG{Groups: []tas.CUGGroup{group(1)}, Preferential: 1} })
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CUG = tas.CUG{Groups: []tas.CUGGroup{group(5)}} })
	allowed := func(what string, from *ua.UA, to string, rang *invites) {
		t.Helper()
		dlg, res, err := from.Call(ctx, "tel:+"+to)
		if err != nil {
			t.Fatalf("%s: %v %+v", what, err, res)
		}
		if inv := <-rang.got; strings.Contains(inv.String(), "cug") || strings.Contains(inv.ContentType(), "multipart") {
			t.Fatalf("%s: group information reached the phone:\n%s", what, inv.String())
		}
		if _, err := from.Hangup(ctx, dlg); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(what string, from *ua.UA, to string) {
		t.Helper()
		if _, res, err := from.Call(ctx, "tel:+"+to); err == nil || res == nil || res.StatusCode != 403 {
			t.Fatalf("%s: %v %+v, want 403", what, err, res)
		}
	}
	allowed("a member calls a member", alice, bobPhone, bobRang)
	refused("a member without outgoing access calls outside the group", alice, carolPhone)
	refused("an outsider calls a member without incoming access", carol, bobPhone)
	// With outgoing access Alice reaches Carol; with incoming access Bob
	// is reached by Carol.
	setServices(t, a, alicePhone, func(s *tas.Services) { s.CUG.OutgoingAccess = true })
	allowed("a member with outgoing access calls outside", alice, carolPhone, carolRang)
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CUG.IncomingAccess = true })
	allowed("an outsider calls a member with incoming access", carol, bobPhone, bobRang)
	// Incoming calls barred within the group.
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CUG.Groups[0].IncomingBarred = true })
	refused("a member calls a member whose incoming group calls are barred", alice, bobPhone)
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CUG.Groups[0].IncomingBarred = false })

	// The phone names the group itself, beside its session description.
	ctype, body := cugRequest(1)
	dlg, res, err := alice.InviteBody(ctx, "tel:+"+bobPhone, ctype, body)
	if err != nil {
		t.Fatalf("a call naming its group: %v %+v", err, res)
	}
	if inv := <-bobRang.got; strings.Contains(inv.String(), "cug") || inv.ContentType() != "application/sdp" {
		t.Fatalf("a call naming its group, at the called phone:\n%s", inv.String())
	}
	_, _ = alice.Hangup(ctx, dlg)
	ctype, body = cugRequest(9)
	if _, res, err := alice.InviteBody(ctx, "tel:+"+bobPhone, ctype, body); err == nil || res == nil || res.StatusCode != 403 {
		t.Fatalf("a call naming a group the caller is not in: %v %+v", err, res)
	}
	// A group Bob is not in.
	setServices(t, a, alicePhone, func(s *tas.Services) {
		s.CUG = tas.CUG{Groups: []tas.CUGGroup{{Index: 1, Network: "0234", Interlock: 0x0999}}, Preferential: 1}
	})
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CUG.IncomingAccess = false })
	refused("a member of another group calls", alice, bobPhone)
}

// TestFlexibleAlerting (TS 24.239): a call to a pilot number rings the
// members of its group, all at once (the first to answer has the call and
// the others stop ringing) or one after another.
func TestFlexibleAlerting(t *testing.T) {
	a, newUE := startTASWithSubscribers(t, map[string]string{"001010000000004": davePhone}, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003") // the pilot
	dave, _ := newUE("001010000000004")  // the caller
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	carolRang := answerAll(carol, carol.MediaPort)

	// All at once: Alice only rings, Bob answers after a moment.
	aliceRang, bobRang := newSeen(), newSeen()
	alice.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { aliceRang.add(inv); return 0, nil })
	bob.SetRingDelay(300 * time.Millisecond)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		bobRang.add(inv)
		return 200, pcmaSDP(bob.MediaPort)
	})
	setServices(t, a, carolPhone, func(s *tas.Services) {
		s.Alerting = tas.FlexAlert{Members: []string{"+" + alicePhone, "+" + bobPhone, "+" + carolPhone}}
	})
	dlg, res, err := dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("call to the pilot: %v %+v", err, res)
	}
	aliceRang.next(t, "Alice's phone")
	bobRang.next(t, "Bob's phone")
	if bob.Dialog(dlg.CallID) == nil || alice.Dialog(dlg.CallID) != nil {
		t.Fatal("the call should be Bob's, who answered, and not Alice's")
	}
	select {
	case <-carolRang.got:
		t.Fatal("the pilot's own phone rang")
	default:
	}
	if _, err := dave.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}

	// One after another: Alice does not answer in her two seconds, then Bob.
	setServices(t, a, carolPhone, func(s *tas.Services) {
		s.Alerting = tas.FlexAlert{Members: []string{"+" + alicePhone, "+" + bobPhone}, Sequential: true, Seconds: 2}
	})
	bob.SetRingDelay(0)
	start := time.Now()
	dlg, res, err = dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("call to the pilot, one after another: %v %+v", err, res)
	}
	aliceRang.next(t, "Alice's phone, first")
	bobRang.next(t, "Bob's phone, second")
	if took := time.Since(start); took < 1900*time.Millisecond || bob.Dialog(dlg.CallID) == nil {
		t.Fatalf("Bob should ring after Alice's two seconds (took %v)", took)
	}
	_, _ = dave.Hangup(ctx, dlg)
}

// TestRingingSignalAndCallingName: a subscriber's ringing signal is named
// to the phones they call (TS 24.183), the called subscriber's own choice
// winning; and a subscriber with the calling name service is shown
// callers' names (TS 24.196), from the configured names or the service
// the network asks, but no name for a withheld number.
func TestRingingSignalAndCallingName(t *testing.T) {
	var asked atomic.Int32
	names := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.URL.Query().Get("number") == carolPhone {
			fmt.Fprint(w, `{"name": "Carol <Clark>"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer names.Close()
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.CLIRPrefix = "141"
		cfg.TAS.CNAM = config.CNAM{Names: map[string]string{alicePhone: "Alice Example"}, URL: names.URL}
	})
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	rang := answerAll(bob, bob.MediaPort)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	call := func(from *ua.UA, target string) *sip.Message {
		t.Helper()
		dlg, res, err := from.Call(ctx, target)
		if err != nil {
			t.Fatalf("call: %v %+v", err, res)
		}
		inv := <-rang.got
		if _, err := from.Hangup(ctx, dlg); err != nil {
			t.Fatal(err)
		}
		return inv
	}
	setServices(t, a, alicePhone, func(s *tas.Services) { s.CRS.Outgoing = "https://tones.example/alice.wav" })
	inv := call(alice, "tel:+"+bobPhone)
	if alertInfo := inv.Get(sip.HdrAlertInfo); alertInfo != "<https://tones.example/alice.wav>" {
		t.Fatalf("the caller's ringing signal at the called phone: %q", alertInfo)
	}
	if strings.Contains(inv.Get(sip.HdrPAssertedIdentity), "Alice Example") {
		t.Fatal("a name was shown to a subscriber without the calling name service")
	}
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CRS.Incoming, s.CNAM = "https://tones.example/bob.wav", true })
	inv = call(alice, "tel:+"+bobPhone)
	if alertInfo := inv.GetAll(sip.HdrAlertInfo); len(alertInfo) != 1 || alertInfo[0] != "<https://tones.example/bob.wav>" {
		t.Fatalf("the called subscriber's own ringing signal should win: %q", alertInfo)
	}
	if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, `"Alice Example" <`) || !strings.Contains(pai, alicePhone) {
		t.Fatalf("the caller's name at the called phone: %q", pai)
	}
	// A name the network has to ask for, made safe for a header, and
	// asked for once.
	inv = call(carol, "tel:+"+bobPhone)
	if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, `"Carol Clark" <`) {
		t.Fatalf("a name from the name service: %q", pai)
	}
	call(carol, "tel:+"+bobPhone)
	if n := asked.Load(); n != 1 {
		t.Fatalf("the name service was asked %d times for one number", n)
	}
	// No name for a withheld number.
	inv = call(alice, dialUE("1410"+bobPhone[2:]))
	if strings.Contains(inv.String(), "Alice Example") || strings.Contains(inv.String(), alicePhone) {
		t.Fatalf("a withheld caller was named:\n%s", inv.String())
	}
}

// TestAlertingTone (TS 24.182): callers hear the called subscriber's own
// tone while the phone rings, a recording the operator named, although
// the network's ringback is off.
func TestAlertingTone(t *testing.T) {
	// A recording: two seconds of 1 kHz.
	clip := mrf.Audio{Rate: 8000, PCM: make([]int16, 16000)}
	for i := range clip.PCM {
		if (i/4)%2 == 0 { // a square wave at 1 kHz
			clip.PCM[i] = 8000
		} else {
			clip.PCM[i] = -8000
		}
	}
	file := filepath.Join(t.TempDir(), "jingle.wav")
	if err := clip.SaveWAV(file); err != nil {
		t.Fatal(err)
	}
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.Tones = map[string]string{"jingle": file} })
	alice, aliceRTP := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	bob.SetRingDelay(2 * time.Second)
	answerAll(bob, bob.MediaPort)
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CAT = "jingle" })
	early := newSeen()
	alice.OnProvisional = func(m *sip.Message) {
		if m.StatusCode == 183 {
			early.add(m)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	if p := early.next(t, "the 183 with the tone"); p.Get(sip.HdrPEarlyMedia) != "sendonly" || len(p.Body) == 0 {
		t.Fatalf("the 183: P-Early-Media %q, %d bytes of SDP", p.Get(sip.HdrPEarlyMedia), len(p.Body))
	}
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	pcm, _ := receiveCodec(aliceRTP, pcma, 8, 500*time.Millisecond)
	if len(pcm) < 6400 || goertzel(pcm[:3200], 8000, 1000) < 0.5 {
		t.Fatalf("Alice should hear Bob's tone: %d samples, 1 kHz share %.2f", len(pcm), goertzel(pcm, 8000, 1000))
	}
	_, _ = alice.Hangup(ctx, dlg)
	// A subscriber without a tone, with the network's ringback off: none.
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CAT = "" })
	bob.SetRingDelay(300 * time.Millisecond)
	dlg, _, err = alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatal(err)
	}
	early.none(t, "a call to a subscriber without a tone", 200*time.Millisecond)
	_, _ = alice.Hangup(ctx, dlg)
}

// TestAdviceOfCharge (TS 24.647): a subscriber with advice of charge whose
// phone accepts it is told the rates when the call is answered, the cost
// so far during it, and the cost at the end: in the BYE when the other
// party hangs up, in the answer to their own BYE when they do.
func TestAdviceOfCharge(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.AOC = config.AOC{Interval: config.D(400 * time.Millisecond),
			Rates: []config.AOCRate{{Prefix: "", PerMinute: 9}, {Prefix: "4477009", PerMinute: 0.6, Setup: 0.05}}}
	})
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	answerAll(bob, bob.MediaPort)
	infos, byes := newSeen(), newSeen()
	alice.SetHooks(infos.add, byes.add)
	setServices(t, a, alicePhone, func(s *tas.Services) { s.AOC = "sde" })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	accept := sip.Header{Name: sip.HdrAccept, Value: "application/sdp, application/vnd.etsi.aoc+xml"}

	dlg, res, err := alice.CallWith(ctx, "tel:+"+bobPhone, accept)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	s := infos.next(t, "the rates")
	if body := string(s.Body); s.ContentType() != "application/vnd.etsi.aoc+xml" || !strings.Contains(body, "<aoc-s>") ||
		!strings.Contains(body, "<currency-amount>0.60</currency-amount>") || !strings.Contains(body, "<currency-id>GBP</currency-id>") ||
		!strings.Contains(body, "<flat-rate>") || !strings.Contains(body, "0.05") {
		t.Fatalf("the rates:\n%s", body)
	}
	d := infos.next(t, "the cost so far")
	if body := string(d.Body); !strings.Contains(body, "<aoc-d><charging-info>subtotal") || !strings.Contains(body, "<currency-amount>0.0") {
		t.Fatalf("the cost so far:\n%s", body)
	}
	// Bob hangs up: the cost comes in the BYE.
	if _, err := bob.Hangup(ctx, bob.Dialog(dlg.CallID)); err != nil {
		t.Fatal(err)
	}
	if bye := byes.next(t, "the BYE"); !strings.Contains(string(bye.Body), "<aoc-e>") || !strings.Contains(string(bye.Body), "<currency-amount>0.0") {
		t.Fatalf("the cost in the BYE:\n%s", bye.Body)
	}
	// Alice hangs up: the cost comes in the answer.
	dlg, res, err = alice.CallWith(ctx, "tel:+"+bobPhone, accept)
	if err != nil {
		t.Fatalf("second call: %v %+v", err, res)
	}
	infos.next(t, "the rates of the second call")
	bye, err := alice.Hangup(ctx, dlg)
	if err != nil || bye.StatusCode != 200 || !strings.Contains(string(bye.Body), "<aoc-e>") {
		t.Fatalf("the cost in the answer to the caller's BYE: %v %+v\n%s", err, bye, bye.Body)
	}
	// A phone that does not accept the advice is sent none.
	for len(infos.got) > 0 {
		<-infos.got
	}
	dlg, _, err = alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatal(err)
	}
	infos.none(t, "a phone that does not accept advice of charge", 700*time.Millisecond)
	_, _ = alice.Hangup(ctx, dlg)
}
