package app

import (
	"context"
	"crypto/md5"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// The SIP accounts function faces the internet: anyone can send it a
// request whose Route names it, marked ;acc=o or ;acc=t as its own
// Record-Route entries are. These tests run it on a loopback address of
// its own (127.0.0.81), so that the phones, each on another, are not the
// core's, with a carrier trusted to deliver calls straight to it
// (127.0.0.2), and a sink on loopback standing for a service of this host
// that relayed traffic must never reach (R7-ACC-RELAY).

const (
	relayEdge = "127.0.0.81:5060"
	relayA    = "441632960761"
	relayB    = "441632960762"
	relayC    = "441632960763"
)

type relayRig struct {
	t    *testing.T
	app  *App
	edge netip.AddrPort
}

func startRelayRig(t *testing.T) *relayRig {
	t.Helper()
	app, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: relayEdge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.2"}}
	})
	if app.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{relayA, relayB, relayC} {
		if err := app.A.Users.Put(accounts.User{Username: n, Number: n, HA1: accounts.HA1(n, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	return &relayRig{t: t, app: app, edge: netip.MustParseAddrPort(relayEdge)}
}

// refused checks what the accounts function counted as not relayed, by
// series of ims_accounts_dialog_refused_total.
func (rg *relayRig) refused(want map[string]int) {
	rg.t.Helper()
	var b strings.Builder
	rg.app.Env.M.Reg.WriteProm(&b)
	got := map[string]int{}
	for _, l := range strings.Split(b.String(), "\n") {
		if rest, ok := strings.CutPrefix(l, "ims_accounts_dialog_refused_total{"); ok {
			series, n, _ := strings.Cut(rest, "} ")
			if v, _ := strconv.Atoi(n); v != 0 {
				got[series] = v
			}
		}
	}
	if !maps.Equal(got, want) {
		rg.t.Errorf("refused %v, want %v", got, want)
	}
}

// listenOn is a SIP socket on a loopback address.
func listenOn(t *testing.T, ip string) *ua.Transport {
	t.Helper()
	tr, err := ua.Listen(ip + ":0")
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(tr.Close)
	return tr
}

// phone registers a desk phone of an account from an address of its own.
func (rg *relayRig) phone(ctx context.Context, user, ip string) *ua.UA {
	t := rg.t
	t.Helper()
	u, err := ua.New(listenOn(t, ip), ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass, PCSCF: rg.edge})
	if err != nil {
		t.Fatal(err)
	}
	u.MediaSDP, u.MediaPort = pcmaSDP, 41700
	if err := u.Register(ctx, 600); err != nil {
		t.Fatalf("%s REGISTER: %v", user, err)
	}
	return u
}

// ask sends a request to the accounts function and returns its final
// response, or nil when none came in time.
func (rg *relayRig) ask(from *ua.Transport, m *sip.Message) *sip.Message {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := from.Do(ctx, m, rg.edge, nil)
	if err != nil {
		return nil
	}
	return resp
}

// ack sends an ACK to the accounts function.
func (rg *relayRig) ack(from *ua.Transport, m *sip.Message) {
	rg.t.Helper()
	local := from.Local()
	m.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.Addr().String(), int(local.Port()), sip.NewBranch(), true))
	if err := from.Send(m, rg.edge); err != nil {
		rg.t.Fatal(err)
	}
}

func statusOf(m *sip.Message) string {
	if m == nil {
		return "no answer"
	}
	return fmt.Sprintf("%d %s", m.StatusCode, m.Reason)
}

// sink takes and records whatever comes to it, answering requests 200.
type sink struct {
	tr  *ua.Transport
	got chan *sip.Message
}

func newSink(t *testing.T, ip string) *sink {
	t.Helper()
	s := &sink{tr: listenOn(t, ip), got: make(chan *sip.Message, 64)}
	s.tr.SetHandler(func(m *sip.Message) {
		select {
		case s.got <- m:
		default:
		}
		if m.Method != sip.MethodAck {
			s.tr.Respond(m, 200, "OK", "sink")
		}
	})
	return s
}

func (s *sink) addr() string { return s.tr.Local().String() }

// quiet checks that nothing reaches the sink for a while.
func (s *sink) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m := <-s.got:
			t.Errorf("relayed to the sink on loopback: %s %s (Call-ID %s)", m.Method, m.RequestURI, m.CallID())
		case <-deadline:
			return
		}
	}
}

// relayCarrier is a carrier trusted to deliver calls straight to the
// function (127.0.0.2): it takes and records the requests of its calls,
// answering them 200.
type relayCarrier struct {
	tr  *ua.Transport
	got chan *sip.Message
}

func newRelayCarrier(t *testing.T) *relayCarrier {
	t.Helper()
	c := &relayCarrier{tr: listenOn(t, "127.0.0.2"), got: make(chan *sip.Message, 64)}
	c.tr.SetHandler(func(m *sip.Message) {
		select {
		case c.got <- m:
		default:
		}
		switch m.Method {
		case sip.MethodAck:
		case sip.MethodInvite:
			resp := sip.NewResponse(m, 200, "OK", "carrier")
			resp.Add(sip.HdrContact, "<sip:carrier@"+c.tr.Local().String()+">")
			resp.SetBody("application/sdp", pcmaSDP(41500))
			_ = c.tr.Send(resp, m.Recv.Src)
		default:
			c.tr.Respond(m, 200, "OK", "carrier")
		}
	})
	return c
}

// spy gathers the requests a phone takes (but OPTIONS, UPDATE and PRACK).
func spy(u *ua.UA) chan *sip.Message {
	ch := make(chan *sip.Message, 64)
	put := func(m *sip.Message) {
		select {
		case ch <- m:
		default:
		}
	}
	u.SetHooks(put, put)
	u.SetOnReinvite(put)
	u.SetOnNotify(put)
	u.SetOnMessage(func(m *sip.Message) int { put(m); return 0 })
	return ch
}

// waitFor waits for a request of a call (or dialog) at a phone.
func waitFor(t *testing.T, ch chan *sip.Message, method, callID, what string) *sip.Message {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-ch:
			if m.Method == method && m.CallID() == callID {
				return m
			}
		case <-deadline:
			t.Fatalf("%s: no %s arrived", what, method)
			return nil
		}
	}
}

// noneFor checks that no request of a call reaches a phone for a while.
func noneFor(t *testing.T, ch chan *sip.Message, callID, what string) {
	t.Helper()
	deadline := time.After(500 * time.Millisecond)
	for {
		select {
		case m := <-ch:
			if m.CallID() == callID {
				t.Errorf("%s: %s reached the phone", what, m.Method)
			}
		case <-deadline:
			return
		}
	}
}

// heard checks that something reaches a socket after send: what a UA
// does not hand up (an ACK), with nothing else going on.
func heard(t *testing.T, at *ua.Transport, send func(), what string) {
	t.Helper()
	before := at.Recv.Load()
	send()
	deadline := time.Now().Add(3 * time.Second)
	for at.Recv.Load() == before {
		if time.Now().After(deadline) {
			t.Errorf("%s did not arrive", what)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// dialogRequest is a request in a dialog as the UA that holds it would
// send it: along its route set, to its remote target.
func dialogRequest(d *ua.Dialog, method string, cseq int) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: d.Target}
	m.Set(sip.HdrMaxForwards, "70")
	for _, r := range d.RouteSet {
		m.Add(sip.HdrRoute, r)
	}
	remote := d.Remote
	if !strings.Contains(remote, "tag=") && d.RemoteTag != "" {
		remote += ";tag=" + d.RemoteTag
	}
	m.Set(sip.HdrFrom, d.Local)
	m.Set(sip.HdrTo, remote)
	m.Set(sip.HdrCallID, d.CallID)
	m.Set(sip.HdrCSeq, fmt.Sprintf("%d %s", cseq, method))
	return m
}

// forged is a subsequent request in no dialog, whose Route names routes.
func forged(method, ruri, callID string, routes []string) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri}
	m.Set(sip.HdrMaxForwards, "70")
	for _, r := range routes {
		m.Add(sip.HdrRoute, r)
	}
	m.Set(sip.HdrFrom, "<sip:prober@attacker.example>;tag=prober")
	m.Set(sip.HdrTo, "<sip:victim@"+voiceDomain+">;tag=victim")
	m.Set(sip.HdrCallID, callID)
	m.Set(sip.HdrCSeq, "7 "+method)
	m.Set(sip.HdrContact, "<sip:prober@192.0.2.66:5060>")
	if method == sip.MethodNotify {
		m.Set(sip.HdrEvent, "dialog")
		m.Set(sip.HdrSubscriptionState, "active;expires=600")
	}
	return m
}

// TestAccountsForgedInDialog: a request or ACK in no dialog the accounts
// function set up is answered 481 (the ACK dropped) and relayed nowhere:
// not to its Request-URI (here the sink, standing for a service on this
// host), not along a Route after the function's own entry, with or
// without a leg, and not to the phone of an account by its registered
// Contact, whoever sends it, a phone of another account included. Each
// refusal is counted (R7-ACC-RELAY).
func TestAccountsForgedInDialog(t *testing.T) {
	rg := startRelayRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	bob := rg.phone(ctx, relayB, "127.0.0.82")
	alice := rg.phone(ctx, relayA, "127.0.0.83")
	atBob := spy(bob)
	sk := newSink(t, "127.0.0.1")
	prober := listenOn(t, "127.0.0.84")
	edge := "<sip:" + relayEdge + ";lr"
	type probe struct {
		name, method, ruri string
		routes             []string
	}
	var probes []probe
	for _, leg := range []string{";acc=o", ";acc=t"} {
		for _, method := range []string{sip.MethodBye, sip.MethodInfo, sip.MethodMessage, sip.MethodNotify, sip.MethodInvite, sip.MethodOptions, sip.MethodUpdate} {
			probes = append(probes, probe{method + leg + ", the Request-URI at the sink", method, "sip:x@" + sk.addr(), []string{edge + leg + ">"}})
		}
		probes = append(probes,
			probe{"a Route on to the sink after " + leg, sip.MethodInfo, "sip:x@203.0.113.9", []string{edge + leg + ">", "<sip:" + sk.addr() + ";lr>"}},
			probe{"another account's registered Contact, " + leg, sip.MethodBye, bob.Contact, []string{edge + leg + ">"}},
			probe{"a Route on to another account's Contact after " + leg, sip.MethodInfo, "sip:x@203.0.113.9", []string{edge + leg + ">", "<" + bob.Contact + ";lr>"}},
		)
	}
	probes = append(probes,
		probe{"no leg, a Route on to the sink", sip.MethodInfo, "sip:x@203.0.113.9", []string{edge + ">", "<sip:" + sk.addr() + ";lr>"}},
		probe{"no Route, to this node itself", sip.MethodInfo, "sip:" + relayEdge, nil},
		probe{"a leg of no meaning", sip.MethodBye, "sip:x@" + sk.addr(), []string{edge + ";acc=x>"}},
		probe{"both legs", sip.MethodBye, "sip:x@" + sk.addr(), []string{edge + ";acc=o>", edge + ";acc=t>"}},
	)
	n := 0
	refused := 0
	send := func(from *ua.Transport, p probe) {
		t.Helper()
		n++
		resp := rg.ask(from, forged(p.method, p.ruri, fmt.Sprintf("forged-%d@attacker.example", n), p.routes))
		if resp == nil || resp.StatusCode != 481 {
			t.Errorf("%s: answered %s, want 481", p.name, statusOf(resp))
		}
		refused++
	}
	for _, p := range probes {
		send(prober, p)
	}
	// A phone of another account is no party either.
	send(alice.T, probe{"another account's phone, to the Contact", sip.MethodBye, bob.Contact, []string{edge + ";acc=t>"}})
	send(alice.T, probe{"another account's phone, to the sink", sip.MethodInfo, "sip:x@" + sk.addr(), []string{edge + ";acc=o>"}})
	acks := 0
	for _, routes := range [][]string{{edge + ";acc=t>"}, {edge + ";acc=o>"}, {edge + ";acc=o>", "<sip:" + sk.addr() + ";lr>"}, {edge + ">", "<sip:" + sk.addr() + ";lr>"}} {
		for _, ruri := range []string{"sip:x@" + sk.addr(), bob.Contact} {
			n++
			acks++
			rg.ack(prober, forged(sip.MethodAck, ruri, fmt.Sprintf("forged-%d@attacker.example", n), routes))
		}
	}
	sk.quiet(t, time.Second)
	select {
	case m := <-atBob:
		t.Errorf("a forged %s (Call-ID %s) reached the phone of another account", m.Method, m.CallID())
	default:
	}
	rg.refused(map[string]int{`kind="request",reason="no_dialog"`: refused, `kind="ack",reason="no_dialog"`: acks})
}

// TestAccountsDialogParties: inside a call between two accounts, the
// call's requests and ACKs sent by anyone but its parties (a host on the
// internet, the phone of a third account), as either party, are refused
// 403 (the ACK dropped) and reach no one. A party's request goes where
// the dialog says, whatever Route it adds (one on to the sink), and the
// call goes on: re-INVITE, INFO, BYE (R7-ACC-RELAY).
func TestAccountsDialogParties(t *testing.T) {
	rg := startRelayRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	alice := rg.phone(ctx, relayA, "127.0.0.83")
	bob := rg.phone(ctx, relayB, "127.0.0.82")
	carol := rg.phone(ctx, relayC, "127.0.0.85")
	atAlice, atBob := spy(alice), spy(bob)
	sk := newSink(t, "127.0.0.1")
	prober := listenOn(t, "127.0.0.84")
	dA, res, err := alice.Call(ctx, "sip:"+relayB+"@"+voiceDomain)
	if err != nil {
		t.Fatalf("call between two accounts: %v %s", err, statusOf(res))
	}
	dB := bob.Dialog(dA.CallID)
	if dB == nil {
		t.Fatal("the callee has no dialog")
	}
	outsiders := []struct {
		name string
		from *ua.Transport
		d    *ua.Dialog
	}{
		{"the internet as the callee", prober, dB},
		{"the internet as the caller", prober, dA},
		{"a third account's phone as the callee", carol.T, dB},
		{"a third account's phone as the caller", carol.T, dA},
	}
	seq := 100
	for _, tc := range outsiders {
		for _, method := range []string{sip.MethodBye, sip.MethodInfo, sip.MethodInvite} {
			seq++
			if resp := rg.ask(tc.from, dialogRequest(tc.d, method, seq)); resp == nil || resp.StatusCode != 403 {
				t.Errorf("%s, %s: answered %s, want 403", tc.name, method, statusOf(resp))
			}
		}
	}
	noneFor(t, atAlice, dA.CallID, "a request from outside the dialog")
	noneFor(t, atBob, dA.CallID, "a request from outside the dialog")
	// The phones take nothing at all, ACKs included (a UA hands no ACK
	// up, so what reaches its socket is counted).
	heardA, heardB := alice.T.Recv.Load(), bob.T.Recv.Load()
	for _, tc := range outsiders {
		rg.ack(tc.from, dialogRequest(tc.d, sip.MethodAck, 1))
	}
	time.Sleep(500 * time.Millisecond)
	if alice.T.Recv.Load() != heardA || bob.T.Recv.Load() != heardB {
		t.Error("an ACK from outside the dialog reached a phone")
	}
	rg.refused(map[string]int{`kind="request",reason="sender"`: 12, `kind="ack",reason="sender"`: 4})

	// The callee's INFO, with a Route on to the sink added after the
	// function's entry, goes to the caller.
	dB.CSeq++
	info := dialogRequest(dB, sip.MethodInfo, dB.CSeq)
	info.Del(sip.HdrRoute)
	info.Add(sip.HdrRoute, dB.RouteSet[0])
	info.Add(sip.HdrRoute, "<sip:"+sk.addr()+";lr>")
	for _, r := range dB.RouteSet[1:] {
		info.Add(sip.HdrRoute, r)
	}
	info.SetBody("application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n"))
	if resp := rg.ask(bob.T, info); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("the callee's INFO: %s", statusOf(resp))
	}
	waitFor(t, atAlice, sip.MethodInfo, dA.CallID, "the callee's INFO")
	// The caller's INFO and re-INVITE reach the callee.
	if resp, err := alice.Send(ctx, dA, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=1\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the caller's INFO: %v %s", err, statusOf(resp))
	}
	waitFor(t, atBob, sip.MethodInfo, dA.CallID, "the caller's INFO")
	resp, err := alice.Send(ctx, dA, sip.MethodInvite, "application/sdp", pcmaSDP(41702))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("the caller's re-INVITE: %v %s", err, statusOf(resp))
	}
	waitFor(t, atBob, sip.MethodInvite, dA.CallID, "the caller's re-INVITE")
	heard(t, bob.T, func() { rg.ack(alice.T, dialogRequest(dA, sip.MethodAck, dA.CSeq)) }, "the caller's ACK")
	// The callee hangs up.
	if bye, err := bob.Hangup(ctx, dB); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the callee's BYE: %v %s", err, statusOf(bye))
	}
	waitFor(t, atAlice, sip.MethodBye, dA.CallID, "the callee's BYE")
	sk.quiet(t, 500*time.Millisecond)
	rg.refused(map[string]int{`kind="request",reason="sender"`: 12, `kind="ack",reason="sender"`: 4})
}

// TestAccountsDialogFlows: what Home Voice phones do keeps working with
// subsequent requests relayed only in the dialogs this node set up:
//   - a call between two accounts, forked to both phones of the callee:
//     UPDATE and PRACK in an early dialog, the answer of one phone,
//     re-INVITE and its ACK, INFO and UPDATE either way, BYE;
//   - a phone whose NAT gives it another port mid-call: requests reach
//     it at the new port once it registers from there, and its own from
//     there are relayed;
//   - a call a trusted carrier delivers straight to the function: the
//     phone's re-INVITE, ACK and BYE reach the carrier, the carrier's ACK
//     and BYE the phone, and the internet's BYE in its name no one;
//   - a phone that moves to another network mid-call, registers there
//     and gives its new Contact in a re-INVITE: requests reach it there.
func TestAccountsDialogFlows(t *testing.T) {
	rg := startRelayRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	alice := rg.phone(ctx, relayA, "127.0.0.83")
	bob := rg.phone(ctx, relayB, "127.0.0.82")
	desk2 := rg.phone(ctx, relayB, "127.0.0.86")
	atAlice, atBob, atDesk2 := spy(alice), spy(bob), spy(desk2)
	sk := newSink(t, "127.0.0.1")

	// 1. Forked to both of the callee's phones; one answers.
	bob.SetRingDelay(1500 * time.Millisecond)
	desk2.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { return 0, nil }) // rings until cancelled
	early := make(chan *sip.Message, 4)
	alice.OnProvisional = func(m *sip.Message) {
		if m.StatusCode == 180 && m.ToTag() != "" {
			select {
			case early <- m:
			default:
			}
		}
	}
	type answered struct {
		d   *ua.Dialog
		res *sip.Message
		err error
	}
	done := make(chan answered, 1)
	go func() {
		d, res, err := alice.Call(ctx, "sip:"+relayB+"@"+voiceDomain)
		done <- answered{d, res, err}
	}()
	var ring *sip.Message
	select {
	case ring = <-early:
	case <-time.After(5 * time.Second):
		t.Fatal("no ringing with a To tag")
	}
	// An UPDATE in the early dialog the ringing set up (RFC 3311 §5.1).
	var routes []string
	rr := ring.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		routes = append(routes, rr[i])
	}
	contact, err := sip.ParseAddr(ring.Get(sip.HdrContact))
	if err != nil {
		t.Fatal(err)
	}
	early1 := &ua.Dialog{CallID: ring.CallID(), Local: ring.Get(sip.HdrFrom), Remote: ring.Get(sip.HdrTo), Target: contact.URI.String(), RouteSet: routes}
	if resp := rg.ask(alice.T, dialogRequest(early1, sip.MethodUpdate, 10)); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("UPDATE in an early dialog: %s", statusOf(resp))
	}
	prack := dialogRequest(early1, sip.MethodPrack, 11)
	prack.Set(sip.HdrRAck, "1 1 INVITE")
	if resp := rg.ask(alice.T, prack); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("PRACK in an early dialog: %s", statusOf(resp))
	}
	got := <-done
	if got.err != nil {
		t.Fatalf("call to two phones: %v %s", got.err, statusOf(got.res))
	}
	dA := got.d
	dB := bob.Dialog(dA.CallID)
	if dB == nil {
		t.Fatal("the phone that answered has no dialog")
	}
	if resp, err := alice.Send(ctx, dA, sip.MethodInvite, "application/sdp", pcmaSDP(41704)); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the caller's re-INVITE: %v %s", err, statusOf(resp))
	}
	waitFor(t, atBob, sip.MethodInvite, dA.CallID, "the caller's re-INVITE")
	heard(t, bob.T, func() { rg.ack(alice.T, dialogRequest(dA, sip.MethodAck, dA.CSeq)) }, "the caller's ACK")
	if resp, err := bob.Send(ctx, dB, sip.MethodInvite, "application/sdp", pcmaSDP(41706)); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the callee's re-INVITE: %v %s", err, statusOf(resp))
	}
	waitFor(t, atAlice, sip.MethodInvite, dA.CallID, "the callee's re-INVITE")
	heard(t, alice.T, func() { rg.ack(bob.T, dialogRequest(dB, sip.MethodAck, dB.CSeq)) }, "the callee's ACK")
	for _, side := range []struct {
		u    *ua.UA
		d    *ua.Dialog
		at   chan *sip.Message
		what string
	}{{alice, dA, atBob, "the caller's"}, {bob, dB, atAlice, "the callee's"}} {
		if resp, err := side.u.Send(ctx, side.d, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=9\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s INFO: %v %s", side.what, err, statusOf(resp))
		}
		waitFor(t, side.at, sip.MethodInfo, dA.CallID, side.what+" INFO")
		if resp, err := side.u.Send(ctx, side.d, sip.MethodUpdate, "", nil); err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s UPDATE: %v %s", side.what, err, statusOf(resp))
		}
	}
	noneFor(t, atDesk2, dA.CallID, "the phone that did not answer")
	if bye, err := bob.Hangup(ctx, dB); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the callee's BYE: %v %s", err, statusOf(bye))
	}
	waitFor(t, atAlice, sip.MethodBye, dA.CallID, "the callee's BYE")

	// 2. The callee's NAT gives it another port mid-call: it registers
	// from there, with the same Contact.
	bob.SetRingDelay(0)
	dA, res, err := alice.Call(ctx, "sip:"+relayB+"@"+voiceDomain)
	if err != nil {
		t.Fatalf("second call: %v %s", err, statusOf(res))
	}
	dB = bob.Dialog(dA.CallID)
	if dB == nil {
		t.Fatal("no dialog at the phone that answered the second call")
	}
	moved, err := ua.New(listenOn(t, "127.0.0.82"), ua.Config{IMSI: relayB, Username: relayB, Domain: voiceDomain, Password: deskPass, PCSCF: rg.edge})
	if err != nil {
		t.Fatal(err)
	}
	moved.Contact = bob.Contact
	if err := moved.Register(ctx, 600); err != nil {
		t.Fatalf("REGISTER from the new port: %v", err)
	}
	atMoved := spy(moved)
	if resp, err := alice.Send(ctx, dA, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=2\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("INFO to the phone at its new port: %v %s", err, statusOf(resp))
	}
	waitFor(t, atMoved, sip.MethodInfo, dA.CallID, "INFO to the phone at its new port")
	if resp, err := moved.Send(ctx, dB, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=3\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("INFO from the phone's new port: %v %s", err, statusOf(resp))
	}
	waitFor(t, atAlice, sip.MethodInfo, dA.CallID, "INFO from the phone's new port")
	if bye, err := alice.Hangup(ctx, dA); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the caller's BYE to the moved phone: %v %s", err, statusOf(bye))
	}
	waitFor(t, atMoved, sip.MethodBye, dA.CallID, "the caller's BYE to the moved phone")

	// 3. A trusted carrier delivers calls for the account straight to the
	// function.
	carrier := newRelayCarrier(t)
	prober := listenOn(t, "127.0.0.84")
	// The phone of the account that answers: the one at its NAT's new
	// port (the other rings until the call is cancelled).
	answering := func(callID string) (*ua.UA, *ua.Dialog, chan *sip.Message) {
		t.Helper()
		for _, p := range []struct {
			u  *ua.UA
			at chan *sip.Message
		}{{moved, atMoved}, {desk2, atDesk2}} {
			if d := p.u.Dialog(callID); d != nil {
				return p.u, d, p.at
			}
		}
		t.Fatal("no phone of the account answered the carrier's call")
		return nil, nil, nil
	}
	// inDialog is the carrier's request in the dialog its call set up,
	// along the route set the answer gave.
	inDialog := func(method string, in, answer *sip.Message, cseq int) *sip.Message {
		m := &sip.Message{Method: method}
		if c, err := sip.ParseAddr(answer.Get(sip.HdrContact)); err == nil {
			m.RequestURI = c.URI.String()
		}
		rr := answer.Values(sip.HdrRecordRoute)
		for i := len(rr) - 1; i >= 0; i-- {
			m.Add(sip.HdrRoute, rr[i])
		}
		m.Set(sip.HdrMaxForwards, "70")
		m.Set(sip.HdrFrom, in.Get(sip.HdrFrom))
		m.Set(sip.HdrTo, answer.Get(sip.HdrTo))
		m.Set(sip.HdrCallID, in.CallID())
		m.Set(sip.HdrCSeq, fmt.Sprintf("%d %s", cseq, method))
		return m
	}
	deliver := func(callID string) (in, answer *sip.Message, phone *ua.UA, d *ua.Dialog, at chan *sip.Message) {
		t.Helper()
		in = &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + relayB + "@" + relayEdge}
		in.Set(sip.HdrMaxForwards, "70")
		in.Set(sip.HdrFrom, "<sip:441632960000@carrier.example>;tag=carrier")
		in.Set(sip.HdrTo, "<sip:"+relayB+"@"+voiceDomain+">")
		in.Set(sip.HdrCallID, callID)
		in.Set(sip.HdrCSeq, "1 INVITE")
		in.Set(sip.HdrContact, "<sip:carrier@"+carrier.tr.Local().String()+">")
		in.SetBody("application/sdp", pcmaSDP(41500))
		answer, err := carrier.tr.Do(ctx, in, rg.edge, nil)
		if err != nil || answer.StatusCode != 200 {
			t.Fatalf("the carrier's call: %v %s", err, statusOf(answer))
		}
		phone, d, at = answering(callID)
		heard(t, phone.T, func() { rg.ack(carrier.tr, inDialog(sip.MethodAck, in, answer, 1)) }, "the carrier's ACK")
		return in, answer, phone, d, at
	}
	in, answer, phone, dPhone, _ := deliver("direct-1@carrier.example")
	// The internet's BYE in the carrier's name reaches no one.
	if resp := rg.ask(prober, inDialog(sip.MethodBye, in, answer, 5)); resp == nil || resp.StatusCode != 403 {
		t.Errorf("the internet's BYE in the carrier's name: %s, want 403", statusOf(resp))
	}
	// The phone's re-INVITE, its ACK and its BYE reach the carrier.
	if resp, err := phone.Send(ctx, dPhone, sip.MethodInvite, "application/sdp", pcmaSDP(41708)); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the phone's re-INVITE to the carrier: %v %s", err, statusOf(resp))
	}
	waitFor(t, carrier.got, sip.MethodInvite, in.CallID(), "the phone's re-INVITE at the carrier")
	rg.ack(phone.T, dialogRequest(dPhone, sip.MethodAck, dPhone.CSeq))
	waitFor(t, carrier.got, sip.MethodAck, in.CallID(), "the phone's ACK at the carrier")
	if bye, err := phone.Hangup(ctx, dPhone); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the phone's BYE to the carrier: %v %s", err, statusOf(bye))
	}
	waitFor(t, carrier.got, sip.MethodBye, in.CallID(), "the phone's BYE at the carrier")
	// The carrier's BYE reaches the phone.
	in, answer, _, _, at := deliver("direct-2@carrier.example")
	if resp := rg.ask(carrier.tr, inDialog(sip.MethodBye, in, answer, 2)); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("the carrier's BYE: %s", statusOf(resp))
	}
	waitFor(t, at, sip.MethodBye, in.CallID(), "the carrier's BYE")

	// 4. The callee's phone moves to another network mid-call: it
	// registers its new Contact from there, and gives it in a re-INVITE
	// (RFC 3261 §12.2); the caller's requests reach it there, and its own
	// from there are relayed.
	dA, res, err = alice.Call(ctx, "sip:"+relayB+"@"+voiceDomain)
	if err != nil {
		t.Fatalf("fourth call: %v %s", err, statusOf(res))
	}
	dB = moved.Dialog(dA.CallID)
	if dB == nil {
		t.Fatal("the phone did not answer the fourth call")
	}
	roamed, err := ua.New(listenOn(t, "127.0.0.87"), ua.Config{IMSI: relayB, Username: relayB, Domain: voiceDomain, Password: deskPass, PCSCF: rg.edge})
	if err != nil {
		t.Fatal(err)
	}
	if err := roamed.Register(ctx, 600); err != nil {
		t.Fatalf("REGISTER from the other network: %v", err)
	}
	atRoamed := spy(roamed)
	newContact := sip.Header{Name: sip.HdrContact, Value: "<" + roamed.Contact + ">"}
	if resp, err := roamed.Send(ctx, dB, sip.MethodInvite, "application/sdp", pcmaSDP(41710), newContact); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the re-INVITE from the other network: %v %s", err, statusOf(resp))
	}
	waitFor(t, atAlice, sip.MethodInvite, dA.CallID, "the re-INVITE from the other network")
	heard(t, alice.T, func() { rg.ack(roamed.T, dialogRequest(dB, sip.MethodAck, dB.CSeq)) }, "the ACK from the other network")
	if resp, err := alice.Send(ctx, dA, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=4\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("INFO to the phone on the other network: %v %s", err, statusOf(resp))
	}
	waitFor(t, atRoamed, sip.MethodInfo, dA.CallID, "INFO to the phone on the other network")
	noneFor(t, atMoved, dA.CallID, "the phone's registration it left")
	if bye, err := roamed.Hangup(ctx, dB); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE from the other network: %v %s", err, statusOf(bye))
	}
	waitFor(t, atAlice, sip.MethodBye, dA.CallID, "BYE from the other network")
	sk.quiet(t, 300*time.Millisecond)
	// Nothing of what the parties sent was refused.
	rg.refused(map[string]int{`kind="request",reason="sender"`: 1})
}

// TestAccountsSubscription: a phone's subscription to its mailbox (RFC
// 3842) is a dialog of its own: its NOTIFYs reach the phone, its refresh
// and its end reach the application server, and a NOTIFY in its name
// from the internet is refused 403 and reaches no one.
func TestAccountsSubscription(t *testing.T) {
	rg := startRelayRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	alice := rg.phone(ctx, relayA, "127.0.0.83")
	atAlice := spy(alice)
	prober := listenOn(t, "127.0.0.84")
	callID := "mwi-1@phone.example"
	ruri := "sip:" + relayA + "@" + voiceDomain
	ha1 := accounts.HA1(relayA, "lodestar", deskPass)
	subscribe := func(cseq int, auth string) *sip.Message {
		m := &sip.Message{Method: sip.MethodSubscribe, RequestURI: ruri}
		m.Set(sip.HdrMaxForwards, "70")
		m.Set(sip.HdrRoute, "<sip:"+relayEdge+";lr>")
		m.Set(sip.HdrFrom, "<"+ruri+">;tag=desk")
		m.Set(sip.HdrTo, "<"+ruri+">")
		m.Set(sip.HdrCallID, callID)
		m.Set(sip.HdrCSeq, fmt.Sprintf("%d SUBSCRIBE", cseq))
		m.Set(sip.HdrContact, "<"+alice.Contact+">")
		m.Set(sip.HdrEvent, "message-summary")
		m.Set(sip.HdrAccept, "application/simple-message-summary")
		m.Set(sip.HdrExpires, "600")
		if auth != "" {
			m.Set(sip.HdrProxyAuthorization, auth)
		}
		return m
	}
	ch := rg.ask(alice.T, subscribe(1, ""))
	if ch == nil || ch.StatusCode != 407 {
		t.Fatalf("SUBSCRIBE without credentials: %s", statusOf(ch))
	}
	c, err := sip.ParseAuth(ch.Get(sip.HdrProxyAuthenticate))
	if err != nil {
		t.Fatal(err)
	}
	nonce := c.Get("nonce")
	digest := sip.DigestResponse(md5.New, ha1, sip.MethodSubscribe, ruri, nonce, "00000001", "0a4f113b", "auth", nil)
	auth := fmt.Sprintf(`Digest username="%s", realm="lodestar", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=00000001, cnonce="0a4f113b"`,
		relayA, nonce, ruri, digest)
	ok := rg.ask(alice.T, subscribe(2, auth))
	if ok == nil || ok.StatusCode/100 != 2 || ok.ToTag() == "" {
		t.Fatalf("SUBSCRIBE: %s", statusOf(ok))
	}
	waitFor(t, atAlice, sip.MethodNotify, callID, "the first NOTIFY")
	var routes []string
	rr := ok.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		routes = append(routes, rr[i])
	}
	target, err := sip.ParseAddr(ok.Get(sip.HdrContact))
	if err != nil {
		t.Fatal(err)
	}
	d := &ua.Dialog{CallID: callID, Local: "<" + ruri + ">;tag=desk", Remote: ok.Get(sip.HdrTo), Target: target.URI.String(), RouteSet: routes}
	// A NOTIFY in the notifier's name, from the internet.
	notify := dialogRequest(&ua.Dialog{CallID: callID, Local: ok.Get(sip.HdrTo), Remote: "<" + ruri + ">;tag=desk", Target: alice.Contact,
		RouteSet: []string{"<sip:" + relayEdge + ";lr;acc=o>"}}, sip.MethodNotify, 99)
	notify.Set(sip.HdrEvent, "message-summary")
	notify.Set(sip.HdrSubscriptionState, "active;expires=600")
	notify.SetBody("application/simple-message-summary", []byte("Messages-Waiting: yes\r\nVoice-Message: 9/9 (0/0)\r\n"))
	if resp := rg.ask(prober, notify); resp == nil || resp.StatusCode != 403 {
		t.Errorf("a NOTIFY from the internet: %s, want 403", statusOf(resp))
	}
	// The refresh, and the end.
	for i, expires := range []string{"600", "0"} {
		m := dialogRequest(d, sip.MethodSubscribe, 3+i)
		m.Set(sip.HdrEvent, "message-summary")
		m.Set(sip.HdrExpires, expires)
		m.Set(sip.HdrContact, "<"+alice.Contact+">")
		if resp := rg.ask(alice.T, m); resp == nil || resp.StatusCode/100 != 2 {
			t.Fatalf("SUBSCRIBE in the dialog, Expires %s: %s", expires, statusOf(resp))
		}
		n := waitFor(t, atAlice, sip.MethodNotify, callID, "NOTIFY after SUBSCRIBE with Expires "+expires)
		if strings.Contains(string(n.Body), "9/9") {
			t.Error("the forged NOTIFY reached the phone")
		}
	}
	rg.refused(map[string]int{`kind="request",reason="sender"`: 1})
}

// TestAccountsDialogAcrossNodes: a call between phones of two accounts
// registered at two nodes of a cluster (one node delivers it to the other,
// which holds the callee's phone) is relayed node to node in its dialog:
// INFO either way, and the BYE, reach the other phone; the dialog's
// requests from outside the cluster in a phone's name are refused at
// either node.
func TestAccountsDialogAcrossNodes(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	york := clusterNode(t, hss, "york-1", "york", "full", 24930, nil)
	bristol := clusterNode(t, hss, "bristol-1", "bristol", "full", 24940, york)
	eventuallyApp(t, "the two nodes linked", func() bool { return york.Cluster.Alive("bristol-1") && bristol.Cluster.Alive("york-1") })
	for _, n := range []string{relayA, relayB} {
		if err := york.A.Users.Put(accounts.User{Username: n, Number: n, HA1: accounts.HA1(n, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	eventuallyApp(t, "the accounts at Bristol", func() bool {
		_, a := bristol.A.Users.Get(relayA)
		_, b := bristol.A.Users.Get(relayB)
		return a && b
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	desk := func(user, ip string, edge int) *ua.UA {
		t.Helper()
		u, err := ua.New(listenOn(t, ip), ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass,
			PCSCF: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", edge))})
		if err != nil {
			t.Fatal(err)
		}
		u.MediaSDP, u.MediaPort = pcmaSDP, 41720
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("%s REGISTER: %v", user, err)
		}
		return u
	}
	inYork, inBristol := desk(relayB, "127.0.0.88", 24933), desk(relayA, "127.0.0.89", 24943)
	atYork, atBristol := spy(inYork), spy(inBristol)
	eventuallyApp(t, "Bristol knows where the York phone is", func() bool { return len(bristol.A.RemoteNodes(relayB, nil)) == 1 })
	dA, res, err := inBristol.Call(ctx, "sip:"+relayB+"@"+voiceDomain)
	if err != nil {
		t.Fatalf("call to a phone at the other node: %v %s", err, statusOf(res))
	}
	dB := inYork.Dialog(dA.CallID)
	if dB == nil {
		t.Fatal("the York phone has no dialog")
	}
	// From outside the cluster, in either phone's name, at its node.
	prober := listenOn(t, "127.0.0.84")
	for _, tc := range []struct {
		name string
		d    *ua.Dialog
		at   string
	}{{"the York phone", dB, dB.RouteSet[0]}, {"the Bristol phone", dA, dA.RouteSet[0]}} {
		m := dialogRequest(tc.d, sip.MethodBye, 50)
		first, err := sip.ParseAddr(tc.at)
		if err != nil {
			t.Fatal(err)
		}
		ip, _ := first.URI.IP()
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, err := prober.Do(ctx, m, netip.AddrPortFrom(ip, uint16(first.URI.PortOrDefault())), nil)
		cancel()
		if err != nil || resp.StatusCode != 403 {
			t.Errorf("a BYE from outside in %s's name: %v %s, want 403", tc.name, err, statusOf(resp))
		}
	}
	noneFor(t, atYork, dA.CallID, "a request from outside")
	noneFor(t, atBristol, dA.CallID, "a request from outside")
	// The phones' requests, either way.
	if resp, err := inBristol.Send(ctx, dA, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=6\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("INFO to the other node's phone: %v %s", err, statusOf(resp))
	}
	waitFor(t, atYork, sip.MethodInfo, dA.CallID, "INFO to the other node's phone")
	if resp, err := inYork.Send(ctx, dB, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=7\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("INFO from the other node's phone: %v %s", err, statusOf(resp))
	}
	waitFor(t, atBristol, sip.MethodInfo, dA.CallID, "INFO from the other node's phone")
	if bye, err := inYork.Hangup(ctx, dB); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE from the other node's phone: %v %s", err, statusOf(bye))
	}
	waitFor(t, atBristol, sip.MethodBye, dA.CallID, "BYE from the other node's phone")
	rang := false
	for _, c := range york.Calls.Recent(20, "") {
		rang = rang || c.CallID == dA.CallID && c.Function == "accounts" && c.Leg == "term"
	}
	if !rang {
		t.Error("the York node did not deliver the call to its phone")
	}
}
