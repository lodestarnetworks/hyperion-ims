package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// accountsR11Carrier is a trusted carrier's SIP socket: it takes every
// response to what it sends, and answers what is sent to it (but an ACK)
// with 200 OK.
type accountsR11Carrier struct {
	t         *testing.T
	conn      *net.UDPConn
	local     *net.UDPAddr
	edge      netip.AddrPort
	responses chan *sip.Message
}

func accountsR11NewCarrier(t *testing.T, ip string, edge netip.AddrPort) *accountsR11Carrier {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &accountsR11Carrier{t: t, conn: conn, local: conn.LocalAddr().(*net.UDPAddr), edge: edge, responses: make(chan *sip.Message, 64)}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			m, err := sip.Parse(buf[:n])
			switch {
			case err != nil:
			case !m.IsRequest():
				c.responses <- m
			case m.Method != sip.MethodAck:
				_, _ = conn.WriteToUDPAddrPort(sip.NewResponse(m, 200, "OK", "").Bytes(), src)
			}
		}
	}()
	return c
}

// invite is the carrier's INVITE of a call to an account, with an offer
// (none when body is nil).
func (c *accountsR11Carrier) invite(callID, user string, body []byte, extra ...sip.Header) *sip.Message {
	inv := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + user + "@" + c.edge.String()}
	inv.Set(sip.HdrMaxForwards, "70")
	inv.Set(sip.HdrFrom, c.from())
	inv.Set(sip.HdrTo, "<sip:"+user+"@"+voiceDomain+">")
	inv.Set(sip.HdrCallID, callID)
	inv.Set(sip.HdrCSeq, "1 INVITE")
	inv.Set(sip.HdrContact, fmt.Sprintf("<sip:carrier@%s:%d>", c.local.IP, c.local.Port))
	inv.Headers = append(inv.Headers, extra...)
	if body != nil {
		inv.SetBody("application/sdp", body)
	}
	return inv
}

func (c *accountsR11Carrier) from() string { return "<sip:441632960000@carrier.example>;tag=carrier-1" }

func (c *accountsR11Carrier) send(m *sip.Message) {
	c.t.Helper()
	m.Prepend(sip.HdrVia, sip.FormatVia("UDP", c.local.IP.String(), c.local.Port, sip.NewBranch(), true))
	if _, err := c.conn.WriteToUDPAddrPort(m.Bytes(), c.edge); err != nil {
		c.t.Fatal(err)
	}
}

// await is the next response with a status code from lo to hi to a
// request with the method, in a dialog with a callee's tag other than
// those given; it passes over the others.
func (c *accountsR11Carrier) await(method string, lo, hi int, not ...string) *sip.Message {
	c.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-c.responses:
			if m.StatusCode >= lo && m.StatusCode <= hi && m.CSeqMethod() == method && !slices.Contains(not, m.ToTag()) {
				return m
			}
		case <-deadline:
			c.t.Fatalf("no %d-%d response to the carrier's %s", lo, hi, method)
			return nil
		}
	}
}

// dialogOf is the carrier's dialog that a response to its INVITE sets up.
func (c *accountsR11Carrier) dialogOf(resp *sip.Message) *ua.Dialog {
	c.t.Helper()
	contact, err := sip.ParseAddr(resp.Get(sip.HdrContact))
	if err != nil {
		c.t.Fatalf("%s without a Contact: %v", statusOf(resp), err)
	}
	var routes []string
	rr := resp.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		routes = append(routes, rr[i])
	}
	return &ua.Dialog{CallID: resp.CallID(), Local: c.from(), Remote: resp.Get(sip.HdrTo), Target: contact.URI.String(), RouteSet: routes}
}

// accountsR11Phone is a registered phone whose socket a test answers in
// place of its UA (Detach): it hands up every request the phone gets, and
// answers all but an INVITE and an ACK with 200 OK; a CANCEL also ends
// the INVITE it cancels with 487 (RFC 3261 §9.2), in the phone's dialog.
type accountsR11Phone struct {
	u   *ua.UA
	tag string
	got chan *sip.Message
	mu  sync.Mutex
	inv *sip.Message // the INVITE the phone rings for
}

func accountsR11RawPhone(u *ua.UA, tag string) *accountsR11Phone {
	p := &accountsR11Phone{u: u, tag: tag, got: make(chan *sip.Message, 64)}
	u.Detach()
	u.T.SetHandler(func(m *sip.Message) {
		switch {
		case m.Method == sip.MethodInvite && m.ToTag() == "":
			p.mu.Lock()
			p.inv = m
			p.mu.Unlock()
		case m.Method == sip.MethodCancel:
			u.T.Respond(m, 200, "OK", "")
			p.mu.Lock()
			inv := p.inv
			p.mu.Unlock()
			if inv != nil {
				p.reply(inv, 487, nil)
			}
		case m.Method != sip.MethodAck:
			u.T.Respond(m, 200, "OK", "")
		}
		p.got <- m
	})
	return p
}

// reply answers the INVITE the phone got in its dialog, with what a UAS
// copies into a response that sets one up (RFC 3261 §12.1.1): the
// Record-Route, and its Contact.
func (p *accountsR11Phone) reply(inv *sip.Message, code int, body []byte, extra ...sip.Header) {
	r := sip.NewResponse(inv, code, "", p.tag)
	for _, v := range inv.GetAll(sip.HdrRecordRoute) {
		r.Add(sip.HdrRecordRoute, v)
	}
	r.Set(sip.HdrContact, "<"+p.u.Contact+">")
	r.Headers = append(r.Headers, extra...)
	if body != nil {
		r.SetBody("application/sdp", body)
	}
	_ = p.u.T.Send(r, inv.Recv.Src)
}

// next is the next request with the method the phone got; it passes over
// the others.
func (p *accountsR11Phone) next(t *testing.T, method, what string) *sip.Message {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-p.got:
			if m.Method == method {
				return m
			}
		case <-deadline:
			t.Fatalf("%s: no %s reached the phone", what, method)
			return nil
		}
	}
}

// accountsR11Record is the record of an account's call leg once it has
// ended.
func accountsR11Record(t *testing.T, a *App, callID string) calls.Call {
	t.Helper()
	key := calls.Key("accounts", callID, "t")
	deadline := time.Now().Add(3 * time.Second)
	for {
		for _, c := range a.Calls.Recent(100, callID) {
			if c.Key == key {
				return c
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the call's leg did not end")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// accountsR11Quiet checks that nothing reached a media socket.
func accountsR11Quiet(t *testing.T, c *net.UDPConn, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := c.Read(make([]byte, 2048)); err == nil {
		t.Errorf("%d bytes of the call's media went %s", n, what)
	}
}

// TestAccountsLateOfferTwoAnswers (R11-ACC-DOUBLE-ANSWER-TESTS): as in
// TestAccountsTwoAnswers, but the carrier's INVITE has no offer, so each
// phone's 200 OK carries one. The first's reaches the carrier through the
// anchor; the second's 200 OK goes on with no session description (the
// carrier has nothing to answer there, and ends that dialog). The carrier
// answers in the ACK of the first dialog, which the phone gets with the
// anchor's answer, and acknowledges the second with an answer too, which
// does not reach the anchor: the call's audio crosses it between the
// carrier and the first phone both ways, before and after a BYE ends the
// second dialog, and none goes where the second dialog's answer said.
func TestAccountsLateOfferTwoAnswers(t *testing.T) {
	const edge = "127.0.0.141:5060"
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-late", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-late"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.144"},
			Media: "builtin", SRTP: "off"}
		c.Media.Builtin.Address = "127.0.0.145"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 49700, 49749
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	if err := a.A.Users.Put(accounts.User{Username: relayA, Number: relayA, HA1: accounts.HA1(relayA, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	rg := &relayRig{t: t, app: a, edge: netip.MustParseAddrPort(edge)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	firstUA, second := rg.phone(ctx, relayA, "127.0.0.142"), rg.phone(ctx, relayA, "127.0.0.143")
	if n := len(a.A.Bindings(relayA)); n != 2 {
		t.Fatalf("%d bindings, want the two phones'", n)
	}
	first := accountsR11RawPhone(firstUA, "first-1")
	atSecond := spy(second)
	rtpFirst, rtpSecond := udpOn(t, "127.0.0.142"), udpOn(t, "127.0.0.143")
	carrierRTP, decoy := udpOn(t, "127.0.0.144"), udpOn(t, "127.0.0.144")
	carrier := accountsR11NewCarrier(t, "127.0.0.144", rg.edge)
	anchored := func(at netip.AddrPort, what string) netip.AddrPort {
		t.Helper()
		if at.Addr().String() != "127.0.0.145" || at.Port() < 49700 || at.Port() > 49749 {
			t.Fatalf("%s: %v is not the media anchor", what, at)
		}
		return at
	}

	// The first phone answers at once; the second once the first has, as
	// if its 200 OK had crossed the CANCEL of its fork.
	firstAnswered := make(chan struct{})
	second.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		select {
		case <-firstAnswered:
		case <-time.After(2 * time.Second):
		}
		time.Sleep(100 * time.Millisecond)
		return 200, pcmaSDPAt("127.0.0.143", portOf(rtpSecond), "sendrecv")
	})
	const callID = "late-two-answers@carrier.example"
	carrier.send(carrier.invite(callID, relayA, nil))
	inv := first.next(t, sip.MethodInvite, "the call")
	if len(inv.Body) != 0 {
		t.Fatalf("the INVITE reached the phone with a session description:\n%s", inv.Body)
	}
	first.reply(inv, 200, pcmaSDPAt("127.0.0.142", portOf(rtpFirst), "sendrecv"))
	okFirst := carrier.await(sip.MethodInvite, 200, 299)
	close(firstAnswered)
	okSecond := carrier.await(sip.MethodInvite, 200, 299, okFirst.ToTag())
	if okFirst.ToTag() != "first-1" {
		t.Fatalf("the first 200 OK at the carrier is not the first phone's (tag %q)", okFirst.ToTag())
	}
	toRelay := anchored(sdpTarget(t, okFirst.SDP()), "the offer at the carrier")
	if len(okSecond.Body) != 0 || okSecond.Get(sip.HdrContentType) != "" {
		t.Errorf("the second 200 OK carries a session description:\n%s", okSecond.Body)
	}

	// The carrier answers in the ACK of the first dialog, and acknowledges
	// the second with an answer of its own.
	dFirst, dSecond := carrier.dialogOf(okFirst), carrier.dialogOf(okSecond)
	ack := dialogRequest(dFirst, sip.MethodAck, 1)
	ack.SetBody("application/sdp", pcmaSDPAt("127.0.0.144", portOf(carrierRTP), "sendrecv"))
	carrier.send(ack)
	answer := first.next(t, sip.MethodAck, "the carrier's answer")
	fromFirst := anchored(sdpTarget(t, answer.SDP()), "the answer at the phone")
	heard(t, second.T, func() {
		ack := dialogRequest(dSecond, sip.MethodAck, 1)
		ack.SetBody("application/sdp", pcmaSDPAt("127.0.0.144", portOf(decoy), "sendrecv"))
		carrier.send(ack)
	}, "the ACK of the second dialog")
	// The first phone speaks first: what the anchor sends the carrier
	// goes where the carrier's answer said, not where its packets came
	// from (a relay learns that, RFC 4961).
	var seq uint16
	rtpBetween(t, rtpFirst, carrierRTP, fromFirst, toRelay, 5, &seq)
	rtpBetween(t, carrierRTP, rtpFirst, toRelay, fromFirst, 5, &seq)

	// The carrier ends the second dialog; the call goes on.
	carrier.send(dialogRequest(dSecond, sip.MethodBye, 2))
	if bye := carrier.await(sip.MethodBye, 200, 699); bye.StatusCode != 200 || bye.ToTag() != okSecond.ToTag() {
		t.Fatalf("the BYE of the second dialog: %s (tag %q)", statusOf(bye), bye.ToTag())
	}
	waitFor(t, atSecond, sip.MethodBye, callID, "the BYE of the second dialog")
	if _, ok := a.Calls.Get(calls.Key("accounts", callID, "t")); !ok {
		t.Fatal("the call's leg ended with the BYE of the second dialog")
	}
	rtpBetween(t, carrierRTP, rtpFirst, toRelay, fromFirst, 5, &seq)
	info := dialogRequest(dFirst, sip.MethodInfo, 2)
	info.SetBody("application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n"))
	carrier.send(info)
	if resp := carrier.await(sip.MethodInfo, 200, 699); resp.StatusCode != 200 {
		t.Fatalf("INFO in the call answered first: %s", statusOf(resp))
	}
	first.next(t, sip.MethodInfo, "INFO in the call answered first")
	carrier.send(dialogRequest(dFirst, sip.MethodBye, 3))
	if bye := carrier.await(sip.MethodBye, 200, 699); bye.StatusCode != 200 {
		t.Fatalf("the BYE of the call answered first: %s", statusOf(bye))
	}
	first.next(t, sip.MethodBye, "the BYE of the call answered first")
	accountsR11Quiet(t, decoy, "where the second dialog's answer said")
	accountsR11Quiet(t, rtpSecond, "to the second phone")
	if rec := accountsR11Record(t, a, callID); rec.State != "ended" || rec.EndedBy != "party" || rec.Callee != "+"+relayA ||
		rec.MediaStats == nil || rec.MediaStats.FromCaller.Packets == 0 || rec.MediaStats.FromCallee.Packets == 0 {
		t.Errorf("the call's record: %s, ended by %q, callee %q, media %+v", rec.State, rec.EndedBy, rec.Callee, rec.MediaStats)
	}
	rg.refused(map[string]int{})
}

// TestAccountsTwoAccountsAnswer (R11-ACC-DOUBLE-ANSWER-TESTS): a flexible
// alerting group (TS 24.239) of two accounts rings a phone of each, with
// one INVITE forked to the accounts function once for each account, on
// one call leg. A's phone answers, and B's answers too, its 200 OK
// crossing the CANCEL of its fork, in its own request: it reaches the
// caller with no phone's address, and does not take the call's media.
// The call's audio crosses the anchor between the caller and A's phone
// both ways, and its record names A.
func TestAccountsTwoAccountsAnswer(t *testing.T) {
	const edge = "127.0.0.146:5060"
	a, newUE := startTASWithSubscribers(t, map[string]string{"001010000000004": davePhone}, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-two-accounts", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-two-accounts"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", SRTP: "off"}
		c.Media.Builtin.Address = "127.0.0.145"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 49800, 49849
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{relayA, relayB} {
		if err := a.A.Users.Put(accounts.User{Username: n, Number: n, HA1: accounts.HA1(n, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	rg := &relayRig{t: t, app: a, edge: netip.MustParseAddrPort(edge)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	phoneA, phoneB := rg.phone(ctx, relayA, "127.0.0.147"), rg.phone(ctx, relayB, "127.0.0.148")
	newUE("001010000000002")
	newUE("001010000000003") // the pilot, Carol
	dave, daveRTP := newUE("001010000000004")
	atA := spy(phoneA)
	rtpA, rtpB := udpOn(t, "127.0.0.147"), udpOn(t, "127.0.0.148")
	anchored := func(at netip.AddrPort, what string) netip.AddrPort {
		t.Helper()
		if at.Addr().String() != "127.0.0.145" || at.Port() < 49800 || at.Port() > 49849 {
			t.Fatalf("%s: %v is not the media anchor", what, at)
		}
		return at
	}
	setServices(t, a, carolPhone, func(s *tas.Services) {
		s.Alerting = tas.FlexAlert{Members: []string{"+" + relayB, "+" + relayA}}
	})
	rangA := make(chan *sip.Message, 4)
	phoneA.SetRingDelay(100 * time.Millisecond)
	phoneA.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		rangA <- inv
		return 200, pcmaSDPAt("127.0.0.147", portOf(rtpA), "sendrecv")
	})
	aAnswered := make(chan struct{})
	phoneB.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		select {
		case <-aAnswered:
		case <-time.After(5 * time.Second):
		}
		time.Sleep(100 * time.Millisecond) // the CANCEL of its fork arrives
		return 200, pcmaSDPAt("127.0.0.148", portOf(rtpB), "sendrecv")
	})
	dlg, res, err := dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call to the group: %v %s", err, statusOf(res))
	}
	toRelay := anchored(sdpTarget(t, res.Body), "the answer at the caller")
	ringA := next(t, rangA, "A's phone's INVITE")
	fromA := anchored(sdpTarget(t, ringA.Body), "the offer at A's phone")
	if phoneA.Dialog(dlg.CallID) == nil {
		t.Fatal("the call should be A's, whose phone answered first")
	}

	// B's phone answers; its 200 OK reaches the caller, which drops it.
	before := dave.T.Recv.Load()
	close(aAnswered)
	deadline := time.Now().Add(5 * time.Second)
	for phoneB.Dialog(dlg.CallID) == nil || dave.T.Recv.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("the 200 OK of B's phone did not reach the caller")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if _, ok := a.Calls.Get(calls.Key("accounts", dlg.CallID, "t")); !ok {
		t.Fatal("the call's leg ended")
	}
	var seq uint16
	rtpBetween(t, daveRTP, rtpA, toRelay, fromA, 5, &seq)
	if resp, err := dave.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the caller's INFO: %v %s", err, statusOf(resp))
	}
	waitFor(t, atA, sip.MethodInfo, dlg.CallID, "the caller's INFO")
	rtpBetween(t, daveRTP, rtpA, toRelay, fromA, 5, &seq)
	if bye, err := dave.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the caller's BYE: %v %s", err, statusOf(bye))
	}
	waitFor(t, atA, sip.MethodBye, dlg.CallID, "the caller's BYE")
	accountsR11Quiet(t, rtpB, "to B's phone")
	if c := accountsR11Record(t, a, dlg.CallID); c.State != "ended" || c.EndedBy != "party" || c.Callee != "+"+relayA || c.UE != relayA ||
		c.MediaStats == nil || c.MediaStats.FromCaller.Packets == 0 || c.MediaStats.FromCallee.Packets == 0 {
		t.Errorf("the call's record: %s, ended by %q, callee %q (%q), media %+v", c.State, c.EndedBy, c.Callee, c.UE, c.MediaStats)
	}
	rg.refused(map[string]int{})
}

// TestAccountsEarlyAnswersOfForks (R11-ACC-EARLY-FORK): a carrier that
// supports reliable provisional responses (RFC 3262) calls an account
// with two phones, and each answers the carrier's offer in a 183 sent
// reliably, which the carrier acknowledges with a PRACK: the first phone's
// passes the anchor, then the second's. The first phone then answers with
// a 200 OK carrying no session description, which its 183 made
// unnecessary (RFC 3261 §13.3.1.4), and the second's fork is cancelled.
// The call's audio crosses the anchor between the carrier and the first
// phone both ways, and none of it reaches the second phone.
func TestAccountsEarlyAnswersOfForks(t *testing.T) {
	const edge = "127.0.0.149:5060"
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-early", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-early"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.144"},
			Media: "builtin", SRTP: "off"}
		c.Media.Builtin.Address = "127.0.0.145"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 49750, 49799
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	if err := a.A.Users.Put(accounts.User{Username: relayA, Number: relayA, HA1: accounts.HA1(relayA, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	rg := &relayRig{t: t, app: a, edge: netip.MustParseAddrPort(edge)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	firstUA, secondUA := rg.phone(ctx, relayA, "127.0.0.142"), rg.phone(ctx, relayA, "127.0.0.143")
	if n := len(a.A.Bindings(relayA)); n != 2 {
		t.Fatalf("%d bindings, want the two phones'", n)
	}
	first, second := accountsR11RawPhone(firstUA, "first-1"), accountsR11RawPhone(secondUA, "second-1")
	rtpFirst, rtpSecond, carrierRTP := udpOn(t, "127.0.0.142"), udpOn(t, "127.0.0.143"), udpOn(t, "127.0.0.144")
	carrier := accountsR11NewCarrier(t, "127.0.0.144", rg.edge)
	anchored := func(at netip.AddrPort, what string) netip.AddrPort {
		t.Helper()
		if at.Addr().String() != "127.0.0.145" || at.Port() < 49750 || at.Port() > 49799 {
			t.Fatalf("%s: %v is not the media anchor", what, at)
		}
		return at
	}
	reliable := []sip.Header{{Name: sip.HdrRequire, Value: "100rel"}, {Name: sip.HdrRSeq, Value: "1"}}
	// prack acknowledges a reliable provisional response in its dialog.
	prack := func(early *sip.Message, at *accountsR11Phone, what string) {
		t.Helper()
		m := dialogRequest(carrier.dialogOf(early), sip.MethodPrack, 2)
		m.Set(sip.HdrRAck, "1 1 INVITE")
		carrier.send(m)
		if resp := carrier.await(sip.MethodPrack, 200, 699); resp.StatusCode != 200 {
			t.Fatalf("the PRACK of %s: %s", what, statusOf(resp))
		}
		at.next(t, sip.MethodPrack, "the PRACK of "+what)
	}

	const callID = "early-forks@carrier.example"
	carrier.send(carrier.invite(callID, relayA, pcmaSDPAt("127.0.0.144", portOf(carrierRTP), "sendrecv"), sip.Header{Name: sip.HdrSupported, Value: "100rel"}))
	invFirst := first.next(t, sip.MethodInvite, "the call at the first phone")
	invSecond := second.next(t, sip.MethodInvite, "the call at the second phone")
	fromFirst := anchored(sdpTarget(t, invFirst.Body), "the offer at the first phone")
	first.reply(invFirst, 183, pcmaSDPAt("127.0.0.142", portOf(rtpFirst), "sendrecv"), reliable...)
	earlyFirst := carrier.await(sip.MethodInvite, 183, 183)
	if earlyFirst.ToTag() != "first-1" {
		t.Fatalf("the first 183 at the carrier is not the first phone's (tag %q)", earlyFirst.ToTag())
	}
	toRelay := anchored(sdpTarget(t, earlyFirst.SDP()), "the early answer at the carrier")
	prack(earlyFirst, first, "the first phone's 183")
	second.reply(invSecond, 183, pcmaSDPAt("127.0.0.143", portOf(rtpSecond), "sendrecv"), reliable...)
	earlySecond := carrier.await(sip.MethodInvite, 183, 183, "first-1")
	anchored(sdpTarget(t, earlySecond.SDP()), "the second early answer at the carrier")
	prack(earlySecond, second, "the second phone's 183")

	// The first phone answers with no session description; the second's
	// fork is cancelled.
	first.reply(invFirst, 200, nil)
	ok := carrier.await(sip.MethodInvite, 200, 299)
	if ok.ToTag() != "first-1" || len(ok.Body) != 0 {
		t.Fatalf("the 200 OK at the carrier: tag %q, body:\n%s", ok.ToTag(), ok.Body)
	}
	second.next(t, sip.MethodCancel, "the CANCEL of the second phone's fork")
	dFirst := carrier.dialogOf(ok)
	carrier.send(dialogRequest(dFirst, sip.MethodAck, 1))
	first.next(t, sip.MethodAck, "the carrier's ACK")
	var seq uint16
	rtpBetween(t, carrierRTP, rtpFirst, toRelay, fromFirst, 5, &seq)
	carrier.send(dialogRequest(dFirst, sip.MethodBye, 3))
	if bye := carrier.await(sip.MethodBye, 200, 699); bye.StatusCode != 200 {
		t.Fatalf("the carrier's BYE: %s", statusOf(bye))
	}
	first.next(t, sip.MethodBye, "the carrier's BYE")
	accountsR11Quiet(t, rtpSecond, "to the second phone")
	if rec := accountsR11Record(t, a, callID); rec.State != "ended" || rec.EndedBy != "party" || rec.Callee != "+"+relayA ||
		rec.MediaStats == nil || rec.MediaStats.FromCaller.Packets == 0 || rec.MediaStats.FromCallee.Packets == 0 {
		t.Errorf("the call's record: %s, ended by %q, callee %q, media %+v", rec.State, rec.EndedBy, rec.Callee, rec.MediaStats)
	}
	rg.refused(map[string]int{})
}
