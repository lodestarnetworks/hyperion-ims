package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestAccountsTwoAnswers (R10-ACC-DOUBLE-ANSWER): a trusted carrier calls
// an account with two phones, and both answer: the second's 200 OK
// crosses the CANCEL of its fork, and the accounts function forwards it
// as a forking proxy does (RFC 3261 §16.7). The carrier acknowledges both
// 2xx and ends the second dialog with a BYE (RFC 3261 §13.2.2.4). The
// second 2xx names the relay, as the first did, and not the second phone;
// an offer the second phone makes in its dialog is refused 488, and the
// BYE reaches that phone and ends only its dialog. The call answered
// first goes on: its audio crosses the anchor both ways, its in-dialog
// requests are relayed, and its own BYE ends the leg, whose record names
// the account and what the anchor relayed.
//
// No session description of the second dialog reaches the anchor or the
// other party (R11-ACC-OPTIONS-SDP, R11-ACC-BYE-BODY): the carrier's 200
// to an OPTIONS of the second phone carries one (RFC 3261 §11.2), which
// the phone gets without it, and the carrier's BYE of that dialog carries
// one, which the phone gets without it; neither moves the call's audio.
func TestAccountsTwoAnswers(t *testing.T) {
	const edge = "127.0.0.105:5060"
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-two", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-two"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.2"},
			Media: "builtin", SRTP: "off"}
		c.Media.Builtin.Address = "127.0.0.111"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 49600, 49699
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
	first, second := rg.phone(ctx, relayA, "127.0.0.106"), rg.phone(ctx, relayA, "127.0.0.107")
	if n := len(a.A.Bindings(relayA)); n != 2 {
		t.Fatalf("%d bindings, want the two phones'", n)
	}
	atFirst, atSecond := spy(first), spy(second)
	rtpFirst, rtpSecond := udpOn(t, "127.0.0.106"), udpOn(t, "127.0.0.107")
	carrierRTP := udpOn(t, "127.0.0.2")
	// Where the session descriptions the carrier sends in the second
	// dialog have its media go.
	decoy := udpOn(t, "127.0.0.2")
	decoySDP := func() []byte { return pcmaSDPAt("127.0.0.2", portOf(decoy), "sendrecv") }

	// The carrier: a socket that takes every response to what it sends,
	// and answers 200 to what is sent to it (but ACK), to an OPTIONS with
	// a session description.
	sigConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")})
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(func() { sigConn.Close() })
	local := sigConn.LocalAddr().(*net.UDPAddr)
	responses := make(chan *sip.Message, 64)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, src, err := sigConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			m, err := sip.Parse(buf[:n])
			switch {
			case err != nil:
			case !m.IsRequest():
				responses <- m
			case m.Method != sip.MethodAck:
				resp := sip.NewResponse(m, 200, "OK", "")
				if m.Method == sip.MethodOptions {
					resp.SetBody("application/sdp", decoySDP())
				}
				_, _ = sigConn.WriteToUDPAddrPort(resp.Bytes(), src)
			}
		}
	}()
	send := func(m *sip.Message) {
		t.Helper()
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.IP.String(), local.Port, sip.NewBranch(), true))
		if _, err := sigConn.WriteToUDPAddrPort(m.Bytes(), rg.edge); err != nil {
			t.Fatal(err)
		}
	}
	// await is the next final response to a request with the method, in a
	// dialog with a callee's tag other than those given.
	await := func(method string, not ...string) *sip.Message {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case m := <-responses:
				if m.StatusCode >= 200 && m.CSeqMethod() == method && !slices.Contains(not, m.ToTag()) {
					return m
				}
			case <-deadline:
				t.Fatalf("no final response to the carrier's %s", method)
				return nil
			}
		}
	}
	const callID = "two-answers@carrier.example"
	from := "<sip:441632960000@carrier.example>;tag=carrier-1"
	dialogOf := func(ok *sip.Message) *ua.Dialog {
		t.Helper()
		contact, err := sip.ParseAddr(ok.Get(sip.HdrContact))
		if err != nil {
			t.Fatalf("2xx without a Contact: %v", err)
		}
		var routes []string
		rr := ok.Values(sip.HdrRecordRoute)
		for i := len(rr) - 1; i >= 0; i-- {
			routes = append(routes, rr[i])
		}
		return &ua.Dialog{CallID: callID, Local: from, Remote: ok.Get(sip.HdrTo), Target: contact.URI.String(), RouteSet: routes}
	}

	// The first phone answers after a moment; the second answers once the
	// first has, as if its 200 OK had crossed the CANCEL of its fork.
	firstRang := make(chan *sip.Message, 4)
	first.SetRingDelay(100 * time.Millisecond)
	first.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		firstRang <- inv
		return 200, pcmaSDPAt("127.0.0.106", portOf(rtpFirst), "sendrecv")
	})
	firstAnswered := make(chan struct{})
	second.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		select {
		case <-firstAnswered:
		case <-time.After(2 * time.Second):
		}
		time.Sleep(100 * time.Millisecond) // the CANCEL of its fork arrives
		return 200, pcmaSDPAt("127.0.0.107", portOf(rtpSecond), "sendrecv")
	})
	inv := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + relayA + "@" + edge}
	inv.Set(sip.HdrMaxForwards, "70")
	inv.Set(sip.HdrFrom, from)
	inv.Set(sip.HdrTo, "<sip:"+relayA+"@"+voiceDomain+">")
	inv.Set(sip.HdrCallID, callID)
	inv.Set(sip.HdrCSeq, "1 INVITE")
	inv.Set(sip.HdrContact, fmt.Sprintf("<sip:carrier@127.0.0.2:%d>", local.Port))
	inv.SetBody("application/sdp", pcmaSDPAt("127.0.0.2", portOf(carrierRTP), "sendrecv"))
	send(inv)
	okFirst := await(sip.MethodInvite)
	close(firstAnswered)
	okSecond := await(sip.MethodInvite, okFirst.ToTag())
	offerFirst := next(t, firstRang, "the first phone's INVITE")
	if okFirst.StatusCode != 200 || okSecond.StatusCode != 200 {
		t.Fatalf("the carrier got %s and %s, want two 200 OK", statusOf(okFirst), statusOf(okSecond))
	}
	toRelay := sdpTarget(t, okFirst.Body)
	if toRelay.Addr().String() != "127.0.0.111" || toRelay.Port() < 49600 || toRelay.Port() > 49699 {
		t.Fatalf("the answer at the carrier: %v is not the media anchor", toRelay)
	}
	if len(okSecond.SDP()) == 0 || sdpTarget(t, okSecond.SDP()) != toRelay || strings.Contains(string(okSecond.Body), "127.0.0.107") {
		t.Errorf("the second 200 OK's session description is not the relay's answer:\n%s", okSecond.Body)
	}

	// The carrier acknowledges both. An offer the second phone makes in
	// its dialog meanwhile is refused, before it reaches the anchor or the
	// carrier, and the carrier's answer to its OPTIONS reaches it without
	// the carrier's session description; then the carrier ends the second
	// dialog with a BYE that carries one.
	dFirst, dSecond := dialogOf(okFirst), dialogOf(okSecond)
	send(dialogRequest(dFirst, sip.MethodAck, 1))
	send(dialogRequest(dSecond, sip.MethodAck, 1))
	inSecond := second.Dialog(callID)
	if inSecond == nil {
		t.Fatal("the second phone has no dialog")
	}
	if resp, err := second.Send(ctx, inSecond, sip.MethodUpdate, "application/sdp", pcmaSDPAt("127.0.0.107", portOf(rtpSecond), "sendrecv")); err != nil || resp.StatusCode != 488 {
		t.Fatalf("an offer of the second phone in its dialog: %v %s, want 488", err, statusOf(resp))
	}
	if resp, err := second.Send(ctx, inSecond, sip.MethodOptions, "", nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("an OPTIONS of the second phone in its dialog: %v %s", err, statusOf(resp))
	} else if len(resp.Body) != 0 || resp.Get(sip.HdrContentType) != "" {
		t.Errorf("the 200 to an OPTIONS of the second phone reached it with the carrier's session description:\n%s", resp.Body)
	}
	// The first phone speaks first: what the anchor sends the carrier
	// goes where the carrier's session description in the call said, not
	// where its packets came from (a relay learns that, RFC 4961).
	var seq uint16
	rtpBetween(t, rtpFirst, carrierRTP, sdpTarget(t, offerFirst.Body), toRelay, 5, &seq)
	rtpBetween(t, carrierRTP, rtpFirst, toRelay, sdpTarget(t, offerFirst.Body), 5, &seq)
	byeSecond := dialogRequest(dSecond, sip.MethodBye, 2)
	byeSecond.SetBody("application/sdp", decoySDP())
	send(byeSecond)
	if bye := await(sip.MethodBye); bye.StatusCode != 200 || bye.ToTag() != okSecond.ToTag() {
		t.Fatalf("the BYE of the second dialog: %s (tag %q)", statusOf(bye), bye.ToTag())
	}
	if bye := waitFor(t, atSecond, sip.MethodBye, callID, "the BYE of the second dialog"); len(bye.Body) != 0 || bye.Get(sip.HdrContentType) != "" {
		t.Errorf("the BYE of the second dialog reached the phone with the carrier's session description:\n%s", bye.Body)
	}
	key := calls.Key("accounts", callID, "t")
	if _, ok := a.Calls.Get(key); !ok {
		t.Fatal("the call's leg ended with the BYE of the second dialog")
	}

	// The call answered first goes on.
	rtpBetween(t, carrierRTP, rtpFirst, toRelay, sdpTarget(t, offerFirst.Body), 5, &seq)
	info := dialogRequest(dFirst, sip.MethodInfo, 3)
	info.SetBody("application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n"))
	send(info)
	if resp := await(sip.MethodInfo); resp.StatusCode != 200 {
		t.Fatalf("INFO in the call answered first: %s", statusOf(resp))
	}
	waitFor(t, atFirst, sip.MethodInfo, callID, "INFO in the call answered first")
	rtpBetween(t, carrierRTP, rtpFirst, toRelay, sdpTarget(t, offerFirst.Body), 5, &seq)
	send(dialogRequest(dFirst, sip.MethodBye, 4))
	if bye := await(sip.MethodBye); bye.StatusCode != 200 {
		t.Fatalf("the BYE of the call answered first: %s", statusOf(bye))
	}
	waitFor(t, atFirst, sip.MethodBye, callID, "the BYE of the call answered first")
	_ = decoy.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := decoy.Read(make([]byte, 2048)); err == nil {
		t.Errorf("%d bytes of the call's media went where the second dialog's session descriptions said", n)
	}
	deadline := time.Now().Add(3 * time.Second)
	var rec calls.Call
	for rec.Key == "" {
		for _, c := range a.Calls.Recent(10, callID) {
			if c.Key == key {
				rec = c
			}
		}
		if rec.Key == "" && time.Now().After(deadline) {
			t.Fatal("the call's leg did not end with the BYE of the call answered first")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rec.State != "ended" || rec.EndedBy != "party" || rec.Callee != "+"+relayA ||
		rec.MediaStats == nil || rec.MediaStats.FromCaller.Packets == 0 || rec.MediaStats.FromCallee.Packets == 0 {
		t.Errorf("the call's record: %s, ended by %q, callee %q, media %+v", rec.State, rec.EndedBy, rec.Callee, rec.MediaStats)
	}
	rg.refused(map[string]int{})
}
