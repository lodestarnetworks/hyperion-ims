package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// The tests here follow TestAccountsEarlyAnswersOfForks: a carrier that
// supports reliable provisional responses (RFC 3262) calls an account with
// two phones, and each answers the carrier's offer in a 183 sent reliably,
// which the carrier acknowledges with a PRACK. The carrier then offers
// again in one phone's early dialog (an UPDATE, RFC 3311 §5.1), which that
// phone answers, before the first phone answers the call with a 200 OK
// carrying no session description (RFC 3261 §13.3.1.4).

// Addresses of accountsR11bForks' parts: the accounts function's listener,
// the media anchor, the carrier and the two phones.
const (
	accountsR11bEdge    = "127.0.0.159:5060"
	accountsR11bRelay   = "127.0.0.158"
	accountsR11bCarrier = "127.0.0.157"
	accountsR11bFirst   = "127.0.0.152"
	accountsR11bSecond  = "127.0.0.153"
)

// accountsR11bSDP is a PCMA offer or answer for media at ip:port, at a
// version of the session of its writer (RFC 3264 §5).
func accountsR11bSDP(ip string, port, version int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 %d IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\na=sendrecv\r\n",
		version, ip, ip, port))
}

// accountsR11bPhone is a phone that a test answers for as for
// accountsR11RawPhone, but that answers an offer in an UPDATE in its
// dialog in the 200, with update (RFC 3311 §5.2).
func accountsR11bPhone(u *ua.UA, tag string, update []byte) *accountsR11Phone {
	p := &accountsR11Phone{u: u, tag: tag, got: make(chan *sip.Message, 64)}
	u.Detach()
	u.T.SetHandler(func(m *sip.Message) {
		switch {
		case m.Method == sip.MethodInvite && m.ToTag() == "":
			p.mu.Lock()
			p.inv = m
			p.mu.Unlock()
		case m.Method == sip.MethodUpdate && len(m.Body) > 0:
			r := sip.NewResponse(m, 200, "OK", "")
			r.Set(sip.HdrContact, "<"+u.Contact+">")
			r.SetBody("application/sdp", update)
			_ = u.T.Send(r, m.Recv.Src)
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

// accountsR11bForks is the carrier's call to an account with two phones,
// on its way: the carrier, the phones and their media sockets, and the
// INVITEs the phones got.
type accountsR11bForks struct {
	t                   *testing.T
	a                   *App
	rg                  *relayRig
	carrier             *accountsR11Carrier
	first, second       *accountsR11Phone
	carrierRTP          *net.UDPConn
	rtpFirst, rtpSecond *net.UDPConn
	invFirst, invSecond *sip.Message
	fromFirst           netip.AddrPort // where the first phone sends its media
	callID              string
	reliable            []sip.Header
}

// accountsR11bStart starts the accounts function anchoring media, and the
// carrier's call; firstUpdate is the media socket the first phone answers
// an UPDATE's offer from (nil: rtpFirst).
func accountsR11bStart(t *testing.T, callID string, firstUpdate *net.UDPConn) *accountsR11bForks {
	t.Helper()
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-r11b", Proto: "udp", Address: accountsR11bEdge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-r11b"}, Domain: voiceDomain, Realm: "lodestar",
			Trusted: []string{accountsR11bCarrier}, Media: "builtin", SRTP: "off"}
		c.Media.Builtin.Address = accountsR11bRelay
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 49850, 49899
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	if err := a.A.Users.Put(accounts.User{Username: relayA, Number: relayA, HA1: accounts.HA1(relayA, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	rg := &relayRig{t: t, app: a, edge: netip.MustParseAddrPort(accountsR11bEdge)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	firstUA, secondUA := rg.phone(ctx, relayA, accountsR11bFirst), rg.phone(ctx, relayA, accountsR11bSecond)
	if n := len(a.A.Bindings(relayA)); n != 2 {
		t.Fatalf("%d bindings, want the two phones'", n)
	}
	f := &accountsR11bForks{t: t, a: a, rg: rg, callID: callID,
		carrierRTP: udpOn(t, accountsR11bCarrier), rtpFirst: udpOn(t, accountsR11bFirst), rtpSecond: udpOn(t, accountsR11bSecond),
		reliable: []sip.Header{{Name: sip.HdrRequire, Value: "100rel"}, {Name: sip.HdrRSeq, Value: "1"}}}
	if firstUpdate == nil {
		firstUpdate = f.rtpFirst
	}
	f.first = accountsR11bPhone(firstUA, "first-1", accountsR11bSDP(accountsR11bFirst, portOf(firstUpdate), 2))
	f.second = accountsR11bPhone(secondUA, "second-1", accountsR11bSDP(accountsR11bSecond, portOf(f.rtpSecond), 2))
	f.carrier = accountsR11NewCarrier(t, accountsR11bCarrier, rg.edge)
	f.carrier.send(f.carrier.invite(callID, relayA, accountsR11bSDP(accountsR11bCarrier, portOf(f.carrierRTP), 1),
		sip.Header{Name: sip.HdrSupported, Value: "100rel"}))
	f.invFirst = f.first.next(t, sip.MethodInvite, "the call at the first phone")
	f.invSecond = f.second.next(t, sip.MethodInvite, "the call at the second phone")
	f.fromFirst = f.anchored(sdpTarget(t, f.invFirst.Body), "the offer at the first phone")
	return f
}

// anchored checks that an address the IMS gave is the media anchor's.
func (f *accountsR11bForks) anchored(at netip.AddrPort, what string) netip.AddrPort {
	f.t.Helper()
	if at.Addr().String() != accountsR11bRelay || at.Port() < 49850 || at.Port() > 49899 {
		f.t.Fatalf("%s: %v is not the media anchor", what, at)
	}
	return at
}

// early has a phone answer the carrier's offer in a reliable 183 from its
// media socket, which the carrier acknowledges: it returns the 183 as the
// carrier got it (in a dialog other than those of the tags given).
func (f *accountsR11bForks) early(p *accountsR11Phone, inv *sip.Message, rtp *net.UDPConn, what string, not ...string) *sip.Message {
	t := f.t
	t.Helper()
	ip := rtp.LocalAddr().(*net.UDPAddr).IP.String()
	p.reply(inv, 183, accountsR11bSDP(ip, portOf(rtp), 1), f.reliable...)
	early := f.carrier.await(sip.MethodInvite, 183, 183, not...)
	if early.ToTag() != p.tag {
		t.Fatalf("%s: the 183 at the carrier is not that phone's (tag %q)", what, early.ToTag())
	}
	f.anchored(sdpTarget(t, early.SDP()), what+" at the carrier")
	m := dialogRequest(f.carrier.dialogOf(early), sip.MethodPrack, 2)
	m.Set(sip.HdrRAck, "1 1 INVITE")
	f.carrier.send(m)
	if resp := f.carrier.await(sip.MethodPrack, 200, 699); resp.StatusCode != 200 {
		t.Fatalf("the PRACK of %s: %s", what, statusOf(resp))
	}
	p.next(t, sip.MethodPrack, "the PRACK of "+what)
	return early
}

// update has the carrier offer again in a phone's early dialog (the one
// early set up): the phone gets the offer through the anchor, and the
// carrier the phone's answer. It returns where the carrier and the phone
// send their media in that dialog then.
func (f *accountsR11bForks) update(early *sip.Message, p *accountsR11Phone, what string) (toRelay, fromPhone netip.AddrPort) {
	t := f.t
	t.Helper()
	m := dialogRequest(f.carrier.dialogOf(early), sip.MethodUpdate, 3)
	m.Set(sip.HdrContact, fmt.Sprintf("<sip:carrier@%s:%d>", f.carrier.local.IP, f.carrier.local.Port))
	m.SetBody("application/sdp", accountsR11bSDP(accountsR11bCarrier, portOf(f.carrierRTP), 2))
	f.carrier.send(m)
	resp := f.carrier.await(sip.MethodUpdate, 200, 699)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %s", what, statusOf(resp))
	}
	at := p.next(t, sip.MethodUpdate, what)
	return f.anchored(sdpTarget(t, resp.SDP()), what+": the answer at the carrier"), f.anchored(sdpTarget(t, at.Body), what+": the offer at the phone")
}

// answer has the first phone answer the call with a 200 OK carrying no
// session description, which the carrier acknowledges; the second
// phone's fork is cancelled.
func (f *accountsR11bForks) answer() *ua.Dialog {
	t := f.t
	t.Helper()
	f.first.reply(f.invFirst, 200, nil)
	ok := f.carrier.await(sip.MethodInvite, 200, 299)
	if ok.ToTag() != "first-1" || len(ok.Body) != 0 {
		t.Fatalf("the 200 OK at the carrier: tag %q, body:\n%s", ok.ToTag(), ok.Body)
	}
	f.second.next(t, sip.MethodCancel, "the CANCEL of the second phone's fork")
	d := f.carrier.dialogOf(ok)
	f.carrier.send(dialogRequest(d, sip.MethodAck, 1))
	f.first.next(t, sip.MethodAck, "the carrier's ACK")
	return d
}

// hangUp has the carrier end the call, and checks the call's record.
func (f *accountsR11bForks) hangUp(d *ua.Dialog) {
	t := f.t
	t.Helper()
	f.carrier.send(dialogRequest(d, sip.MethodBye, 4))
	if bye := f.carrier.await(sip.MethodBye, 200, 699); bye.StatusCode != 200 {
		t.Fatalf("the carrier's BYE: %s", statusOf(bye))
	}
	f.first.next(t, sip.MethodBye, "the carrier's BYE")
	if rec := accountsR11Record(t, f.a, f.callID); rec.State != "ended" || rec.EndedBy != "party" || rec.Callee != "+"+relayA ||
		rec.MediaStats == nil || rec.MediaStats.FromCaller.Packets == 0 || rec.MediaStats.FromCallee.Packets == 0 {
		t.Errorf("the call's record: %s, ended by %q, callee %q, media %+v", rec.State, rec.EndedBy, rec.Callee, rec.MediaStats)
	}
	f.rg.refused(map[string]int{})
}

// TestAccountsR11bChangeInOtherFork (R11B-FORK-MOVED): the carrier's UPDATE
// goes to the second phone's early dialog, after both phones' 183s, and
// the second phone's answer to it passes the anchor last. The first
// phone's early answer passes the anchor again at its 200 OK: the call's
// audio crosses it between the carrier and the first phone both ways, and
// none of it reaches the second phone.
func TestAccountsR11bChangeInOtherFork(t *testing.T) {
	const callID = "r11b-other-fork@carrier.example"
	f := accountsR11bStart(t, callID, nil)
	earlyFirst := f.early(f.first, f.invFirst, f.rtpFirst, "the first phone's 183")
	toRelay := f.anchored(sdpTarget(t, earlyFirst.SDP()), "the first phone's early answer at the carrier")
	earlySecond := f.early(f.second, f.invSecond, f.rtpSecond, "the second phone's 183", "first-1")
	f.update(earlySecond, f.second, "the carrier's UPDATE to the second phone")
	d := f.answer()
	var seq uint16
	rtpBetween(t, f.carrierRTP, f.rtpFirst, toRelay, f.fromFirst, 5, &seq)
	accountsR11Quiet(t, f.rtpSecond, "to the second phone")
	f.hangUp(d)
}

// TestAccountsR11bChangeInOwnFork (R11B-FORK-MOVED): the carrier's UPDATE
// goes to the first phone's early dialog after its 183, and that phone
// answers it from another media socket; the second phone's 183 passes the
// anchor after that. At the first phone's 200 OK, its answer to the
// UPDATE passes the anchor again, not the early answer of its 183 that
// the UPDATE superseded: the call's audio crosses the anchor between the
// carrier and the first phone's new socket both ways, and none of it
// reaches the old one or the second phone.
func TestAccountsR11bChangeInOwnFork(t *testing.T) {
	const callID = "r11b-own-fork@carrier.example"
	moved := udpOn(t, accountsR11bFirst)
	f := accountsR11bStart(t, callID, moved)
	earlyFirst := f.early(f.first, f.invFirst, f.rtpFirst, "the first phone's 183")
	toRelay, fromFirst := f.update(earlyFirst, f.first, "the carrier's UPDATE to the first phone")
	f.early(f.second, f.invSecond, f.rtpSecond, "the second phone's 183", "first-1")
	d := f.answer()
	var seq uint16
	rtpBetween(t, f.carrierRTP, moved, toRelay, fromFirst, 5, &seq)
	accountsR11Quiet(t, f.rtpFirst, "to the first phone's old socket")
	accountsR11Quiet(t, f.rtpSecond, "to the second phone")
	f.hangUp(d)
}

// accountsR11bHolding has a phone hold back its answer to an offer in a
// request of the method given (an UPDATE, or a PRACK, RFC 3262 §5): the
// request goes to the channel returned, for the test to answer when it
// chooses, and the phone answers everything else as accountsR11bPhone
// does.
func accountsR11bHolding(p *accountsR11Phone, method string) <-chan *sip.Message {
	held := make(chan *sip.Message, 1)
	u := p.u
	u.T.SetHandler(func(m *sip.Message) {
		switch {
		case m.Method == sip.MethodInvite && m.ToTag() == "":
			p.mu.Lock()
			p.inv = m
			p.mu.Unlock()
		case m.Method == method && len(m.Body) > 0:
			select {
			case held <- m:
			default: // sent again while held
			}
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
	return held
}

// TestAccountsR11bUpdateAcrossAnswer (round 11b, P2): the carrier's UPDATE
// goes to the second phone's early dialog after both phones' 183s (the
// first phone's passing the anchor last), and the second phone holds its
// 200 to it until the first phone has answered the call with a 200 OK
// carrying no session description, and the second phone's fork is
// cancelled. The second phone's 200 then comes with its answer: the call
// goes on in the first phone's dialog, so that answer does not reach the
// anchor, and the carrier gets 488 for its UPDATE, whose offer is dropped
// (the session of that dialog stays as it was, RFC 3311 §5.1). The call's
// audio crosses the anchor between the carrier and the first phone both
// ways, and none of it reaches the second phone. Before, the late 200
// went to the carrier and moved the anchor's callee side to the second
// phone, which got the carrier's audio.
func TestAccountsR11bUpdateAcrossAnswer(t *testing.T) {
	const callID = "r11b-update-across-answer@carrier.example"
	f := accountsR11bStart(t, callID, nil)
	held := accountsR11bHolding(f.second, sip.MethodUpdate)
	earlySecond := f.early(f.second, f.invSecond, f.rtpSecond, "the second phone's 183")
	earlyFirst := f.early(f.first, f.invFirst, f.rtpFirst, "the first phone's 183", "second-1")
	toRelay := f.anchored(sdpTarget(t, earlyFirst.SDP()), "the first phone's early answer at the carrier")

	m := dialogRequest(f.carrier.dialogOf(earlySecond), sip.MethodUpdate, 3)
	m.Set(sip.HdrContact, fmt.Sprintf("<sip:carrier@%s:%d>", f.carrier.local.IP, f.carrier.local.Port))
	m.SetBody("application/sdp", accountsR11bSDP(accountsR11bCarrier, portOf(f.carrierRTP), 2))
	f.carrier.send(m)
	var upd *sip.Message
	select {
	case upd = <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("no UPDATE reached the second phone")
	}
	f.anchored(sdpTarget(t, upd.Body), "the carrier's offer at the second phone")

	d := f.answer()
	r := sip.NewResponse(upd, 200, "OK", "")
	r.Set(sip.HdrContact, "<"+f.second.u.Contact+">")
	r.SetBody("application/sdp", accountsR11bSDP(accountsR11bSecond, portOf(f.rtpSecond), 2))
	_ = f.second.u.T.Send(r, upd.Recv.Src)
	if resp := f.carrier.await(sip.MethodUpdate, 200, 699); resp.StatusCode != 488 || len(resp.Body) != 0 {
		t.Fatalf("the UPDATE answered in the cancelled fork's dialog after the call was answered: %s, body:\n%s", statusOf(resp), resp.Body)
	}

	var seq uint16
	rtpBetween(t, f.carrierRTP, f.rtpFirst, toRelay, f.fromFirst, 5, &seq)
	accountsR11Quiet(t, f.rtpSecond, "to the second phone")
	f.hangUp(d)
}

// TestAccountsR11bPrackAcrossAnswer (round 11b, P2, the PRACK case): the
// carrier acknowledges the second phone's reliable 183 with a PRACK that
// carries a new offer (RFC 3262 §5), and the second phone holds its 200
// to it until the first phone, whose 183 passed the anchor after the
// second's, has answered the call with a 200 OK carrying no session
// description, and the second phone's fork is cancelled. The second
// phone's 200 then comes with its answer: the call goes on in the first
// phone's dialog, so that answer does not reach the anchor, and the
// carrier gets the 200 with no session description at all. The call's
// audio crosses the anchor between the carrier and the first phone both
// ways, none of it reaches the second phone, and a new offer of the
// carrier's in the call's dialog (an UPDATE) is answered through the
// anchor, the audio then crossing it to where the first phone's answer
// says. Before, the late answer passed the anchor and moved the call's
// callee side to the second phone, which got the carrier's audio.
func TestAccountsR11bPrackAcrossAnswer(t *testing.T) {
	const callID = "r11b-prack-across-answer@carrier.example"
	moved := udpOn(t, accountsR11bFirst)
	f := accountsR11bStart(t, callID, moved)
	held := accountsR11bHolding(f.second, sip.MethodPrack)
	f.second.reply(f.invSecond, 183, accountsR11bSDP(accountsR11bSecond, portOf(f.rtpSecond), 1), f.reliable...)
	earlySecond := f.carrier.await(sip.MethodInvite, 183, 183)
	if earlySecond.ToTag() != "second-1" {
		t.Fatalf("the 183 at the carrier is not the second phone's (tag %q)", earlySecond.ToTag())
	}
	f.anchored(sdpTarget(t, earlySecond.SDP()), "the second phone's early answer at the carrier")
	m := dialogRequest(f.carrier.dialogOf(earlySecond), sip.MethodPrack, 2)
	m.Set(sip.HdrRAck, "1 1 INVITE")
	m.SetBody("application/sdp", accountsR11bSDP(accountsR11bCarrier, portOf(f.carrierRTP), 2))
	f.carrier.send(m)
	var prack *sip.Message
	select {
	case prack = <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("no PRACK reached the second phone")
	}
	f.anchored(sdpTarget(t, prack.Body), "the carrier's offer in its PRACK at the second phone")
	earlyFirst := f.early(f.first, f.invFirst, f.rtpFirst, "the first phone's 183", "second-1")
	toRelay := f.anchored(sdpTarget(t, earlyFirst.SDP()), "the first phone's early answer at the carrier")

	d := f.answer()
	r := sip.NewResponse(prack, 200, "OK", "")
	r.SetBody("application/sdp", accountsR11bSDP(accountsR11bSecond, portOf(f.rtpSecond), 2))
	_ = f.second.u.T.Send(r, prack.Recv.Src)
	if resp := f.carrier.await(sip.MethodPrack, 200, 699, "first-1"); resp.StatusCode != 200 || len(resp.Body) != 0 || resp.Get(sip.HdrContentType) != "" {
		t.Errorf("the PRACK answered in the cancelled fork's dialog after the call was answered: %s, Content-Type %q, body:\n%s",
			statusOf(resp), resp.Get(sip.HdrContentType), resp.Body)
	}

	var seq uint16
	rtpBetween(t, f.carrierRTP, f.rtpFirst, toRelay, f.fromFirst, 5, &seq)
	accountsR11Quiet(t, f.rtpSecond, "to the second phone")
	toRelay, fromFirst := f.update(earlyFirst, f.first, "the carrier's UPDATE in the call's dialog")
	rtpBetween(t, f.carrierRTP, moved, toRelay, fromFirst, 5, &seq)
	accountsR11Quiet(t, f.rtpFirst, "to the first phone's old socket")
	accountsR11Quiet(t, f.rtpSecond, "to the second phone")
	f.hangUp(d)
}
