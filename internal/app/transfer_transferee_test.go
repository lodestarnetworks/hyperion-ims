package app

import (
	"context"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Transfer targets off the network, in Ofcom's drama range.
const (
	transfereeOffNet1 = "441632960881"
	transfereeOffNet2 = "441632960882"
	transfereeOffNet3 = "441632960883"
)

// transfereeAck is a phone's ACK of its last re-INVITE in d (RFC 3261
// §13.2.2.4), along the dialog's route set, with the answer when the 2xx
// made an offer.
func transfereeAck(t *testing.T, u *ua.UA, d *ua.Dialog, answer []byte) {
	t.Helper()
	local := u.T.Local()
	ack := &sip.Message{Method: sip.MethodAck, RequestURI: d.Target}
	ack.Add(sip.HdrVia, sip.FormatVia("UDP", local.Addr().String(), int(local.Port()), sip.NewBranch(), true))
	ack.Add(sip.HdrMaxForwards, "70")
	for _, r := range d.RouteSet {
		ack.Add(sip.HdrRoute, r)
	}
	remote := d.Remote
	if !strings.Contains(remote, "tag=") && d.RemoteTag != "" {
		remote += ";tag=" + d.RemoteTag
	}
	ack.Add(sip.HdrFrom, d.Local)
	ack.Add(sip.HdrTo, remote)
	ack.Add(sip.HdrCallID, d.CallID)
	ack.Add(sip.HdrCSeq, strconv.Itoa(d.CSeq)+" ACK")
	if answer != nil {
		ack.SetBody("application/sdp", answer)
	}
	first, err := sip.ParseAddr(d.RouteSet[0])
	if err != nil {
		t.Fatal(err)
	}
	ip, _ := first.URI.IP()
	if err := u.T.Send(ack, netip.AddrPortFrom(ip.Unmap(), uint16(first.URI.PortOrDefault()))); err != nil {
		t.Fatal(err)
	}
}

// transfereeAnswers counts the 200s to a request of a call that the TAS's
// listener sent, by CSeq and method, retransmissions included, as its
// trace shows them.
func transfereeAnswers(a *App, callID string, cseq int, method string) int {
	n := 0
	for _, e := range a.Trace.Recent(trace.Filter{CallID: callID, Limit: 4000}) {
		if !e.Out || e.Local != tasAddr.String() || !strings.HasPrefix(e.Summary, "200 ") {
			continue
		}
		m, err := sip.Parse([]byte(e.Text))
		if err != nil {
			continue
		}
		if c, meth, ok := m.CSeq(); ok && int(c) == cseq && meth == method {
			n++
		}
	}
	return n
}

// transfereeSent counts the requests of a call that the TAS's listener
// sent, by method.
func transfereeSent(a *App, callID, method string) int {
	n := 0
	for _, e := range a.Trace.Recent(trace.Filter{CallID: callID, Limit: 4000}) {
		if e.Out && e.Local == tasAddr.String() && strings.HasPrefix(e.Summary, method+" ") {
			n++
		}
	}
	return n
}

// transfereeLive lists the records of a call still live, of any function.
func transfereeLive(a *App, callID string) []string {
	var out []string
	for _, c := range a.Calls.Live() {
		if c.CallID == callID {
			out = append(out, c.Function+"/"+c.Leg)
		}
	}
	return out
}

// transfereeReleased waits for the TAS to hold no call, media or busy
// party any more, and for no record of the calls to be live.
func transfereeReleased(t *testing.T, a *App, callIDs ...string) {
	t.Helper()
	eventuallyApp(t, "the TAS's calls, media and busy parties released", func() bool {
		s := a.T.Status()
		return s.Calls == 0 && s.BusyUsers == 0 && a.T.Media().Active() == 0
	})
	for _, id := range callIDs {
		eventuallyApp(t, "no live record of "+id, func() bool { return len(transfereeLive(a, id)) == 0 })
	}
}

// transfereeRoutes is a route set from the TAS's entry named entry (as
// ";tas=o") on: what a request of the dialog has left when the S-CSCF
// hands it to that entry.
func transfereeRoutes(t *testing.T, routes []string, entry string) []string {
	t.Helper()
	for i, r := range routes {
		if strings.Contains(r, entry) {
			return routes[i:]
		}
	}
	t.Fatalf("no %s entry in the route set %q", entry, routes)
	return nil
}

// transfereeAsCore is a request of a call as the S-CSCF hands it to the
// TAS, sent from a core address with the route given, and its answer.
func transfereeAsCore(ctx context.Context, t *testing.T, from *ua.Transport, method, ruri, fromHdr, toHdr, callID string, cseq int, routes []string) *sip.Message {
	t.Helper()
	m := proxy.NewRequest(method, ruri, fromHdr, toHdr, callID, cseq)
	for _, r := range routes {
		m.Add(sip.HdrRoute, r)
	}
	if method == sip.MethodInvite {
		m.Add(sip.HdrContact, "<sip:core@"+from.Local().String()+">")
		m.SetBody("application/sdp", pcmaSDP(41020))
	}
	res, err := from.Do(ctx, m, tasAddr, nil)
	if err != nil {
		t.Fatalf("%s to the TAS: %v", method, err)
	}
	return res
}

// transfereeRetagged is a From or To value with its tag replaced.
func transfereeRetagged(t *testing.T, v, tag string) string {
	t.Helper()
	a, err := sip.ParseAddr(v)
	if err != nil {
		t.Fatal(err)
	}
	a.SetParam("tag", tag)
	return a.String()
}

// transfereeRefreshes has the party left in a call the TAS took over
// refresh the session as phones do (RFC 4028 §10): a re-INVITE with an
// offer and one without (the offer in the 2xx, the answer in the ACK), an
// UPDATE with an offer and one without, the last with a session timer.
// The TAS's dialog answers each 200, with an answer to an offer, an offer
// of its own to a re-INVITE without one and nothing to an UPDATE without
// one (RFC 3311 §5.2), and has each ACK: it sends its 2xx once, and the
// ACK goes no further than it. It returns the last SDP the party had.
func transfereeRefreshes(ctx context.Context, t *testing.T, a *App, u *ua.UA, d *ua.Dialog) []byte {
	t.Helper()
	var last []byte
	for _, offer := range []bool{true, false} {
		var res *sip.Message
		var err error
		if offer {
			res, err = u.Send(ctx, d, sip.MethodInvite, "application/sdp", pcmaSDP(u.MediaPort))
		} else {
			res, err = u.Send(ctx, d, sip.MethodInvite, "", nil)
		}
		if err != nil || res.StatusCode != 200 || !core.HasSDP(res) {
			t.Fatalf("re-INVITE (offer %t): %v %s", offer, err, statusOf(res))
		}
		last = res.SDP()
		var answer []byte
		if !offer {
			answer = pcmaSDP(u.MediaPort)
		}
		transfereeAck(t, u, d, answer)
		sent := transfereeAnswers(a, d.CallID, d.CSeq, sip.MethodInvite)
		// T1 is 500 ms: a 2xx whose ACK never came would have gone out
		// again twice by now (RFC 3261 §13.3.1.4).
		time.Sleep(2 * time.Second)
		if again := transfereeAnswers(a, d.CallID, d.CSeq, sip.MethodInvite); sent == 0 || again != sent {
			t.Fatalf("re-INVITE (offer %t): its 2xx sent %d times, then %d: the ACK did not reach the TAS's dialog", offer, sent, again)
		}
		if n := tasAcksOn(a, d.CallID, d.LocalTag, d.CSeq); n > 1 {
			t.Fatalf("re-INVITE (offer %t): its ACK relayed %d times by the TAS, past the TAS's dialog", offer, n)
		}
	}
	res, err := u.Send(ctx, d, sip.MethodUpdate, "application/sdp", pcmaSDP(u.MediaPort))
	if err != nil || res.StatusCode != 200 || !core.HasSDP(res) {
		t.Fatalf("UPDATE with an offer: %v %s", err, statusOf(res))
	}
	last = res.SDP()
	res, err = u.Send(ctx, d, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrSupported, Value: "timer"},
		sip.Header{Name: sip.HdrSessionExpires, Value: "1800;refresher=uac"})
	if err != nil || res.StatusCode != 200 || len(res.Body) > 0 {
		var body []byte
		if res != nil {
			body = res.Body
		}
		t.Fatalf("UPDATE without an offer: %v %s, body %q", err, statusOf(res), body)
	}
	return last
}

// TestTransferTransfereeRequests (R11-TRANSFEREE-REQUESTS): once the TAS
// has carried out a transfer in the network, the transferee's requests in
// the call are its own dialog's, whether or not the phone took the TAS's
// re-INVITE as a target refresh. The transferee hanging up first, a phone
// or a carrier's party, ends the call to the target: the target gets a
// BYE, both of the TAS's dialogs end, the rated calls are settled, and the
// TAS and the call's records hold nothing more. A session refresh by re-INVITE or UPDATE, with an offer
// or without, is answered 200 and the call goes on. The transferor's late
// BYE and NOTIFY still end at the TAS, and a request with the TAS
// dialog's Request-URI but another dialog's Call-ID or tags is not the
// dialog's. While the target is still being called, the transferee's
// refresh waits (491) and its BYE ends the transfer: the call to the
// target is cancelled and the transferor told and released. In an
// attended transfer the target's requests in the consultation call are
// the TAS's dialog's in the same way.
func TestTransferTransfereeRequests(t *testing.T) {
	dir := t.TempDir()
	ratingLog, script := filepath.Join(dir, "rating.log"), filepath.Join(dir, "rating")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> "+ratingLog+"\ncase \"$1\" in\n"+
		"  authorize) printf 'ALLOW\\topen\\t0\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	carrier := newTASLegsCarrier(t)
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Trace.Enabled = true
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
		cfg.TAS.Rating = config.Rating{Command: []string{script}, For: "all"}
	})
	alice, _ := newUE("001010000000001")
	bob, bobRTP := newUE("001010000000002")
	carol, carolRTP := newUE("001010000000003")
	atBob, atCarol := tasHVAnswer(bob), tasHVAnswer(carol)
	fromAlice, fromBob, fromCarol := tasHVWatch(alice), tasHVWatch(bob), tasHVWatch(carol)
	sender := trustSender(t) // 127.0.0.1: a core address in this rig
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()

	// call is Alice's call to Bob, answered: hers, and his dialog.
	call := func(t *testing.T) (*ua.Dialog, *ua.Dialog) {
		t.Helper()
		ad, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call to Bob: %v %+v", err, res)
		}
		atBob.take(t, ad.CallID, "Bob's INVITE")
		bd := bob.Dialog(ad.CallID)
		if bd == nil {
			t.Fatal("Bob has no dialog")
		}
		return ad, bd
	}
	refer := func(t *testing.T, ad *ua.Dialog, to string) {
		t.Helper()
		res, err := alice.Send(ctx, ad, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + to + ">"})
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("REFER: %v %s", err, statusOf(res))
		}
	}
	// transfer has Alice call Bob and transfer him to target; it returns
	// both dialogs and the re-INVITE that moved Bob, once Alice was told
	// the transfer worked and released.
	transfer := func(t *testing.T, target string) (*ua.Dialog, *ua.Dialog, *sip.Message) {
		t.Helper()
		ad, bd := call(t)
		refer(t, ad, target)
		if got := tasHVResult(t, fromAlice.notes, ad.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		re := fromBob.reinvites.take(t, ad.CallID, "the re-INVITE moving Bob")
		fromAlice.byes.take(t, ad.CallID, "BYE releasing Alice")
		return ad, bd, re
	}
	// hangUpFirst has Bob hang up a call transferred off the network: the
	// target gets a BYE, the call is settled and everything released.
	hangUpFirst := func(t *testing.T, number string, refreshTarget bool) {
		t.Helper()
		ad, bd, re := transfer(t, "tel:+"+number)
		inv := carrier.offer(t, number)
		carrier.got.takeMethod(t, inv.CallID(), sip.MethodAck, "the TAS's ACK of the call to the target")
		id := tasLegsRated(t, ratingLog, number)
		if refreshTarget {
			// As a compliant phone does, Bob took the TAS's re-INVITE as a
			// target refresh (RFC 3261 §12.2.2).
			c, err := sip.ParseAddr(re.Get(sip.HdrContact))
			if err != nil || !strings.HasPrefix(c.URI.User, "as") {
				t.Fatalf("the re-INVITE's Contact %q (%v)", re.Get(sip.HdrContact), err)
			}
			bd.Target = c.URI.String()
		}
		if res, err := bob.Hangup(ctx, bd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Bob's BYE: %v %s", err, statusOf(res))
		}
		carrier.got.takeMethod(t, inv.CallID(), sip.MethodBye, "the BYE ending the call to the target")
		tasLegsReleased(t, a, ratingLog, id)
		transfereeReleased(t, a, ad.CallID, inv.CallID())
	}

	t.Run("hang-up, the transferor's target", func(t *testing.T) {
		hangUpFirst(t, transfereeOffNet1, false)
	})

	t.Run("hang-up, the TAS's target", func(t *testing.T) {
		hangUpFirst(t, transfereeOffNet2, true)
	})

	t.Run("hang-up, a transferee off the network", func(t *testing.T) {
		// Alice's rated call off the network, transferred to Carol: the
		// carrier's BYE ends the call to Carol, and Alice's call is settled.
		ad, res, err := alice.Call(ctx, "tel:+"+transfereeOffNet3)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call off the network: %v %+v", err, res)
		}
		inv := carrier.offer(t, transfereeOffNet3)
		id := tasLegsRated(t, ratingLog, transfereeOffNet3)
		refer(t, ad, "tel:+"+carolPhone)
		if got := tasHVResult(t, fromAlice.notes, ad.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		fromAlice.byes.take(t, ad.CallID, "BYE releasing Alice")
		toCarol := atCarol.take(t, "", "Carol's INVITE")
		carrier.hangup(ctx, t, inv)
		fromCarol.byes.take(t, toCarol.CallID(), "BYE to Carol after the carrier hung up")
		tasLegsReleased(t, a, ratingLog, id)
		transfereeReleased(t, a, ad.CallID, toCarol.CallID())
	})

	t.Run("refreshes and late requests", func(t *testing.T) {
		ad, bd, re := transfer(t, "tel:+"+carolPhone)
		inv := atCarol.take(t, "", "Carol's INVITE")
		last := transfereeRefreshes(ctx, t, a, bob, bd)
		go pcmaTone(bobRTP, sdpTarget(t, last), 900, 100)
		tasHVHears(t, carolRTP, "Bob's voice at Carol after his refreshes")

		// The transferor's late requests end at the TAS, as before.
		fromAliceSide := transfereeRoutes(t, ad.RouteSet, ";tas=o")
		aliceTo := ad.Remote
		if !strings.Contains(aliceTo, "tag=") {
			aliceTo += ";tag=" + ad.RemoteTag
		}
		for i, c := range []struct {
			method string
			code   int
		}{{sip.MethodNotify, 200}, {sip.MethodInfo, 481}, {sip.MethodBye, 200}} {
			if res := transfereeAsCore(ctx, t, sender, c.method, ad.Target, ad.Local, aliceTo, ad.CallID, ad.CSeq+10+i, fromAliceSide); res.StatusCode != c.code {
				t.Fatalf("the transferor's late %s: %s, want %d", c.method, statusOf(res), c.code)
			}
		}

		// Another dialog's Call-ID, or tags, to the TAS dialog's
		// Request-URI: not the dialog's.
		contact, err := sip.ParseAddr(re.Get(sip.HdrContact))
		if err != nil {
			t.Fatal(err)
		}
		fromBobSide := transfereeRoutes(t, bd.RouteSet, ";tas=o")
		bobTo := bd.Remote
		if res := transfereeAsCore(ctx, t, sender, sip.MethodBye, contact.URI.String(), bd.Local, bobTo, "transferee-other-"+bd.CallID, 1, fromBobSide); res.StatusCode != 481 {
			t.Fatalf("a BYE of another call to the TAS dialog's Contact: %s, want 481", statusOf(res))
		}
		if res := transfereeAsCore(ctx, t, sender, sip.MethodInfo, contact.URI.String(), transfereeRetagged(t, bd.Local, "forged"), bobTo, bd.CallID, bd.CSeq+20, fromBobSide); res.StatusCode != 481 {
			t.Fatalf("an INFO with another From tag: %s, want 481", statusOf(res))
		}
		if res := transfereeAsCore(ctx, t, sender, sip.MethodInvite, contact.URI.String(), bd.Local, transfereeRetagged(t, bobTo, "forged"), bd.CallID, bd.CSeq+21, fromBobSide); res.StatusCode != 481 {
			t.Fatalf("a re-INVITE with another To tag: %s, want 481", statusOf(res))
		}

		// The call goes on, and Bob hanging up ends it.
		if res, err := bob.Send(ctx, bd, sip.MethodUpdate, "", nil); err != nil || res.StatusCode != 200 {
			t.Fatalf("Bob's UPDATE after the late requests: %v %s", err, statusOf(res))
		}
		if fromCarol.byes.has(inv.CallID(), sip.MethodBye) || fromBob.byes.has(ad.CallID, sip.MethodBye) {
			t.Fatal("the call was ended")
		}
		if res, err := bob.Hangup(ctx, bd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Bob's BYE: %v %s", err, statusOf(res))
		}
		fromCarol.byes.take(t, inv.CallID(), "BYE to Carol after Bob hung up")
		transfereeReleased(t, a, ad.CallID, inv.CallID())
	})

	t.Run("hang-up while the target rings", func(t *testing.T) {
		carol.SetRingDelay(30 * time.Second)
		defer carol.SetRingDelay(0)
		ad, bd := call(t)
		refer(t, ad, "tel:+"+carolPhone)
		inv := atCarol.take(t, "", "Carol's INVITE")
		// The TAS is about to move Bob: his refresh waits (RFC 3261 §14.2,
		// RFC 3311 §5.2) and the call goes on.
		if res, err := bob.Send(ctx, bd, sip.MethodUpdate, "", nil); err != nil || res.StatusCode != 491 {
			t.Fatalf("Bob's UPDATE while the target rings: %v %s, want 491", err, statusOf(res))
		}
		if res, err := bob.Send(ctx, bd, sip.MethodInvite, "application/sdp", pcmaSDP(bob.MediaPort)); err != nil || res.StatusCode != 491 {
			t.Fatalf("Bob's re-INVITE while the target rings: %v %s, want 491", err, statusOf(res))
		}
		if res, err := bob.Hangup(ctx, bd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Bob's BYE while the target rings: %v %s", err, statusOf(res))
		}
		if got := tasHVResult(t, fromAlice.notes, ad.CallID); got != "SIP/2.0 487 Request Terminated" {
			t.Fatalf("transfer outcome: %q, want the call to the target cancelled", got)
		}
		fromAlice.byes.take(t, ad.CallID, "BYE releasing Alice")
		eventuallyApp(t, "the call to Carol cancelled", func() bool { return transfereeSent(a, inv.CallID(), sip.MethodCancel) > 0 })
		transfereeReleased(t, a, ad.CallID, inv.CallID())
		if carol.Dialog(inv.CallID()) != nil {
			t.Fatal("Carol's phone was connected")
		}
	})

	t.Run("attended, the target's requests", func(t *testing.T) {
		ad, _ := call(t)
		consult, res, err := alice.Call(ctx, "tel:+"+carolPhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("consultation call: %v %+v", err, res)
		}
		atCarol.take(t, consult.CallID, "Carol's INVITE for the consultation call")
		cd := carol.Dialog(consult.CallID)
		if cd == nil {
			t.Fatal("Carol has no dialog")
		}
		replaces := url.QueryEscape(consult.CallID + ";to-tag=" + consult.RemoteTag + ";from-tag=" + consult.LocalTag)
		refer(t, ad, "sip:+"+carolPhone+"@"+testDomain+";user=phone?Replaces="+replaces)
		if got := tasHVResult(t, fromAlice.notes, ad.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		fromBob.reinvites.take(t, ad.CallID, "the re-INVITE moving Bob")
		fromCarol.reinvites.take(t, consult.CallID, "the re-INVITE taking the consultation call over")
		fromAlice.byes.take(t, ad.CallID, "BYE releasing Alice")
		fromAlice.byes.take(t, consult.CallID, "BYE releasing Alice's consultation call")
		transfereeRefreshes(ctx, t, a, carol, cd)
		if fromBob.byes.has(ad.CallID, sip.MethodBye) {
			t.Fatal("Bob's call was ended")
		}
		if res, err := carol.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Carol's BYE: %v %s", err, statusOf(res))
		}
		fromBob.byes.take(t, ad.CallID, "BYE to Bob after Carol hung up")
		transfereeReleased(t, a, ad.CallID, consult.CallID)
	})
}

// TestTransferTransfereeHomeVoice (R11-TRANSFEREE-REQUESTS): the same for
// a Home Voice account transferred by another: its desk phone's refreshes
// through the accounts function are the TAS's dialog's, answered 200, and
// its BYE ends the call to the target and releases everything.
func TestTransferTransfereeHomeVoice(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Trace.Enabled = true
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: tasHVRealm}
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{tasHVTransferor, tasHVTransferee} {
		if err := a.A.Users.Put(accounts.User{Username: n, HA1: accounts.HA1(n, tasHVRealm, deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	transferor, _ := tasHVPhone(ctx, t, tasHVTransferor)
	transferee, transfereeRTP := tasHVPhone(ctx, t, tasHVTransferee)
	carol, carolRTP := newUE("001010000000003")
	atTransferee, atCarol := tasHVAnswer(transferee), tasHVAnswer(carol)
	fromTransferor, fromTransferee, fromCarol := tasHVWatch(transferor), tasHVWatch(transferee), tasHVWatch(carol)

	for _, refreshTarget := range []bool{false, true} {
		d, res, err := transferor.Call(ctx, tasHVDialled(tasHVTransferee))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call between the accounts: %v %+v", err, res)
		}
		atTransferee.take(t, d.CallID, "the transferee's INVITE")
		ed := transferee.Dialog(d.CallID)
		if ed == nil {
			t.Fatal("the transferee has no dialog")
		}
		res, err = transferor.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + tasHVDialled(carolPhone) + ">"},
			sip.Header{Name: sip.HdrReferredBy, Value: "<" + tasHVDialled(tasHVTransferor) + ">"})
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("REFER: %v %s", err, statusOf(res))
		}
		if got := tasHVResult(t, fromTransferor.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		re := fromTransferee.reinvites.take(t, d.CallID, "the re-INVITE moving the transferee")
		fromTransferor.byes.take(t, d.CallID, "BYE releasing the transferor")
		inv := atCarol.take(t, "", "Carol's INVITE")
		if refreshTarget {
			c, err := sip.ParseAddr(re.Get(sip.HdrContact))
			if err != nil {
				t.Fatalf("the re-INVITE's Contact %q: %v", re.Get(sip.HdrContact), err)
			}
			ed.Target = c.URI.String()
		}
		last := transfereeRefreshes(ctx, t, a, transferee, ed)
		go pcmaTone(transfereeRTP, sdpTarget(t, last), 900, 100)
		tasHVHears(t, carolRTP, "the transferee's voice at Carol after its refreshes")
		if fromCarol.byes.has(inv.CallID(), sip.MethodBye) {
			t.Fatal("Carol's call was ended")
		}
		if res, err := transferee.Hangup(ctx, ed); err != nil || res.StatusCode != 200 {
			t.Fatalf("the transferee's BYE: %v %s", err, statusOf(res))
		}
		fromCarol.byes.take(t, inv.CallID(), "BYE to Carol after the transferee hung up")
		transfereeReleased(t, a, d.CallID, inv.CallID())
	}
}
