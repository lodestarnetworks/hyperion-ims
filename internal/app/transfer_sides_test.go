package app

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A number off the network for these tests, in Ofcom's drama range.
const transferSidesOffNet = "441632960884"

// transferSwapped is d as the other party of the call has it: that
// party's tag in From, d's own in To, sent along d's own route set. It is
// a request that claims to be the other party's but comes from d's side
// of the call, as a party released from a call can still send: it knows
// both tags (RFC 3261 §12.2.1.1).
func transferSwapped(d *ua.Dialog) *ua.Dialog {
	local := d.Remote
	if !strings.Contains(local, "tag=") && d.RemoteTag != "" {
		local += ";tag=" + d.RemoteTag
	}
	return &ua.Dialog{CallID: d.CallID, LocalTag: d.RemoteTag, RemoteTag: d.LocalTag, Local: local, Remote: d.Local,
		Target: d.Target, RouteSet: d.RouteSet, CSeq: d.CSeq + 50, Ended: make(chan struct{})}
}

// transferSendSwapped sends a request in d (transferSwapped) with a
// deadline of its own: one that nobody answers fails the test in seconds.
func transferSendSwapped(ctx context.Context, u *ua.UA, d *ua.Dialog, method string, sdp []byte) (*sip.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if sdp != nil {
		return u.Send(ctx, d, method, "application/sdp", sdp)
	}
	return u.Send(ctx, d, method, "", nil)
}

// transferDrain empties an RTP socket of what is queued there. It reads
// for 200 ms at most: the TAS's media sends a party a packet every 20 ms
// for as long as the call lasts, silence included.
func transferDrain(conn *net.UDPConn) {
	buf := make([]byte, 2048)
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// transferSilent checks that nothing reached an RTP socket since it was
// last drained: what came meanwhile is still queued there.
func transferSilent(t *testing.T, conn *net.UDPConn, what string) {
	t.Helper()
	buf := make([]byte, 2048)
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, from, err := conn.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("%s: %d bytes from %s", what, n, from)
	}
}

// transferTones checks the media between the two parties of a call the
// TAS bridged, both ways: a tone each sends to the TAS's media for it
// (the SDP it had from the TAS) is heard at the other.
func transferTones(t *testing.T, a, b *net.UDPConn, aSDP, bSDP []byte, what string) {
	t.Helper()
	transferDrain(b)
	go pcmaTone(a, sdpTarget(t, aSDP), 900, 100)
	tasHVHears(t, b, what+", one way")
	transferDrain(a)
	go pcmaTone(b, sdpTarget(t, bSDP), 900, 100)
	tasHVHears(t, a, what+", the other way")
}

// transferCarrierRequest is the carrier's request in the call inv offered
// it, to target, along the route set the INVITE gave (RFC 3261 §12.1.1),
// with an SDP body if one is given. An ACK is sent and nil returned;
// otherwise the final response is, within seconds.
func transferCarrierRequest(ctx context.Context, t *testing.T, c *tasLegsCarrier, inv *sip.Message, method, target string, cseq int, sdp []byte) *sip.Message {
	t.Helper()
	rr := inv.Values(sip.HdrRecordRoute)
	if len(rr) == 0 {
		t.Fatal("the carrier's INVITE has no Record-Route")
	}
	m := proxy.NewRequest(method, target, inv.Get(sip.HdrTo)+";tag=carrier", inv.Get(sip.HdrFrom), inv.CallID(), cseq)
	for _, r := range rr {
		m.Add(sip.HdrRoute, r)
	}
	if method != sip.MethodAck {
		m.Add(sip.HdrContact, "<sip:carrier@"+c.tr.Local().String()+">")
	}
	if sdp != nil {
		m.SetBody("application/sdp", sdp)
	}
	first, err := sip.ParseAddr(rr[0])
	if err != nil {
		t.Fatal(err)
	}
	ip, _ := first.URI.IP()
	dst := netip.AddrPortFrom(ip.Unmap(), uint16(first.URI.PortOrDefault()))
	if method == sip.MethodAck {
		local := c.tr.Local()
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.Addr().String(), int(local.Port()), sip.NewBranch(), true))
		if err := c.tr.Send(m, dst); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res, err := c.tr.Do(ctx, m, dst, nil)
	if err != nil {
		t.Fatalf("the carrier's %s: %v", method, err)
	}
	return res
}

// TestTransferTakeoverSides (R11B-FORGED-TRANSFEREE, R11B-TRANSFER-TESTS):
// in a call the TAS took over to carry out a transfer, a request with the
// transferee's tags is the TAS's dialog's only when it comes from the
// transferee's side of the call. The released transferor's BYE and
// re-INVITE with the transferee's tags, along its own route set, end at
// the TAS's entry as its late requests always did (200 and 481), and the
// call between the transferee and the target goes on, its media
// untouched: nothing of it reaches the target, the transferee or the
// bridge. That holds for a takeover at the transferor's originating entry
// and at its terminating one, where the caller is the transferee: there
// the caller's re-INVITE, UPDATE and BYE are the TAS's dialog's, whether
// or not it took the TAS's re-INVITE as a target refresh (RFC 3261
// §12.2.2). A carrier's party transferred refreshes the session with a
// re-INVITE, whose 2xx its ACK ends (§13.3.1.4), and an UPDATE without an
// offer, answered 200 with no body (RFC 3311 §5.2); its BYE ends the call
// to the target and releases everything. The transferee can transfer the
// target on in turn: the TAS's requests for that second transfer reach
// the first takeover from the transferee's side.
func TestTransferTakeoverSides(t *testing.T) {
	dir := t.TempDir()
	ratingLog, script := filepath.Join(dir, "rating.log"), filepath.Join(dir, "rating")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> "+ratingLog+"\ncase \"$1\" in\n"+
		"  authorize) printf 'ALLOW\\topen\\t0\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	carrier := newTASLegsCarrier(t)
	a, newUE := startTASWithSubscribers(t, map[string]string{"001010000000004": davePhone}, func(cfg *config.Config) {
		cfg.Trace.Enabled = true
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
		cfg.TAS.Rating = config.Rating{Command: []string{script}, For: "all"}
	})
	alice, aliceRTP := newUE("001010000000001")
	bob, bobRTP := newUE("001010000000002")
	carol, carolRTP := newUE("001010000000003")
	dave, daveRTP := newUE("001010000000004")
	atBob, atCarol, atDave := tasHVAnswer(bob), tasHVAnswer(carol), tasHVAnswer(dave)
	fromAlice, fromBob, fromCarol := tasHVWatch(alice), tasHVWatch(bob), tasHVWatch(carol)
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
	refer := func(t *testing.T, u *ua.UA, d *ua.Dialog, to string) {
		t.Helper()
		res, err := u.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + to + ">"})
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("REFER: %v %s", err, statusOf(res))
		}
	}
	// callerTransfer has Alice call Bob and transfer him to Carol: the TAS
	// takes the call over at Alice's originating entry. It returns both
	// dialogs, the re-INVITE that moved Bob and Carol's INVITE, once Alice
	// was told the transfer worked and released.
	callerTransfer := func(t *testing.T) (*ua.Dialog, *ua.Dialog, *sip.Message, *sip.Message) {
		t.Helper()
		ad, bd := call(t)
		refer(t, alice, ad, "tel:+"+carolPhone)
		if got := tasHVResult(t, fromAlice.notes, ad.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		re := fromBob.reinvites.take(t, ad.CallID, "the re-INVITE moving Bob")
		fromAlice.byes.take(t, ad.CallID, "BYE releasing Alice")
		return ad, bd, re, atCarol.take(t, "", "Carol's INVITE")
	}
	// calleeTransfer has Alice call Bob and Bob transfer her to Carol: the
	// TAS takes the call over at Bob's terminating entry. It returns what
	// callerTransfer does, the re-INVITE the one that moved Alice.
	calleeTransfer := func(t *testing.T) (*ua.Dialog, *ua.Dialog, *sip.Message, *sip.Message) {
		t.Helper()
		ad, bd := call(t)
		refer(t, bob, bd, "tel:+"+carolPhone)
		if got := tasHVResult(t, fromBob.notes, ad.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		re := fromAlice.reinvites.take(t, ad.CallID, "the re-INVITE moving Alice")
		fromBob.byes.take(t, ad.CallID, "BYE releasing Bob")
		return ad, bd, re, atCarol.take(t, "", "Carol's INVITE")
	}
	// untouched checks that the call between the transferee and Carol goes
	// on after the transferor's requests: neither was sent a BYE, and their
	// media flows both ways through the TAS's bridge, none of it to the
	// transferor.
	untouched := func(t *testing.T, callID string, transfereeByes *tasHVBox, transfereeRTP, transferorRTP *net.UDPConn, re, toCarol *sip.Message) {
		t.Helper()
		time.Sleep(time.Second)
		if transfereeByes.has(callID, sip.MethodBye) || fromCarol.byes.has(toCarol.CallID(), sip.MethodBye) {
			t.Fatal("the transferor's request ended the call")
		}
		transferDrain(transferorRTP)
		transferTones(t, transfereeRTP, carolRTP, re.SDP(), toCarol.SDP(), "the transferee and Carol")
		transferSilent(t, transferorRTP, "media of the call sent to the transferor")
	}

	t.Run("caller side, the transferor's BYE", func(t *testing.T) {
		ad, bd, re, toCarol := callerTransfer(t)
		// Alice, released, sends a BYE with Bob's tags along her own route
		// set.
		if res, err := transferSendSwapped(ctx, alice, transferSwapped(ad), sip.MethodBye, nil); err != nil || res.StatusCode != 200 {
			t.Fatalf("the transferor's BYE with the transferee's tags: %v %s, want 200", err, statusOf(res))
		}
		untouched(t, ad.CallID, fromBob.byes, bobRTP, aliceRTP, re, toCarol)
		if res, err := bob.Hangup(ctx, bd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Bob's BYE: %v %s", err, statusOf(res))
		}
		fromCarol.byes.take(t, toCarol.CallID(), "BYE to Carol after Bob hung up")
		transfereeReleased(t, a, ad.CallID, toCarol.CallID())
	})

	t.Run("caller side, the transferor's re-INVITE", func(t *testing.T) {
		ad, bd, re, toCarol := callerTransfer(t)
		// Alice, released, offers her own media in a re-INVITE with Bob's
		// tags: taken as Bob's, the TAS's media for him would go to her.
		res, err := transferSendSwapped(ctx, alice, transferSwapped(ad), sip.MethodInvite, pcmaSDP(alice.MediaPort))
		if err != nil || res.StatusCode != 481 {
			t.Fatalf("the transferor's re-INVITE with the transferee's tags: %v %s, want 481", err, statusOf(res))
		}
		if fromBob.reinvites.has(ad.CallID, sip.MethodInvite) {
			t.Fatal("the transferor's re-INVITE reached Bob")
		}
		untouched(t, ad.CallID, fromBob.byes, bobRTP, aliceRTP, re, toCarol)
		if res, err := bob.Hangup(ctx, bd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Bob's BYE: %v %s", err, statusOf(res))
		}
		fromCarol.byes.take(t, toCarol.CallID(), "BYE to Carol after Bob hung up")
		transfereeReleased(t, a, ad.CallID, toCarol.CallID())
	})

	for _, refreshTarget := range []bool{false, true} {
		name := "callee side, the transferor's target"
		if refreshTarget {
			name = "callee side, the TAS's target"
		}
		t.Run(name, func(t *testing.T) {
			ad, bd, re, toCarol := calleeTransfer(t)
			// Bob, released, sends requests with Alice's tags along his own
			// route set.
			forged := transferSwapped(bd)
			if res, err := transferSendSwapped(ctx, bob, forged, sip.MethodBye, nil); err != nil || res.StatusCode != 200 {
				t.Fatalf("the transferor's BYE with the transferee's tags: %v %s, want 200", err, statusOf(res))
			}
			if res, err := transferSendSwapped(ctx, bob, forged, sip.MethodInvite, pcmaSDP(bob.MediaPort)); err != nil || res.StatusCode != 481 {
				t.Fatalf("the transferor's re-INVITE with the transferee's tags: %v %s, want 481", err, statusOf(res))
			}
			if fromAlice.reinvites.has(ad.CallID, sip.MethodInvite) {
				t.Fatal("the transferor's re-INVITE reached Alice")
			}
			untouched(t, ad.CallID, fromAlice.byes, aliceRTP, bobRTP, re, toCarol)

			// Alice's own requests are the TAS's dialog's at Bob's entry.
			if refreshTarget {
				c, err := sip.ParseAddr(re.Get(sip.HdrContact))
				if err != nil || !strings.HasPrefix(c.URI.User, "as") {
					t.Fatalf("the re-INVITE's Contact %q (%v)", re.Get(sip.HdrContact), err)
				}
				ad.Target = c.URI.String()
			}
			last := transfereeRefreshes(ctx, t, a, alice, ad)
			transferDrain(carolRTP)
			go pcmaTone(aliceRTP, sdpTarget(t, last), 900, 100)
			tasHVHears(t, carolRTP, "Alice's voice at Carol after her refreshes")
			if fromCarol.byes.has(toCarol.CallID(), sip.MethodBye) {
				t.Fatal("Carol's call was ended")
			}
			if res, err := alice.Hangup(ctx, ad); err != nil || res.StatusCode != 200 {
				t.Fatalf("Alice's BYE: %v %s", err, statusOf(res))
			}
			fromCarol.byes.take(t, toCarol.CallID(), "BYE to Carol after Alice hung up")
			transfereeReleased(t, a, ad.CallID, toCarol.CallID())
		})
	}

	t.Run("a carrier's party transferred", func(t *testing.T) {
		ad, res, err := alice.Call(ctx, "tel:+"+transferSidesOffNet)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call off the network: %v %+v", err, res)
		}
		inv := carrier.offer(t, transferSidesOffNet)
		id := tasLegsRated(t, ratingLog, transferSidesOffNet)
		refer(t, alice, ad, "tel:+"+carolPhone)
		if got := tasHVResult(t, fromAlice.notes, ad.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		fromAlice.byes.take(t, ad.CallID, "BYE releasing Alice")
		toCarol := atCarol.take(t, "", "Carol's INVITE")
		var re *sip.Message
		for re == nil || re.ToTag() == "" {
			re = carrier.got.takeMethod(t, inv.CallID(), sip.MethodInvite, "the re-INVITE moving the carrier's party")
		}
		contact, err := sip.ParseAddr(re.Get(sip.HdrContact))
		if err != nil {
			t.Fatalf("the re-INVITE's Contact %q: %v", re.Get(sip.HdrContact), err)
		}
		target := contact.URI.String()

		// A re-INVITE with an offer, to the TAS's Contact as a compliant
		// UA sends it, and its ACK: the 2xx goes out once, and the ACK no
		// further than the TAS's dialog.
		if res := transferCarrierRequest(ctx, t, carrier, inv, sip.MethodInvite, target, 101, pcmaSDP(41500)); res.StatusCode != 200 || !core.HasSDP(res) {
			t.Fatalf("the carrier's re-INVITE: %s", statusOf(res))
		}
		transferCarrierRequest(ctx, t, carrier, inv, sip.MethodAck, target, 101, nil)
		sent := transfereeAnswers(a, inv.CallID(), 101, sip.MethodInvite)
		// T1 is 500 ms: a 2xx whose ACK never came would have gone out
		// again twice by now (RFC 3261 §13.3.1.4).
		time.Sleep(2 * time.Second)
		if again := transfereeAnswers(a, inv.CallID(), 101, sip.MethodInvite); sent == 0 || again != sent {
			t.Fatalf("the carrier's re-INVITE: its 2xx sent %d times, then %d: the ACK did not reach the TAS's dialog", sent, again)
		}
		if n := tasAcksOn(a, inv.CallID(), "carrier", 101); n != 0 {
			t.Fatalf("the carrier's ACK relayed %d times by the TAS, past the TAS's dialog", n)
		}
		if res := transferCarrierRequest(ctx, t, carrier, inv, sip.MethodUpdate, target, 102, nil); res.StatusCode != 200 || len(res.Body) > 0 {
			t.Fatalf("the carrier's UPDATE without an offer: %s, body %q", statusOf(res), res.Body)
		}

		// Alice, released, sends a BYE with the carrier's tags: it ends
		// nothing.
		if res, err := transferSendSwapped(ctx, alice, transferSwapped(ad), sip.MethodBye, nil); err != nil || res.StatusCode != 200 {
			t.Fatalf("the transferor's BYE with the transferee's tags: %v %s, want 200", err, statusOf(res))
		}
		time.Sleep(time.Second)
		if carrier.got.has(inv.CallID(), sip.MethodBye) || fromCarol.byes.has(toCarol.CallID(), sip.MethodBye) {
			t.Fatal("the transferor's BYE ended the call")
		}

		carrier.hangup(ctx, t, inv)
		fromCarol.byes.take(t, toCarol.CallID(), "BYE to Carol after the carrier hung up")
		tasLegsReleased(t, a, ratingLog, id)
		transfereeReleased(t, a, ad.CallID, toCarol.CallID())
	})

	t.Run("chained, the transferee's own transfer", func(t *testing.T) {
		ad, bd, _, toCarol := callerTransfer(t)
		// Bob, in a call with Carol now, transfers her to Dave in the same
		// call. The TAS carries it out at Bob's terminating entry; its
		// re-INVITE, ACK and BYE for Carol's side reach the first
		// takeover, at Alice's entry, from Bob's side of the call.
		refer(t, bob, bd, "tel:+"+davePhone)
		if got := tasHVResult(t, fromBob.notes, ad.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("the second transfer's outcome: %q", got)
		}
		fromBob.byes.take(t, ad.CallID, "BYE releasing Bob")
		toDave := atDave.take(t, "", "Dave's INVITE")
		dd := dave.Dialog(toDave.CallID())
		if dd == nil {
			t.Fatal("Dave has no dialog")
		}
		if fromAlice.reinvites.has(ad.CallID, sip.MethodInvite) {
			t.Fatal("the second transfer's re-INVITE reached Alice")
		}
		transferDrain(daveRTP)
		go pcmaTone(carolRTP, sdpTarget(t, toCarol.SDP()), 900, 100)
		tasHVHears(t, daveRTP, "Carol's voice at Dave")
		if fromCarol.byes.has(toCarol.CallID(), sip.MethodBye) {
			t.Fatal("Carol's call was ended")
		}
		if res, err := dave.Hangup(ctx, dd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Dave's BYE: %v %s", err, statusOf(res))
		}
		fromCarol.byes.take(t, toCarol.CallID(), "BYE to Carol after Dave hung up")
		transfereeReleased(t, a, ad.CallID, toCarol.CallID(), toDave.CallID())
	})
}

// TestTransferCalleeSideHomeVoice (R11B-FORGED-TRANSFEREE,
// R11B-TRANSFER-TESTS): a Home Voice desk phone that called a subscriber
// is transferred by him, the TAS taking the call over at his terminating
// entry. The phone's requests come through the accounts function, which
// writes their route from its own record of the call: its re-INVITE,
// UPDATE and BYE are the TAS's dialog's, whether or not it took the TAS's
// re-INVITE as a target refresh. The subscriber's BYE and re-INVITE with
// the phone's tags, after he was released, end nothing.
func TestTransferCalleeSideHomeVoice(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Trace.Enabled = true
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: tasHVRealm}
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	if err := a.A.Users.Put(accounts.User{Username: tasHVTransferee, HA1: accounts.HA1(tasHVTransferee, tasHVRealm, deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	phone, phoneRTP := tasHVPhone(ctx, t, tasHVTransferee)
	bob, bobRTP := newUE("001010000000002")
	carol, carolRTP := newUE("001010000000003")
	atBob, atCarol := tasHVAnswer(bob), tasHVAnswer(carol)
	fromPhone, fromBob, fromCarol := tasHVWatch(phone), tasHVWatch(bob), tasHVWatch(carol)

	for _, refreshTarget := range []bool{false, true} {
		d, res, err := phone.Call(ctx, tasHVDialled(bobPhone))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the phone's call to Bob: %v %+v", err, res)
		}
		atBob.take(t, d.CallID, "Bob's INVITE")
		bd := bob.Dialog(d.CallID)
		if bd == nil {
			t.Fatal("Bob has no dialog")
		}
		res, err = bob.Send(ctx, bd, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + ">"})
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("Bob's REFER: %v %s", err, statusOf(res))
		}
		if got := tasHVResult(t, fromBob.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		re := fromPhone.reinvites.take(t, d.CallID, "the re-INVITE moving the phone")
		fromBob.byes.take(t, d.CallID, "BYE releasing Bob")
		inv := atCarol.take(t, "", "Carol's INVITE")

		forged := transferSwapped(bd)
		if res, err := transferSendSwapped(ctx, bob, forged, sip.MethodBye, nil); err != nil || res.StatusCode != 200 {
			t.Fatalf("the transferor's BYE with the transferee's tags: %v %s, want 200", err, statusOf(res))
		}
		if res, err := transferSendSwapped(ctx, bob, forged, sip.MethodInvite, pcmaSDP(bob.MediaPort)); err != nil || res.StatusCode != 481 {
			t.Fatalf("the transferor's re-INVITE with the transferee's tags: %v %s, want 481", err, statusOf(res))
		}
		time.Sleep(time.Second)
		if fromPhone.byes.has(d.CallID, sip.MethodBye) || fromPhone.reinvites.has(d.CallID, sip.MethodInvite) ||
			fromCarol.byes.has(inv.CallID(), sip.MethodBye) {
			t.Fatal("the transferor's requests reached the phone or Carol")
		}

		if refreshTarget {
			c, err := sip.ParseAddr(re.Get(sip.HdrContact))
			if err != nil {
				t.Fatalf("the re-INVITE's Contact %q: %v", re.Get(sip.HdrContact), err)
			}
			d.Target = c.URI.String()
		}
		last := transfereeRefreshes(ctx, t, a, phone, d)
		transferDrain(bobRTP)
		transferTones(t, phoneRTP, carolRTP, last, inv.SDP(), "the phone and Carol after its refreshes")
		transferSilent(t, bobRTP, "media of the call sent to Bob")
		if res, err := phone.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the phone's BYE: %v %s", err, statusOf(res))
		}
		fromCarol.byes.take(t, inv.CallID(), "BYE to Carol after the phone hung up")
		transfereeReleased(t, a, d.CallID, inv.CallID())
	}
}

// TestTransferCarrierTransfereeAtT (round 11b, P-C): a carrier's caller,
// on a trunk whose media the S-CSCF anchors, as on a live node, calls Bob
// through the trunk's own listener, and Bob transfers it to Carol: the
// TAS takes the call over at Bob's terminating entry, the carrier being
// the transferee. Bob's BYE and re-INVITE with the carrier's tags, after
// he was released, end nothing (200 and 481) and reach neither the
// carrier nor Carol. The carrier's re-INVITE, its ACK and an UPDATE
// without an offer are the TAS's dialog's, whether the carrier sends them
// to Bob's Contact or to the TAS's (RFC 3261 §12.2.2): the 2xx goes out
// once, the ACK no further than the TAS's dialog, and the UPDATE is
// answered 200 with no body (RFC 3311 §5.2). Media flows both ways
// between the carrier's party and Carol, and the carrier's BYE ends
// Carol's call and releases everything.
func TestTransferCarrierTransfereeAtT(t *testing.T) {
	const border = "127.0.0.4:26061"
	const number = "441632960885"
	ctr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(ctr.Close)
	carrier, err := ua.New(ctr, ua.Config{IMSI: number, Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(border)})
	if err != nil {
		t.Fatal(err)
	}
	carrierRTP := udpOn(t, "127.0.0.2")
	carrier.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
	carrier.MediaPort = portOf(carrierRTP)
	fromCarrier := tasHVWatch(carrier)
	a, newUE := startTAS(t, func(c *config.Config) {
		c.Trace.Enabled = true
		c.Listeners = append(c.Listeners, config.Listener{Name: "carrier", Proto: "udp", Address: border})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "carrier")
		c.SCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 47000, 47999
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: "127.0.0.4"}}
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: ctr.Local().String(), Listener: "carrier",
			Transport: "udp", AnchorMedia: true, InboundIPs: []string{"127.0.0.2/32"}, DialFormat: "e164", CLIFormat: "e164"}}
	})
	bob, _ := newUE("001010000000002")
	carol, carolRTP := newUE("001010000000003")
	atBob, atCarol := tasHVAnswer(bob), tasHVAnswer(carol)
	fromBob, fromCarol := tasHVWatch(bob), tasHVWatch(carol)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	cd, res, err := carrier.Call(ctx, "sip:"+bobPhone+"@"+border)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("the carrier's call to Bob: %v %s", err, statusOf(res))
	}
	atBob.take(t, cd.CallID, "Bob's INVITE")
	bd := bob.Dialog(cd.CallID)
	if bd == nil {
		t.Fatal("Bob has no dialog")
	}
	res, err = bob.Send(ctx, bd, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + ">"})
	if err != nil || res.StatusCode != 202 {
		t.Fatalf("Bob's REFER: %v %s", err, statusOf(res))
	}
	if got := tasHVResult(t, fromBob.notes, cd.CallID); got != "SIP/2.0 200 OK" {
		t.Fatalf("transfer outcome: %q", got)
	}
	re := fromCarrier.reinvites.take(t, cd.CallID, "the re-INVITE moving the carrier's party")
	fromBob.byes.take(t, cd.CallID, "BYE releasing Bob")
	toCarol := atCarol.take(t, "", "Carol's INVITE")

	t.Run("Bob's requests with the carrier's tags", func(t *testing.T) {
		forged := transferSwapped(bd)
		if res, err := transferSendSwapped(ctx, bob, forged, sip.MethodBye, nil); err != nil || res.StatusCode != 200 {
			t.Errorf("Bob's BYE with the carrier's tags: %v %s, want 200", err, statusOf(res))
		}
		if res, err := transferSendSwapped(ctx, bob, forged, sip.MethodInvite, pcmaSDP(bob.MediaPort)); err != nil || res.StatusCode != 481 {
			t.Errorf("Bob's re-INVITE with the carrier's tags: %v %s, want 481", err, statusOf(res))
		}
		time.Sleep(time.Second)
		if fromCarrier.byes.has(cd.CallID, sip.MethodBye) || fromCarrier.reinvites.has(cd.CallID, sip.MethodInvite) ||
			fromCarol.byes.has(toCarol.CallID(), sip.MethodBye) {
			t.Fatal("Bob's requests reached the carrier or Carol")
		}
	})

	var last []byte
	for _, refreshTarget := range []bool{false, true} {
		name := "the carrier's requests, to Bob's target"
		if refreshTarget {
			name = "the carrier's requests, to the TAS's target"
		}
		t.Run(name, func(t *testing.T) {
			if refreshTarget {
				c, err := sip.ParseAddr(re.Get(sip.HdrContact))
				if err != nil {
					t.Fatalf("the re-INVITE's Contact %q: %v", re.Get(sip.HdrContact), err)
				}
				cd.Target = c.URI.String()
			}
			res, err := carrier.Send(ctx, cd, sip.MethodInvite, "application/sdp", carrier.MediaSDP(carrier.MediaPort))
			if err != nil || res.StatusCode != 200 || !core.HasSDP(res) {
				t.Fatalf("the carrier's re-INVITE: %v %s", err, statusOf(res))
			}
			last = res.SDP()
			transfereeAck(t, carrier, cd, nil)
			sent := transfereeAnswers(a, cd.CallID, cd.CSeq, sip.MethodInvite)
			// T1 is 500 ms: a 2xx whose ACK never came would have gone out
			// again twice by now (RFC 3261 §13.3.1.4).
			time.Sleep(2 * time.Second)
			if again := transfereeAnswers(a, cd.CallID, cd.CSeq, sip.MethodInvite); sent == 0 || again != sent {
				t.Errorf("the carrier's re-INVITE: its 2xx sent %d times, then %d: the ACK did not reach the TAS's dialog", sent, again)
			}
			if n := tasAcksOn(a, cd.CallID, cd.LocalTag, cd.CSeq); n != 0 {
				t.Errorf("the carrier's ACK relayed %d times by the TAS, past the TAS's dialog", n)
			}
			res, err = carrier.Send(ctx, cd, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrSupported, Value: "timer"},
				sip.Header{Name: sip.HdrSessionExpires, Value: "1800;refresher=uac"})
			if err != nil || res.StatusCode != 200 || len(res.Body) > 0 {
				t.Errorf("the carrier's UPDATE without an offer: %v %s", err, statusOf(res))
			}
			if fromCarol.byes.has(toCarol.CallID(), sip.MethodBye) || fromBob.reinvites.has(cd.CallID, sip.MethodInvite) {
				t.Fatal("the carrier's refresh ended Carol's call or reached Bob")
			}
		})
	}

	t.Run("media", func(t *testing.T) {
		if last == nil {
			t.Fatal("no SDP from the carrier's refreshes")
		}
		transferTones(t, carrierRTP, carolRTP, last, toCarol.SDP(), "the carrier's party and Carol")
	})

	if res, err := carrier.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
		t.Fatalf("the carrier's BYE: %v %s", err, statusOf(res))
	}
	fromCarol.byes.take(t, toCarol.CallID(), "BYE to Carol after the carrier hung up")
	transfereeReleased(t, a, cd.CallID, toCarol.CallID())
}
