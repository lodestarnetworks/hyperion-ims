package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestAccountsForkedToAccounts (R9-ACC-FORKS): a flexible alerting group
// (TS 24.239) of two Home Voice accounts rings both phones with one
// INVITE, forked to the accounts function once for each, on one call leg.
// One answers and the other's fork is cancelled: the call goes on. Its
// ACK, re-INVITEs either way with their ACKs, INFO either way and BYE are
// relayed, its audio crosses the media anchor both ways before and after
// the re-INVITEs, and its record names the account that answered. With an
// account and a mobile in the group, the account's phone keeps the call
// it answers, and its leg ends, failed, when the mobile answers.
func TestAccountsForkedToAccounts(t *testing.T) {
	const edge = "127.0.0.94:5060"
	pcscf := netip.MustParseAddrPort("127.0.0.1:25060")
	a, newUE := startTASWithSubscribers(t, map[string]string{"001010000000004": davePhone}, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-forks", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-forks"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", SRTP: "off"}
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 48600, 48699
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
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	phoneA, phoneB := rg.phone(ctx, relayA, "127.0.0.95"), rg.phone(ctx, relayB, "127.0.0.96")
	bob, _ := newUE("001010000000002")
	newUE("001010000000003") // the pilot, Carol
	dave, daveRTP := newUE("001010000000004")
	atA, atDave := spy(phoneA), spy(dave)
	rtpA := udpOn(t, "127.0.0.95")
	answerA := func() []byte { return pcmaSDPAt("127.0.0.95", portOf(rtpA), "sendrecv") }
	phoneA.MediaSDP = func(int) []byte { return answerA() } // its answers to re-INVITEs

	type rang struct {
		inv  *sip.Message
		recv uint64 // what the phone's socket had taken, the INVITE included
	}
	// ringing has a phone ring, and answer after a moment with answer, or
	// ring until cancelled when answer is nil.
	ringing := func(u *ua.UA, answer func() []byte) chan rang {
		ch := make(chan rang, 4)
		u.SetRingDelay(500 * time.Millisecond)
		u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
			ch <- rang{inv, u.T.Recv.Load()}
			if answer == nil {
				return 0, nil
			}
			return 200, answer()
		})
		return ch
	}
	rung := func(ch chan rang, what string) rang {
		t.Helper()
		select {
		case r := <-ch:
			return r
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not ring", what)
		}
		return rang{}
	}
	// taken waits until a phone's socket has taken n messages after the
	// INVITE it rang for: nothing else is sent to it meanwhile.
	taken := func(u *ua.UA, r rang, n uint64, what string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for u.T.Recv.Load() < r.recv+n {
			if time.Now().After(deadline) {
				t.Fatalf("%s did not arrive", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	legOf := func(callID string) string { return calls.Key("accounts", callID, "t") }
	record := func(callID string) calls.Call {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			for _, c := range a.Calls.Recent(100, callID) {
				if c.Key == legOf(callID) {
					return c
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("the call's leg was not recorded")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	ackOf := func(u *ua.UA, d *ua.Dialog, to netip.AddrPort) {
		m := dialogRequest(d, sip.MethodAck, d.CSeq)
		local := u.T.Local()
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.Addr().String(), int(local.Port()), sip.NewBranch(), true))
		if err := u.T.Send(m, to); err != nil {
			t.Fatal(err)
		}
	}
	anchored := func(at netip.AddrPort, what string) netip.AddrPort {
		t.Helper()
		if at.Addr().String() != "127.0.0.1" || at.Port() < 48600 || at.Port() > 48699 {
			t.Fatalf("%s: %v is not the media anchor", what, at)
		}
		return at
	}

	// 1. Two accounts: B's phone rings until its fork is cancelled, A's
	// answers.
	setServices(t, a, carolPhone, func(s *tas.Services) {
		s.Alerting = tas.FlexAlert{Members: []string{"+" + relayB, "+" + relayA}}
	})
	ringsA, ringsB := ringing(phoneA, answerA), ringing(phoneB, nil)
	dlg, res, err := dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("call to the group: %v %s", err, statusOf(res))
	}
	ringA, ringB := rung(ringsA, "A's phone"), rung(ringsB, "B's phone")
	dA := phoneA.Dialog(dlg.CallID)
	if dA == nil || phoneB.Dialog(dlg.CallID) != nil {
		t.Fatal("the call should be A's, whose phone answered")
	}
	taken(phoneA, ringA, 1, "the caller's ACK at the phone that answered")
	taken(phoneB, ringB, 2, "the CANCEL of the fork that lost, and the ACK of its 487,")
	time.Sleep(200 * time.Millisecond)
	if _, ok := a.Calls.Get(legOf(dlg.CallID)); !ok {
		t.Fatal("the call's leg ended with the fork that lost")
	}
	var seq uint16
	rtpBetween(t, daveRTP, rtpA, anchored(sdpTarget(t, res.Body), "the answer at the caller"), anchored(sdpTarget(t, ringA.inv.Body), "the offer at the phone"), 5, &seq)
	if resp, err := dave.Send(ctx, dlg, sip.MethodInvite, "application/sdp", pcmaSDP(portOf(daveRTP))); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the caller's re-INVITE: %v %s", err, statusOf(resp))
	}
	waitFor(t, atA, sip.MethodInvite, dlg.CallID, "the caller's re-INVITE")
	heard(t, phoneA.T, func() { ackOf(dave, dlg, pcscf) }, "the caller's ACK of its re-INVITE")
	reA, err := phoneA.Send(ctx, dA, sip.MethodInvite, "application/sdp", answerA())
	if err != nil || reA.StatusCode != 200 {
		t.Fatalf("the callee's re-INVITE: %v %s", err, statusOf(reA))
	}
	reAtDave := waitFor(t, atDave, sip.MethodInvite, dlg.CallID, "the callee's re-INVITE")
	heard(t, dave.T, func() { ackOf(phoneA, dA, rg.edge) }, "the callee's ACK of its re-INVITE")
	rtpBetween(t, daveRTP, rtpA, anchored(sdpTarget(t, reAtDave.Body), "the re-offer at the caller"), anchored(sdpTarget(t, reA.Body), "the answer at the phone"), 5, &seq)
	for _, side := range []struct {
		u    *ua.UA
		d    *ua.Dialog
		at   chan *sip.Message
		what string
	}{{dave, dlg, atA, "the caller's"}, {phoneA, dA, atDave, "the callee's"}} {
		if resp, err := side.u.Send(ctx, side.d, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s INFO: %v %s", side.what, err, statusOf(resp))
		}
		waitFor(t, side.at, sip.MethodInfo, dlg.CallID, side.what+" INFO")
	}
	if bye, err := dave.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the caller's BYE: %v %s", err, statusOf(bye))
	}
	waitFor(t, atA, sip.MethodBye, dlg.CallID, "the caller's BYE")
	if c := record(dlg.CallID); c.State != "ended" || c.EndedBy != "party" || c.Callee != "+"+relayA || c.UE != relayA ||
		c.MediaStats == nil || c.MediaStats.FromCaller.Packets == 0 || c.MediaStats.FromCallee.Packets == 0 {
		t.Errorf("the call's record: %s, ended by %q, callee %q (%q), media %+v", c.State, c.EndedBy, c.Callee, c.UE, c.MediaStats)
	}
	legs := 0
	for _, c := range a.Calls.Recent(100, dlg.CallID) {
		if c.Key == legOf(dlg.CallID) {
			legs++
		}
	}
	if legs != 1 {
		t.Errorf("%d records of the call's leg, want 1", legs)
	}

	// 2. An account and a mobile: the mobile rings until its fork is
	// cancelled, A's phone answers.
	setServices(t, a, carolPhone, func(s *tas.Services) {
		s.Alerting = tas.FlexAlert{Members: []string{"+" + bobPhone, "+" + relayA}}
	})
	ringsA = ringing(phoneA, answerA)
	bobRang := make(chan *sip.Message, 4)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { bobRang <- inv; return 0, nil })
	dlg, res, err = dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("call to the group with a mobile: %v %s", err, statusOf(res))
	}
	ringA = rung(ringsA, "A's phone, beside a mobile,")
	next(t, bobRang, "the mobile's INVITE")
	if dA = phoneA.Dialog(dlg.CallID); dA == nil {
		t.Fatal("A's phone has no dialog")
	}
	taken(phoneA, ringA, 1, "the caller's ACK, beside a mobile,")
	rtpBetween(t, daveRTP, rtpA, anchored(sdpTarget(t, res.Body), "the answer at the caller"), anchored(sdpTarget(t, ringA.inv.Body), "the offer at the phone"), 5, &seq)
	if resp, err := dave.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=6\r\nDuration=160\r\n")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the caller's INFO, beside a mobile: %v %s", err, statusOf(resp))
	}
	waitFor(t, atA, sip.MethodInfo, dlg.CallID, "the caller's INFO, beside a mobile,")
	if bye, err := phoneA.Hangup(ctx, dA); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the phone's BYE, beside a mobile: %v %s", err, statusOf(bye))
	}
	waitFor(t, atDave, sip.MethodBye, dlg.CallID, "the phone's BYE, beside a mobile,")
	if c := record(dlg.CallID); c.State != "ended" || c.EndedBy != "party" || c.Callee != "+"+relayA {
		t.Errorf("the call's record, beside a mobile: %s, ended by %q, callee %q", c.State, c.EndedBy, c.Callee)
	}

	// 3. The mobile answers; A's phone rings until its fork is cancelled,
	// and its leg ends with it.
	ringsA = ringing(phoneA, nil)
	bob.SetRingDelay(500 * time.Millisecond)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 200, pcmaSDP(bob.MediaPort) })
	dlg, res, err = dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("call to the group answered by the mobile: %v %s", err, statusOf(res))
	}
	ringA = rung(ringsA, "A's phone, when the mobile answers,")
	taken(phoneA, ringA, 2, "the CANCEL of A's fork and the ACK of its 487")
	if c := record(dlg.CallID); c.State != "failed" || c.Code != 487 {
		t.Errorf("the leg of the fork that lost: %s %d", c.State, c.Code)
	}
	if _, ok := a.Calls.Get(legOf(dlg.CallID)); ok || phoneA.Dialog(dlg.CallID) != nil {
		t.Error("the fork that lost kept its leg")
	}
	if bye, err := dave.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the caller's BYE to the mobile: %v %s", err, statusOf(bye))
	}
	rg.refused(map[string]int{})
}
