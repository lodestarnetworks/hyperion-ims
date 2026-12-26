package app

import (
	"context"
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

// The Home Voice accounts of TestProofRatedReferReason: one whose rated
// calls may not be forwarded, and one without the flag.
const (
	proofRatedAccount = "441632960781"
	proofPlainAccount = "441632960782"
)

// proofForgedRefer sends, from another port of the address of the phone
// whose side of a call d is, the REFER that phone would send in it, along
// the route set its dialog has: as another device behind the phone's NAT
// would.
func proofForgedRefer(ctx context.Context, t *testing.T, d *ua.Dialog, referTo string) *sip.Message {
	t.Helper()
	return proofForgedReferFrom(ctx, t, d, d.Local, referTo, "127.0.0.1:0")
}

// proofForgedReferFrom sends, from a socket at addr, a REFER in the call
// whose phone's side d is, From local (the phone's own From, with its
// tag, or another), along the route set the phone's dialog has.
func proofForgedReferFrom(ctx context.Context, t *testing.T, d *ua.Dialog, local, referTo, addr string) *sip.Message {
	t.Helper()
	tr, err := ua.Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if len(d.RouteSet) == 0 {
		t.Fatal("the phone's dialog has no route set")
	}
	m := proxy.NewRequest(sip.MethodRefer, d.Target, local, d.Remote, d.CallID, 60)
	for _, r := range d.RouteSet {
		m.Add(sip.HdrRoute, r)
	}
	m.Add(sip.HdrReferTo, referTo)
	m.Add(sip.HdrContact, "<sip:forger@"+tr.Local().String()+">")
	res, err := tr.Do(ctx, m, tasProofHop(t, d.RouteSet[0]), nil)
	if err != nil {
		t.Fatalf("forged REFER: %v", err)
	}
	return res
}

// TestProofRatedReferReason (R11B-RATED-PHRASE): a REFER in a call with a
// Home Voice account whose rated calls may not be forwarded is refused,
// and only the account's own phone is told why ("Home voice forwarding
// unavailable"), from either side of a call. A REFER someone else forges
// in the account's name gets the plain 403 Forbidden it gets in a call
// with an account without the flag, so its sender learns nothing of the
// account's rating: a handset's with the tags of the call swapped (refused
// at the TAS), and one from another device behind the phone's NAT, on the
// phone's address with another port (refused at the accounts function).
//
// Round 11b: nor does anyone who is no party of the call, or a REFER in no
// dialog of it, learn anything: a REFER from an address that is neither
// party's gets 403 "Forbidden (not a party of this dialog)" and one with a
// tag of no dialog of the call 481, in a call with either account, as
// before the call's settings are looked at. A REFER to the account's
// number outside any call (which a phone acting on it would turn into a
// call in its account's name) is refused 403 Forbidden whatever the
// account. Before, each got a reply that told a rated account's calls
// apart: 403 Forbidden, or "Home voice forwarding unavailable".
func TestProofRatedReferReason(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: tasHVRealm, BlockRatedForwarding: true}
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{proofRatedAccount, proofPlainAccount} {
		if err := a.A.Users.Put(accounts.User{Username: n, HA1: accounts.HA1(n, tasHVRealm, deskPass), Enabled: true, PSTN: true,
			Rated: n == proofRatedAccount}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	rated, _ := tasHVPhone(ctx, t, proofRatedAccount)
	plain, _ := tasHVPhone(ctx, t, proofPlainAccount)
	alice, _ := newUE("001010000000001")
	carol, _ := newUE("001010000000003")
	atRated, atPlain, atAlice, atCarol := tasHVAnswer(rated), tasHVAnswer(plain), tasHVAnswer(alice), tasHVAnswer(carol)
	referTo := "<tel:+" + carolPhone + ">"
	toCarol := sip.Header{Name: sip.HdrReferTo, Value: referTo}

	// fromAlice is Alice's call to an account, answered, with the
	// account's phone's side of it.
	fromAlice := func(t *testing.T, account string, phone *ua.UA, at *tasHVBox) (*ua.Dialog, *ua.Dialog) {
		t.Helper()
		d, res, err := alice.Call(ctx, "tel:+"+account)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's call to %s: %v %+v", account, err, res)
		}
		at.take(t, d.CallID, "the account's INVITE")
		pd := phone.Dialog(d.CallID)
		if pd == nil {
			t.Fatal("the account's phone has no dialog")
		}
		return d, pd
	}
	hangup := func(t *testing.T, d *ua.Dialog) {
		t.Helper()
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's BYE: %v %s", err, statusOf(res))
		}
	}
	// swapped is Alice's REFER as the account's phone would send it: From
	// the account with its tag, To Alice, along Alice's side of the call.
	swapped := func(t *testing.T, d *ua.Dialog) *sip.Message {
		t.Helper()
		x := &ua.Dialog{CallID: d.CallID, Local: d.Remote, Remote: d.Local, LocalTag: d.RemoteTag, RemoteTag: d.LocalTag,
			Target: d.Target, RouteSet: d.RouteSet, CSeq: 50, Ended: make(chan struct{})}
		res, err := alice.Send(ctx, x, sip.MethodRefer, "", nil, toCarol)
		if err != nil {
			t.Fatalf("Alice's REFER in the account's name: %v", err)
		}
		return res
	}
	// alike checks that a REFER gets the reply given (code, reason) for
	// the account without the flag, and the same for the rated account.
	alike := func(t *testing.T, what string, onRated, onPlain *sip.Message, code int, reason string) {
		t.Helper()
		if onPlain.StatusCode != code || onPlain.Reason != reason {
			t.Fatalf("%s, for an account without the flag: %s, want %d %s", what, statusOf(onPlain), code, reason)
		}
		if onRated.StatusCode != onPlain.StatusCode || onRated.Reason != onPlain.Reason {
			t.Fatalf("%s, for a rated account: %s, want what it gets for another account: %s", what, statusOf(onRated), statusOf(onPlain))
		}
	}
	same := func(t *testing.T, what string, onRated, onPlain *sip.Message) {
		t.Helper()
		alike(t, what, onRated, onPlain, 403, "Forbidden")
	}

	t.Run("a handset's REFER with the tags swapped", func(t *testing.T) {
		d, _ := fromAlice(t, proofRatedAccount, rated, atRated)
		onRated := swapped(t, d)
		hangup(t, d)
		d, _ = fromAlice(t, proofPlainAccount, plain, atPlain)
		onPlain := swapped(t, d)
		hangup(t, d)
		same(t, "the swapped REFER", onRated, onPlain)
	})

	t.Run("a REFER from another device behind the phone's NAT", func(t *testing.T) {
		d, pd := fromAlice(t, proofRatedAccount, rated, atRated)
		onRated := proofForgedRefer(ctx, t, pd, referTo)
		hangup(t, d)
		d, pd = fromAlice(t, proofPlainAccount, plain, atPlain)
		onPlain := proofForgedRefer(ctx, t, pd, referTo)
		hangup(t, d)
		same(t, "the REFER from another port", onRated, onPlain)
	})

	t.Run("a REFER from an address that is neither party's", func(t *testing.T) {
		d, pd := fromAlice(t, proofRatedAccount, rated, atRated)
		onRated := proofForgedReferFrom(ctx, t, pd, pd.Local, referTo, "127.0.0.5:0")
		hangup(t, d)
		d, pd = fromAlice(t, proofPlainAccount, plain, atPlain)
		onPlain := proofForgedReferFrom(ctx, t, pd, pd.Local, referTo, "127.0.0.5:0")
		hangup(t, d)
		alike(t, "the REFER from elsewhere", onRated, onPlain, 403, "Forbidden (not a party of this dialog)")
	})

	t.Run("a REFER in no dialog of the call", func(t *testing.T) {
		// The phone's REFER, with a tag of no dialog of the call.
		unknown := func(pd *ua.Dialog) string {
			v, _, _ := strings.Cut(pd.Local, ";tag=")
			return v + ";tag=no-such-dialog"
		}
		d, pd := fromAlice(t, proofRatedAccount, rated, atRated)
		onRated := proofForgedReferFrom(ctx, t, pd, unknown(pd), referTo, "127.0.0.1:0")
		hangup(t, d)
		d, pd = fromAlice(t, proofPlainAccount, plain, atPlain)
		onPlain := proofForgedReferFrom(ctx, t, pd, unknown(pd), referTo, "127.0.0.1:0")
		hangup(t, d)
		alike(t, "the REFER in no dialog", onRated, onPlain, 481, "Call/Transaction Does Not Exist")
	})

	t.Run("a REFER to the account's number outside a call", func(t *testing.T) {
		got := a.A.M.Requests.With("accounts", sip.MethodRefer)
		before := got.Value()
		onRated, err := alice.SendBody(ctx, sip.MethodRefer, "tel:+"+proofRatedAccount, "", nil, toCarol)
		if err != nil {
			t.Fatalf("the REFER to the rated account: %v", err)
		}
		onPlain, err := alice.SendBody(ctx, sip.MethodRefer, "tel:+"+proofPlainAccount, "", nil, toCarol)
		if err != nil {
			t.Fatalf("the REFER to the account without the flag: %v", err)
		}
		if n := got.Value() - before; n != 2 {
			t.Fatalf("%d of the REFERs reached the accounts function, want both", n)
		}
		same(t, "the REFER outside a call", onRated, onPlain)
	})

	t.Run("the account's own REFER", func(t *testing.T) {
		// Called by Alice, and calling her.
		d, pd := fromAlice(t, proofRatedAccount, rated, atRated)
		res, err := rated.Send(ctx, pd, sip.MethodRefer, "", nil, toCarol)
		if err != nil || res.StatusCode != 403 || res.Reason != core.ForwardingUnavailable {
			t.Fatalf("the rated account's REFER as callee: %v %s, want 403 %s", err, statusOf(res), core.ForwardingUnavailable)
		}
		hangup(t, d)
		d, res, err = rated.Call(ctx, tasHVDialled(alicePhone))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the rated account's call to Alice: %v %+v", err, res)
		}
		atAlice.take(t, d.CallID, "Alice's INVITE")
		res, err = rated.Send(ctx, d, sip.MethodRefer, "", nil, toCarol)
		if err != nil || res.StatusCode != 403 || res.Reason != core.ForwardingUnavailable {
			t.Fatalf("the rated account's REFER as caller: %v %s, want 403 %s", err, statusOf(res), core.ForwardingUnavailable)
		}
		if res, err := rated.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the rated account's BYE: %v %s", err, statusOf(res))
		}
	})

	atCarol.none(t, 1500*time.Millisecond, "the target was called for a refused REFER")
}
