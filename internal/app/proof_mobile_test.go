package app

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// proofSubscriberRefused counts the REFERs the TAS did not carry out as an
// IMS subscriber's transfer for want of a P-CSCF's proof that the
// subscriber's own handset sent them.
func proofSubscriberRefused(a *App) float64 {
	return promCounter(a, "ims_sessions_total", `function="tas"`, `leg="transfer"`, `result="subscriber_unproven"`)
}

// proofSubscriberAllowed counts the REFERs the TAS carried out as a
// subscriber's transfer without that proof, under tas.transfer_proof:
// accounts.
func proofSubscriberAllowed(a *App) float64 {
	return promCounter(a, "ims_sessions_total", `function="tas"`, `leg="transfer"`, `result="subscriber_unproven_allowed"`)
}

// proofOtherIdentity counts the REFERs the TAS refused as sent by another
// device than the party their tags give: a P-CSCF's or the accounts
// function's proof names the served user of an entry where the tags give
// the other party, or another identity than the served subscriber.
func proofOtherIdentity(a *App) float64 {
	return promCounter(a, "ims_sessions_total", `function="tas"`, `leg="transfer"`, `result="proof_other_identity"`)
}

// proofBusy reports whether the TAS counts the parties of a call busy:
// the calls in progress ShareBusy gives (cluster replication, which the
// rig does not run), by Call-ID.
func proofBusy(a *App, callID string) bool {
	for id := range a.T.ShareBusy(nil) {
		if strings.HasPrefix(id, callID+"|") {
			return true
		}
	}
	return false
}

// proofCarrierMoved reports whether a carrier got a re-INVITE in a call.
func proofCarrierMoved(c *tasOwnCarrier, callID string) bool {
	c.got.mu.Lock()
	defer c.got.mu.Unlock()
	for _, m := range c.got.msgs {
		if m.Method == sip.MethodInvite && m.ToTag() != "" && m.CallID() == callID {
			return true
		}
	}
	return false
}

// TestProofMobileTransfer (R11-PROOF-MOBILE, R11-SCSCF-STRIP-INDIALOG): the
// TAS carries out a REFER as an IMS subscriber's transfer (a new call in
// the subscriber's name) only on a P-CSCF's word that the subscriber's
// own handset sent it, as it does for a Home Voice account on the
// accounts function's. A handset's own blind and attended transfers work,
// as caller and as callee. The From tag is the sender's to write: the
// other party of a call, sending a REFER with the tags swapped, and a
// carrier the subscriber called, sending one with the subscriber's tag,
// are refused (403), nothing is called, and nobody is moved or released;
// a proof the carrier puts in its REFER never reaches the TAS
// (TestInDialogAccountHeader has the S-CSCF's part in that). The
// carrier's is counted as subscriber_unproven; the other party's handset
// brings its own P-CSCF's proof, which names it, not the subscriber, and
// is refused at its own entry, counted as proof_other_identity (V12A-2).
// With tas.transfer_proof: accounts (a cluster whose other P-CSCFs give
// no proof yet) the TAS carries out a REFER without any proof on its
// From tag as before, counted, the carrier's included; the handset's in
// another party's name is refused all the same (V12A-2: before, it was
// carried out); TestProofAccountOwnFlow has the accounts still needing
// their proof then. The proof goes no further than the TAS: with
// tas.transfer off, the REFER it relays to the far end carries none.
func TestProofMobileTransfer(t *testing.T) {
	a, newUE, carrier := tasOwnRig(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	atAlice, atBob, atCarol := tasHVAnswer(alice), tasHVAnswer(bob), tasHVAnswer(carol)
	fromAlice, fromBob, fromCarol := tasHVWatch(alice), tasHVWatch(bob), tasHVWatch(carol)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	toCarol := sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + ">"}

	// call is a call from Alice to Bob, answered, with Bob's side of it.
	call := func(t *testing.T) (*ua.Dialog, *ua.Dialog) {
		t.Helper()
		d, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's call to Bob: %v %+v", err, res)
		}
		atBob.take(t, d.CallID, "Bob's INVITE")
		bd := bob.Dialog(d.CallID)
		if bd == nil {
			t.Fatal("Bob has no dialog")
		}
		return d, bd
	}
	// targetCall is the call to Carol a transfer made, shown as number's.
	targetCall := func(t *testing.T, number string) *ua.Dialog {
		t.Helper()
		inv := atCarol.take(t, "", "Carol's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, number) {
			t.Fatalf("P-Asserted-Identity at Carol %q, want %s's", pai, number)
		}
		if v := inv.Get(core.HdrAccount); v != "" {
			t.Fatalf("%s reached Carol: %q", core.HdrAccount, v)
		}
		cd := carol.Dialog(inv.CallID())
		if cd == nil {
			t.Fatal("Carol has no dialog")
		}
		return cd
	}
	// refusedAs checks a REFER refused: 403, counted once by counter
	// (count before), nothing called, and nobody moved, told or released.
	refusedAs := func(t *testing.T, counter func(*App) float64, res *sip.Message, err error, count float64, offered int) {
		t.Helper()
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("REFER: %v %s, want 403", err, statusOf(res))
		}
		if n := counter(a) - count; n != 1 {
			t.Errorf("%v refusals counted, want 1", n)
		}
		time.Sleep(1500 * time.Millisecond)
		if n := tasProofOffered(carrier); n != offered {
			t.Fatalf("the carrier was offered %d new calls for a refused REFER", n-offered)
		}
		atCarol.none(t, 0, "Carol was called for a refused REFER")
		atAlice.none(t, 0, "Alice was called for a refused REFER")
		fromAlice.notes.none(t, 0, "Alice was told of a transfer she did not ask for")
		fromAlice.reinvites.none(t, 0, "Alice was moved")
		fromAlice.byes.none(t, 0, "Alice was released")
		fromBob.notes.none(t, 0, "Bob was told of a transfer")
		fromBob.reinvites.none(t, 0, "Bob was moved")
		fromBob.byes.none(t, 0, "Bob was released")
	}
	// refused is refusedAs for want of the proof (subscriber_unproven).
	refused := func(t *testing.T, res *sip.Message, err error, count float64, offered int) {
		t.Helper()
		refusedAs(t, proofSubscriberRefused, res, err, count, offered)
	}
	// carrierRefer sends the carrier's REFER in a call Alice made to it,
	// along the route set the carrier's INVITE gave, From Alice with her
	// tag as the INVITE has it, with a proof for her or none.
	carrierRefer := func(t *testing.T, d *ua.Dialog, proof bool) (*sip.Message, error) {
		t.Helper()
		inv := tasProofOffer(t, carrier, d.CallID)
		rr := inv.Values(sip.HdrRecordRoute)
		if len(rr) == 0 {
			t.Fatal("the carrier's INVITE has no Record-Route")
		}
		m := proxy.NewRequest(sip.MethodRefer, tasProofContact(t, inv), inv.Get(sip.HdrFrom), inv.Get(sip.HdrTo)+";tag=carrier", inv.CallID(), 1)
		for _, r := range rr {
			m.Add(sip.HdrRoute, r)
		}
		m.Add(toCarol.Name, toCarol.Value)
		m.Add(sip.HdrContact, "<sip:carrier@"+carrier.tr.Local().String()+">")
		if proof {
			m.Add(core.HdrAccount, a.Env.SignTransfer("sip:+"+alicePhone+"@"+testDomain, m))
		}
		return carrier.tr.Do(ctx, m, tasProofHop(t, rr[0]), nil)
	}

	t.Run("the callee's blind transfer", func(t *testing.T) {
		d, bd := call(t)
		res, err := bob.Send(ctx, bd, sip.MethodRefer, "", nil, toCarol)
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("Bob's REFER: %v %s, want 202", err, statusOf(res))
		}
		if got := tasHVResult(t, fromBob.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at Bob: %q", got)
		}
		fromAlice.reinvites.take(t, d.CallID, "re-INVITE moving Alice")
		fromBob.byes.take(t, d.CallID, "BYE releasing Bob")
		cd := targetCall(t, bobPhone)
		// The call the TAS made to the target goes on after the transfer:
		// it is counted until it ends (V12A-1).
		if !proofBusy(a, cd.CallID) {
			t.Fatal("the call to the target is not counted busy after the transfer")
		}
		if res, err := carol.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Carol's BYE: %v %s", err, statusOf(res))
		}
		fromAlice.byes.take(t, d.CallID, "BYE to Alice after Carol hung up")
		for deadline := time.Now().Add(5 * time.Second); proofBusy(a, cd.CallID); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the call to the target is still counted busy after it ended")
			}
		}
	})

	t.Run("the other party's REFER with the tags swapped", func(t *testing.T) {
		d, bd := call(t)
		count, unproven, offered := proofOtherIdentity(a), proofSubscriberRefused(a), tasProofOffered(carrier)
		// The REFER as Alice's handset would send it in the call, From
		// Alice with her tag, To Bob, sent by Bob along his side of it:
		// his P-CSCF's proof names him.
		swapped := &ua.Dialog{CallID: bd.CallID, Local: bd.Remote, Remote: bd.Local, LocalTag: bd.RemoteTag, RemoteTag: bd.LocalTag,
			Target: bd.Target, RouteSet: bd.RouteSet, CSeq: 50, Ended: make(chan struct{})}
		res, err := bob.Send(ctx, swapped, sip.MethodRefer, "", nil, toCarol)
		refusedAs(t, proofOtherIdentity, res, err, count, offered)
		if n := proofSubscriberRefused(a) - unproven; n != 0 {
			t.Errorf("%v refusals for want of the proof counted, want 0: the REFER got past Bob's own entry", n)
		}
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by Alice's BYE: %v %s", err, statusOf(res))
		}
		fromBob.byes.take(t, d.CallID, "Alice's BYE at Bob")
	})

	t.Run("a carrier's REFER with the subscriber's tag", func(t *testing.T) {
		// On a call the subscriber made to the carrier, along the route
		// set the carrier's INVITE gave, From Alice with her tag as the
		// INVITE has it. A proof is never the carrier's to give: none
		// reaches the TAS from outside the core, not even a valid one
		// made for this REFER.
		for _, tc := range []struct {
			what   string
			number string
			proof  bool
		}{
			{"without a proof", "441632960901", false},
			{"with a proof for the subscriber", "441632960902", true},
		} {
			t.Run(tc.what, func(t *testing.T) {
				d, res, err := alice.Call(ctx, "tel:+"+tc.number)
				if err != nil || res.StatusCode != 200 {
					t.Fatalf("Alice's call off the network: %v %+v", err, res)
				}
				tasProofOffer(t, carrier, d.CallID)
				count, offered := proofSubscriberRefused(a), tasProofOffered(carrier)
				res, err = carrierRefer(t, d, tc.proof)
				refused(t, res, err, count, offered)
				if proofCarrierMoved(carrier, d.CallID) {
					t.Fatal("the carrier's call was moved")
				}
				if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
					t.Fatalf("the call goes on, and ends by Alice's BYE: %v %s", err, statusOf(res))
				}
				carrier.got.takeMethod(t, d.CallID, sip.MethodBye, "Alice's BYE at the carrier")
			})
		}
	})

	// After the refusals, as Bob and Carol stay in the call it leaves
	// them in (the test's handsets do not take the TAS's Contact as their
	// target, so their BYEs would not reach it).
	t.Run("the caller's attended transfer", func(t *testing.T) {
		d, _ := call(t)
		consult, res, err := alice.Call(ctx, "tel:+"+carolPhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("consultation call: %v %+v", err, res)
		}
		atCarol.take(t, consult.CallID, "Carol's INVITE for the consultation call")
		replaces := url.QueryEscape(consult.CallID + ";to-tag=" + consult.RemoteTag + ";from-tag=" + consult.LocalTag)
		res, err = alice.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + "?Replaces=" + replaces + ">"})
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("Alice's REFER with Replaces: %v %s, want 202", err, statusOf(res))
		}
		if got := tasHVResult(t, fromAlice.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at Alice: %q", got)
		}
		fromBob.reinvites.take(t, d.CallID, "re-INVITE moving Bob")
		fromCarol.reinvites.take(t, consult.CallID, "re-INVITE taking the consultation call over")
		fromAlice.byes.take(t, d.CallID, "BYE releasing Alice")
		fromAlice.byes.take(t, consult.CallID, "BYE releasing Alice's consultation call")
		atCarol.none(t, 0, "Carol was called again")
	})

	// Last, as they change the configuration.
	t.Run("transfer_proof accounts", func(t *testing.T) {
		live := a.Env.Cfg()
		opt := live.Clone()
		opt.TAS.TransferProof = config.TransferProofAccounts
		a.Env.SetConfig(opt)
		defer a.Env.SetConfig(live)

		// Bob's handset in Alice's name: its proof names Bob, refused
		// all the same (V12A-2).
		d, bd := call(t)
		count, offered := proofOtherIdentity(a), tasProofOffered(carrier)
		allowed := proofSubscriberAllowed(a)
		swapped := &ua.Dialog{CallID: bd.CallID, Local: bd.Remote, Remote: bd.Local, LocalTag: bd.RemoteTag, RemoteTag: bd.LocalTag,
			Target: bd.Target, RouteSet: bd.RouteSet, CSeq: 50, Ended: make(chan struct{})}
		res, err := bob.Send(ctx, swapped, sip.MethodRefer, "", nil, toCarol)
		refusedAs(t, proofOtherIdentity, res, err, count, offered)
		if n := proofSubscriberAllowed(a) - allowed; n != 0 {
			t.Errorf("%v transfers without a proof counted, want none", n)
		}
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by Alice's BYE: %v %s", err, statusOf(res))
		}
		fromBob.byes.take(t, d.CallID, "Alice's BYE at Bob")

		// A REFER without any proof, the carrier's with Alice's tag, is
		// carried out on its From tag, as before the proof.
		d, res, err = alice.Call(ctx, "tel:+441632960904")
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's call off the network: %v %+v", err, res)
		}
		tasProofOffer(t, carrier, d.CallID)
		allowed, unproven := proofSubscriberAllowed(a), proofSubscriberRefused(a)
		res, err = carrierRefer(t, d, false)
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("the carrier's REFER under transfer_proof accounts: %v %s, want 202", err, statusOf(res))
		}
		if n := proofSubscriberAllowed(a) - allowed; n != 1 {
			t.Errorf("%v transfers without a proof counted, want 1", n)
		}
		if n := proofSubscriberRefused(a) - unproven; n != 0 {
			t.Errorf("%v refusals counted, want none", n)
		}
		// Carried out as Alice's: she is told of it and released, the
		// carrier moved, and Carol called in her name.
		if got := tasHVResult(t, fromAlice.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at Alice: %q", got)
		}
		fromAlice.byes.take(t, d.CallID, "BYE releasing Alice")
		if !proofCarrierMoved(carrier, d.CallID) {
			t.Fatal("the carrier was not moved")
		}
		cd := targetCall(t, alicePhone)
		if res, err := carol.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Carol's BYE: %v %s", err, statusOf(res))
		}
		carrier.got.takeMethod(t, d.CallID, sip.MethodBye, "BYE to the carrier after Carol hung up")
	})

	t.Run("not beyond the TAS", func(t *testing.T) {
		live := a.Env.Cfg()
		off := live.Clone()
		off.TAS.Transfer = "off"
		a.Env.SetConfig(off)
		defer a.Env.SetConfig(live)
		d, res, err := alice.Call(ctx, "tel:+441632960903")
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's call off the network: %v %+v", err, res)
		}
		tasProofOffer(t, carrier, d.CallID)
		res, err = alice.Send(ctx, d, sip.MethodRefer, "", nil, toCarol)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's REFER with tas.transfer off: %v %s, want it relayed (200 from the carrier)", err, statusOf(res))
		}
		relayed := carrier.got.takeMethod(t, d.CallID, sip.MethodRefer, "the REFER relayed to the carrier")
		if v := relayed.Get(core.HdrAccount); v != "" {
			t.Fatalf("the REFER relayed to the carrier carries %s: %q", core.HdrAccount, v)
		}
		atCarol.none(t, time.Second, "Carol was called with tas.transfer off")
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's BYE: %v %s", err, statusOf(res))
		}
	})
}
