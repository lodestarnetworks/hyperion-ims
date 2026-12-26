package app

import (
	"context"
	"net/netip"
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

// tasProofRefused counts the REFERs the TAS did not carry out as a Home
// Voice account's transfer for want of the accounts function's proof that
// the account's own phone sent them.
func tasProofRefused(a *App) float64 {
	return promCounter(a, "ims_sessions_total", `function="tas"`, `leg="transfer"`, `result="account_unproven"`)
}

// tasProofOffered counts the new calls (INVITEs without a To tag) a
// carrier has been offered.
func tasProofOffered(c *tasOwnCarrier) int {
	c.got.mu.Lock()
	defer c.got.mu.Unlock()
	n := 0
	for _, m := range c.got.msgs {
		if m.Method == sip.MethodInvite && m.ToTag() == "" {
			n++
		}
	}
	return n
}

// tasProofOffer is the INVITE that offered a carrier a call, as it got it
// (left with the requests it keeps).
func tasProofOffer(t *testing.T, c *tasOwnCarrier, callID string) *sip.Message {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.got.mu.Lock()
		for _, m := range c.got.msgs {
			if m.Method == sip.MethodInvite && m.ToTag() == "" && m.CallID() == callID {
				c.got.mu.Unlock()
				return m
			}
		}
		c.got.mu.Unlock()
	}
	t.Fatalf("the carrier was not offered the call %s", callID)
	return nil
}

// tasProofHop is the address of a route set's first entry, where a
// request along it goes first.
func tasProofHop(t *testing.T, route string) netip.AddrPort {
	t.Helper()
	a, err := sip.ParseAddr(route)
	if err != nil {
		t.Fatal(err)
	}
	ip, ok := a.URI.IP()
	if !ok {
		t.Fatalf("no address in the route %q", route)
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(a.URI.PortOrDefault()))
}

// tasProofContact is the URI of a message's Contact.
func tasProofContact(t *testing.T, m *sip.Message) string {
	t.Helper()
	c, err := sip.ParseAddr(m.Get(sip.HdrContact))
	if err != nil {
		t.Fatalf("Contact %q: %v", m.Get(sip.HdrContact), err)
	}
	return c.URI.String()
}

// TestTASReferProof (R10-TAS-REFER-PROOF): the TAS carries out a REFER as
// the transfer of a Home Voice account its call serves (a new call in the
// account's name) only on the accounts function's word that the
// account's own phone sent it. The From tag is the sender's to write: a
// handset that called an account, sending a REFER with the dialog's tags
// swapped, and a carrier an account called, sending one with the
// account's tag as its From tag, are refused (403, counted) and nothing
// is called. The handset's is refused at its own entry, where its
// P-CSCF's proof names it, not the account (V12A-2: proof_other_identity;
// before, as account_unproven at the account's entry, which got it
// without the proof). So is a REFER from the core with a proof for another
// account, call, side or request, or the account assertion of the call's
// INVITE; the proof itself is enough. The proof goes no further than the
// TAS: with tas.transfer off, the REFER it relays on towards the far end
// carries none.
func TestTASReferProof(t *testing.T) {
	carrier := newTASOwnCarrier(t)
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: tasHVRealm}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", FromDomain: "out.carrier.example", PAI: true, InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{tasHVTransferor, tasHVTransferee, tasHVTarget} {
		if err := a.A.Users.Put(accounts.User{Username: n, HA1: accounts.HA1(n, tasHVRealm, deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	// The account the calls below serve, another account, and a target.
	account, _ := tasHVPhone(ctx, t, tasHVTransferor)
	other, _ := tasHVPhone(ctx, t, tasHVTransferee)
	target, _ := tasHVPhone(ctx, t, tasHVTarget)
	carol, _ := newUE("001010000000003")
	atAccount, atOther, atTarget := tasHVAnswer(account), tasHVAnswer(other), tasHVAnswer(target)
	fromAccount := tasHVWatch(account)

	// nothingCalled checks that no call was set up for a refused REFER:
	// none offered to the carrier beyond those before (offered), none to
	// the phones.
	nothingCalled := func(t *testing.T, offered int) {
		t.Helper()
		time.Sleep(1500 * time.Millisecond)
		if n := tasProofOffered(carrier); n != offered {
			t.Fatalf("the carrier was offered %d new calls for a refused REFER", n-offered)
		}
		atTarget.none(t, 0, "the target was called for a refused REFER")
		atOther.none(t, 0, "another account was called for a refused REFER")
		atAccount.none(t, 0, "the account was called for a refused REFER")
	}

	t.Run("a handset's REFER with the tags swapped", func(t *testing.T) {
		d, res, err := carol.Call(ctx, "tel:+"+tasHVTransferor)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the handset's call to the account: %v %+v", err, res)
		}
		atAccount.take(t, d.CallID, "the account's INVITE")
		offered, refused, other := tasProofOffered(carrier), tasProofRefused(a), proofOtherIdentity(a)
		// The REFER as the account's phone would send it in the call: From
		// the account, with its tag, To the handset.
		swapped := &ua.Dialog{CallID: d.CallID, Local: d.Remote, Remote: d.Local, LocalTag: d.RemoteTag, RemoteTag: d.LocalTag,
			Target: d.Target, RouteSet: d.RouteSet, CSeq: 50, Ended: make(chan struct{})}
		res, err = carol.Send(ctx, swapped, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+442079460002>"})
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("the handset's REFER in the account's name: %v %s, want 403", err, statusOf(res))
		}
		nothingCalled(t, offered)
		if n := proofOtherIdentity(a) - other; n != 1 {
			t.Errorf("%v refusals counted as proof_other_identity, want 1", n)
		}
		if n := tasProofRefused(a) - refused; n != 0 {
			t.Errorf("%v refusals counted as account_unproven, want 0: the REFER got past the handset's own entry", n)
		}
		fromAccount.notes.none(t, 0, "the account's phone was told of a transfer it did not ask for")
		if res, err := carol.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by the handset's BYE: %v %s", err, statusOf(res))
		}
		fromAccount.byes.take(t, d.CallID, "the handset's BYE at the account's phone")
	})

	t.Run("a carrier's REFER with the account's tag", func(t *testing.T) {
		d, res, err := account.Call(ctx, tasHVDialled("442079460003"))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the account's call off the network: %v %+v", err, res)
		}
		inv := tasProofOffer(t, carrier, d.CallID)
		offered, refused := tasProofOffered(carrier), tasProofRefused(a)
		// The carrier's REFER in the call, along the route set its INVITE
		// gave, From the account with its tag as the INVITE has it.
		rr := inv.Values(sip.HdrRecordRoute)
		if len(rr) == 0 {
			t.Fatal("the carrier's INVITE has no Record-Route")
		}
		m := proxy.NewRequest(sip.MethodRefer, tasProofContact(t, inv), inv.Get(sip.HdrFrom), inv.Get(sip.HdrTo)+";tag=carrier", inv.CallID(), 1)
		for _, r := range rr {
			m.Add(sip.HdrRoute, r)
		}
		m.Add(sip.HdrReferTo, "<sip:+442079460004@carrier.example;user=phone>")
		m.Add(sip.HdrContact, "<sip:carrier@"+carrier.tr.Local().String()+">")
		res, err = carrier.tr.Do(ctx, m, tasProofHop(t, rr[0]), nil)
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("the carrier's REFER in the account's name: %v %s, want 403", err, statusOf(res))
		}
		nothingCalled(t, offered)
		if n := tasProofRefused(a) - refused; n != 1 {
			t.Errorf("%v refusals counted, want 1", n)
		}
		if res, err := account.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by the account's BYE: %v %s", err, statusOf(res))
		}
		carrier.got.takeMethod(t, d.CallID, sip.MethodBye, "the account's BYE at the carrier")
	})

	// Last, as they change the rig's IMS core: a REFER from the core, as
	// the TAS's entry for the account's side of a call gets it.
	t.Run("proofs that do not fit", func(t *testing.T) {
		coreWithOtherNode(a)
		_, atPeer := dialogPeer(t, otherCoreNode, "core2")
		sender := trustSender(t)
		d, res, err := account.Call(ctx, tasHVDialled(tasHVTransferee))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the call between the accounts: %v %+v", err, res)
		}
		atOther.take(t, d.CallID, "the other account's INVITE")
		// The account's REFER as it reaches the TAS's entry for the
		// account's side of the call, from the core, with an account
		// header (proof).
		cseq := 90
		referWith := func(proof func(m *sip.Message) string) *sip.Message {
			cseq++
			m := proxy.NewRequest(sip.MethodRefer, "sip:other@192.0.2.7:5060", "<"+tasHVDialled(tasHVTransferor)+">;tag="+d.LocalTag,
				"<"+tasHVDialled(tasHVTransferee)+">;tag="+d.RemoteTag, d.CallID, cseq)
			m.Add(sip.HdrRoute, "<sip:"+tasAddr.String()+";lr;tas=o>")
			m.Add(sip.HdrRoute, "<sip:"+otherCoreNode+";lr>")
			m.Add(sip.HdrReferTo, "<"+tasHVDialled(tasHVTarget)+">")
			m.Add(sip.HdrContact, "<sip:account@"+sender.Local().String()+">")
			if v := proof(m); v != "" {
				m.Add(core.HdrAccount, v)
			}
			return m
		}
		// like is the REFER with something changed, for a proof made for it.
		like := func(m *sip.Message, change func(*sip.Message)) *sip.Message {
			x := m.Clone()
			change(x)
			return x
		}
		offered, refused := tasProofOffered(carrier), tasProofRefused(a)
		for _, tc := range []struct {
			what  string
			proof func(m *sip.Message) string
		}{
			{"for another account", func(m *sip.Message) string { return a.Env.SignTransfer(tasHVTransferee, m) }},
			{"for another call", func(m *sip.Message) string {
				return a.Env.SignTransfer(tasHVTransferor, like(m, func(x *sip.Message) { x.Set(sip.HdrCallID, "another-"+d.CallID) }))
			}},
			{"for the other side", func(m *sip.Message) string {
				return a.Env.SignTransfer(tasHVTransferor, like(m, func(x *sip.Message) {
					x.Set(sip.HdrFrom, "<"+tasHVDialled(tasHVTransferee)+">;tag="+d.RemoteTag)
				}))
			}},
			{"for another request", func(m *sip.Message) string {
				return a.Env.SignTransfer(tasHVTransferor, like(m, func(x *sip.Message) { x.Method = sip.MethodBye }))
			}},
			{"the call's account assertion", func(*sip.Message) string { return a.Env.SignAccount(tasHVTransferor, d.CallID) }},
			{"none", func(*sip.Message) string { return "" }},
		} {
			res, err := sender.Do(ctx, referWith(tc.proof), tasAddr, nil)
			if err != nil || res.StatusCode != 403 {
				t.Errorf("a proof %s: %v %s, want 403", tc.what, err, statusOf(res))
			}
		}
		nothingCalled(t, offered)
		if n := tasProofRefused(a) - refused; n != 6 {
			t.Errorf("%v refusals counted, want 6", n)
		}
		if nextRequest(atPeer, sip.MethodRefer, 200*time.Millisecond) != nil {
			t.Fatal("a REFER the TAS refused was relayed")
		}
		// The account's own proof is enough, whoever brings it.
		res, err = sender.Do(ctx, referWith(func(m *sip.Message) string { return a.Env.SignTransfer(tasHVTransferor, m) }), tasAddr, nil)
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("the account's proof: %v %s, want 202", err, statusOf(res))
		}
		inv := atTarget.take(t, "", "the target's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, tasHVTransferor) {
			t.Fatalf("P-Asserted-Identity at the target %q, want the account's", pai)
		}
		if got := tasHVResult(t, fromAccount.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at the account: %q", got)
		}
		fromAccount.byes.take(t, d.CallID, "BYE releasing the account")
		td := target.Dialog(inv.CallID())
		if td == nil {
			t.Fatal("the target has no dialog")
		}
		if res, err := target.Hangup(ctx, td); err != nil || res.StatusCode != 200 {
			t.Fatalf("the target's BYE: %v %s", err, statusOf(res))
		}
	})

	t.Run("not beyond the TAS", func(t *testing.T) {
		coreWithOtherNode(a)
		_, atPeer := dialogPeer(t, otherCoreNode, "core2")
		sender := trustSender(t)
		d, res, err := account.Call(ctx, tasHVDialled(tasHVTransferee))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the call between the accounts: %v %+v", err, res)
		}
		atOther.take(t, d.CallID, "the other account's INVITE")
		live := a.Env.Cfg()
		off := live.Clone()
		off.TAS.Transfer = "off"
		a.Env.SetConfig(off)
		defer a.Env.SetConfig(live)
		// With tas.transfer off the TAS relays the account's REFER, proof
		// and all, towards the far end: the proof stays behind.
		m := proxy.NewRequest(sip.MethodRefer, "sip:other@192.0.2.7:5060", "<"+tasHVDialled(tasHVTransferor)+">;tag="+d.LocalTag,
			"<"+tasHVDialled(tasHVTransferee)+">;tag="+d.RemoteTag, d.CallID, 95)
		m.Add(sip.HdrRoute, "<sip:"+tasAddr.String()+";lr;tas=o>")
		m.Add(sip.HdrRoute, "<sip:"+otherCoreNode+";lr>")
		m.Add(sip.HdrReferTo, "<"+tasHVDialled(tasHVTarget)+">")
		m.Add(sip.HdrContact, "<sip:account@"+sender.Local().String()+">")
		m.Add(core.HdrAccount, a.Env.SignTransfer(tasHVTransferor, m))
		res, err = sender.Do(ctx, m, tasAddr, nil)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the account's REFER with tas.transfer off: %v %s, want it relayed (200 from the next hop)", err, statusOf(res))
		}
		relayed := nextRequest(atPeer, sip.MethodRefer, 2*time.Second)
		if relayed == nil {
			t.Fatal("the REFER was not relayed")
		}
		if v := relayed.Get(core.HdrAccount); v != "" {
			t.Fatalf("the relayed REFER carries %s: %q", core.HdrAccount, v)
		}
		if relayed.Get(sip.HdrReferTo) == "" {
			t.Fatal("the relayed REFER has no Refer-To")
		}
		atTarget.none(t, time.Second, "the target was called with tas.transfer off")
		if res, err := account.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the account's BYE: %v %s", err, statusOf(res))
		}
	})
}
