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
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// proofTrunkBorder is where the carrier of TestProofTrunkTransfer meets
// the network: an S-CSCF listener of its own, on a loopback address of
// its own that the media relay's external interface shares.
const proofTrunkBorder = "127.0.0.171:26061"

const (
	// proofTrunkCaller is the carrier's caller in the calls it delivers.
	proofTrunkCaller = "441632960931"
	// proofTrunkAccount is a Home Voice account.
	proofTrunkAccount = "441632960961"
)

// proofTrunkOffer is the INVITE that offered the carrier a new call to a
// number, as it got it (left with the requests it keeps).
func proofTrunkOffer(t *testing.T, c *tasOwnCarrier, number string) *sip.Message {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.got.mu.Lock()
		for _, m := range c.got.msgs {
			if m.Method == sip.MethodInvite && m.ToTag() == "" && strings.Contains(m.RequestURI, number) {
				c.got.mu.Unlock()
				return m
			}
		}
		c.got.mu.Unlock()
	}
	t.Fatalf("the carrier was not offered a call to %s", number)
	return nil
}

// proofTrunkMoved is the first re-INVITE the carrier got in a call.
func proofTrunkMoved(t *testing.T, c *tasOwnCarrier, callID string) *sip.Message {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.got.mu.Lock()
		for _, m := range c.got.msgs {
			if m.Method == sip.MethodInvite && m.ToTag() != "" && m.CallID() == callID {
				c.got.mu.Unlock()
				return m
			}
		}
		c.got.mu.Unlock()
	}
	t.Fatalf("the carrier's call %s was not moved", callID)
	return nil
}

// TestProofTrunkTransfer (R11B-TRUNK-TEST): transfers in calls through a
// carrier trunk set up as the live one is (its own S-CSCF listener, media
// anchored at the external interface, Home Voice media on the built-in
// relay), with the transfer proofs of R11-PROOF-MOBILE and
// R10-TAS-REFER-PROOF. The handset's and the Home Voice phone's own blind
// transfers are accepted (202) and carried out, whichever side of the
// call the carrier is on: a call the carrier delivered to a handset and
// to an account, and a handset's and an account's call out through the
// carrier. The transferor is told the outcome and released, the
// transferee moved, and the target called in the transferor's name. No
// account header (a proof, or the account assertion the TAS signs the
// call to the target with) reaches the carrier, nor a handset.
func TestProofTrunkTransfer(t *testing.T) {
	carrier := newTASOwnCarrier(t)
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "proof-carrier", Proto: "udp", Address: proofTrunkBorder},
			config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.SCSCF.Listeners = append(cfg.SCSCF.Listeners, "proof-carrier")
		cfg.SCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 47000, 47999
		cfg.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: "127.0.0.171"}}
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: tasHVRealm, BlockRatedForwarding: true,
			Media: "builtin", MediaInterface: "external", SRTP: "off"}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Listener: "proof-carrier",
			Transport: "udp", DialFormat: "e164", CLIFormat: "e164", PAI: true, AnchorMedia: true, InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	if err := a.A.Users.Put(accounts.User{Username: proofTrunkAccount, HA1: accounts.HA1(proofTrunkAccount, tasHVRealm, deskPass),
		Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	// The carrier's calls in: from its own address, to the border.
	caller, err := ua.New(carrier.tr, ua.Config{IMSI: proofTrunkCaller, Domain: "carrier.example", Password: "fixture-password",
		PCSCF: netip.MustParseAddrPort(proofTrunkBorder)})
	if err != nil {
		t.Fatal(err)
	}
	callerRTP := udpOn(t, "127.0.0.2")
	caller.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
	caller.MediaPort = portOf(callerRTP)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	desk, _ := tasHVPhone(ctx, t, proofTrunkAccount)
	atBob, atCarol, atDesk := tasHVAnswer(bob), tasHVAnswer(carol), tasHVAnswer(desk)
	fromCaller, fromAlice, fromBob, fromDesk := tasHVWatch(caller), tasHVWatch(alice), tasHVWatch(bob), tasHVWatch(desk)

	// anchored checks that the carrier is given the relay's external
	// interface for a call's media, and a route set naming the trunk
	// (param: ingress on a call the carrier made, trunk on one it was
	// offered).
	anchored := func(t *testing.T, m *sip.Message, param string) {
		t.Helper()
		if at := sdpTarget(t, m.Body); at.Addr().String() != "127.0.0.171" {
			t.Fatalf("the carrier's media goes to %v, not the relay's external interface", at)
		}
		if rr := strings.Join(m.Values(sip.HdrRecordRoute), ","); !strings.Contains(rr, ";"+param+"=carrier") {
			t.Fatalf("the carrier's route set %q does not name the trunk (%s)", rr, param)
		}
	}
	// noAccount checks that no account header is in a request.
	noAccount := func(t *testing.T, m *sip.Message, what string) {
		t.Helper()
		if v := m.Get(core.HdrAccount); v != "" {
			t.Fatalf("%s carries %s: %q", what, core.HdrAccount, v)
		}
	}
	// accepted checks a transfer accepted and carried out as far as the
	// transferor sees it: 202, told 200 OK, released.
	accepted := func(t *testing.T, res *sip.Message, err error, seen tasHVSeen, callID string) {
		t.Helper()
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("REFER: %v %s, want 202", err, statusOf(res))
		}
		if got := tasHVResult(t, seen.notes, callID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at the transferor: %q", got)
		}
		seen.byes.take(t, callID, "BYE releasing the transferor")
	}
	// offered checks the carrier's offer of the call to a transfer's
	// target: in the transferor's name, without an account header.
	offered := func(t *testing.T, number, transferor string) {
		t.Helper()
		inv := proofTrunkOffer(t, carrier, number)
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, transferor) {
			t.Fatalf("P-Asserted-Identity at the carrier %q, want the transferor's %s", pai, transferor)
		}
		noAccount(t, inv, "the call to the target")
	}

	t.Run("a handset called by the carrier", func(t *testing.T) {
		d, res, err := caller.Call(ctx, "sip:"+bobPhone+"@"+proofTrunkBorder)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the carrier's call to Bob: %v %+v", err, res)
		}
		anchored(t, res, "ingress")
		atBob.take(t, d.CallID, "Bob's INVITE")
		bd := bob.Dialog(d.CallID)
		if bd == nil {
			t.Fatal("Bob has no dialog")
		}
		res, err = bob.Send(ctx, bd, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + ">"})
		accepted(t, res, err, fromBob, d.CallID)
		noAccount(t, fromCaller.reinvites.take(t, d.CallID, "re-INVITE moving the carrier's caller"), "the re-INVITE to the carrier")
		inv := atCarol.take(t, "", "Carol's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, bobPhone) {
			t.Fatalf("P-Asserted-Identity at Carol %q, want Bob's", pai)
		}
		noAccount(t, inv, "Carol's INVITE")
		cd := carol.Dialog(inv.CallID())
		if cd == nil {
			t.Fatal("Carol has no dialog")
		}
		if res, err := carol.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Carol's BYE: %v %s", err, statusOf(res))
		}
		fromCaller.byes.take(t, d.CallID, "BYE to the carrier's caller after Carol hung up")
	})

	t.Run("a handset calling out through the carrier", func(t *testing.T) {
		d, res, err := alice.Call(ctx, "tel:+441632960941")
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's call out: %v %+v", err, res)
		}
		anchored(t, proofTrunkOffer(t, carrier, "441632960941"), "trunk")
		res, err = alice.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+441632960942>"})
		accepted(t, res, err, fromAlice, d.CallID)
		offered(t, "441632960942", alicePhone)
		noAccount(t, proofTrunkMoved(t, carrier, d.CallID), "the re-INVITE to the carrier")
	})

	t.Run("a Home Voice phone calling out through the carrier", func(t *testing.T) {
		d, res, err := desk.Call(ctx, tasHVDialled("441632960951"))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the account's call out: %v %+v", err, res)
		}
		anchored(t, proofTrunkOffer(t, carrier, "441632960951"), "trunk")
		res, err = desk.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + tasHVDialled("441632960952") + ">"})
		accepted(t, res, err, fromDesk, d.CallID)
		offered(t, "441632960952", proofTrunkAccount)
		noAccount(t, proofTrunkMoved(t, carrier, d.CallID), "the re-INVITE to the carrier")
	})

	t.Run("a Home Voice account called by the carrier", func(t *testing.T) {
		d, res, err := caller.Call(ctx, "sip:"+proofTrunkAccount+"@"+proofTrunkBorder)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the carrier's call to the account: %v %+v", err, res)
		}
		anchored(t, res, "ingress")
		atDesk.take(t, d.CallID, "the account's INVITE")
		dd := desk.Dialog(d.CallID)
		if dd == nil {
			t.Fatal("the account's phone has no dialog")
		}
		res, err = desk.Send(ctx, dd, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + tasHVDialled("441632960962") + ">"})
		accepted(t, res, err, fromDesk, d.CallID)
		offered(t, "441632960962", proofTrunkAccount)
		noAccount(t, fromCaller.reinvites.take(t, d.CallID, "re-INVITE moving the carrier's caller"), "the re-INVITE to the carrier")
	})
}
