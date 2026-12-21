package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestNumbersWithPlus: the HSS spells numbers without the '+', as the
// VectorCore templates do (sip:447700900101@domain, tel:447700900101), yet
// handsets are told and shown every number with it, calls find them by
// either spelling, and call records keep the '+'.
func TestNumbersWithPlus(t *testing.T) {
	plainNumbers.Store(true)
	defer plainNumbers.Store(false)
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "trunk", Proto: "udp", Address: "127.0.0.1:26061"})
		cfg.SCSCF.Listeners = append(cfg.SCSCF.Listeners, "trunk")
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: "127.0.0.2:5060", Transport: "udp",
			InboundIPs: []string{"127.0.0.2/32"}}}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register: %v", err)
		}
	}
	// The handset learns its identities with the '+'.
	assoc := strings.Join(alice.Associated, ", ")
	if !strings.Contains(assoc, "<sip:+447700900101@"+testDomain+";user=phone>") || !strings.Contains(assoc, "<tel:+447700900101>") ||
		strings.Contains(assoc, ":447700900101") {
		t.Fatalf("P-Associated-URI: %s", assoc)
	}
	invites := make(chan *sip.Message, 4)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		invites <- inv
		return 200, pcmaSDP(bob.MediaPort)
	})
	got := func(what string) *sip.Message {
		select {
		case inv := <-invites:
			return inv
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Bob's phone did not ring", what)
		}
		return nil
	}
	// Alice calls Bob by number, with the '+' and in the HSS's own
	// spelling: both reach him, and he sees Alice's number with the '+'.
	for _, target := range []string{"tel:+447700900102", "sip:447700900102@" + testDomain, "sip:+447700900102@" + testDomain + ";user=phone"} {
		dlg, res, err := alice.Call(ctx, target)
		if err != nil {
			t.Fatalf("call to %s: %v %+v", target, err, res)
		}
		inv := got(target)
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, "sip:+447700900101@"+testDomain+";user=phone") {
			t.Fatalf("call to %s: Bob sees P-Asserted-Identity %q", target, pai)
		}
		if _, err := alice.Hangup(ctx, dlg); err != nil {
			t.Fatal(err)
		}
	}
	// A carrier's caller ID reaches Bob as a +number too.
	carrier, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	defer carrier.Close()
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:447700900102@127.0.0.1:26061"}
	in.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:441632960000@carrier.example>;tag=c1"},
		{Name: sip.HdrTo, Value: "<sip:447700900102@carrier.example>"}, {Name: sip.HdrCallID, Value: "plus-inbound@carrier"},
		{Name: sip.HdrCSeq, Value: "1 INVITE"}, {Name: sip.HdrContact, Value: "<sip:carrier@" + carrier.Local().String() + ">"}}
	in.SetBody("application/sdp", pcmaSDP(41500))
	if resp, err := carrier.Do(ctx, in, netip.MustParseAddrPort("127.0.0.1:26061"), nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("carrier call: %v %+v", err, resp)
	}
	if pai := got("carrier").Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, "tel:+441632960000") {
		t.Fatalf("carrier call: Bob sees P-Asserted-Identity %q", pai)
	}
	// Call records keep the '+'.
	found := false
	for _, c := range a.Env.Calls.Recent(50, "") {
		if c.Function == "pcscf" && c.Leg == "orig" {
			found = true
			if c.Caller != "sip:+447700900101@"+testDomain+";user=phone" {
				t.Fatalf("call record caller %q", c.Caller)
			}
		}
	}
	if !found {
		t.Fatal("no call records")
	}
}
