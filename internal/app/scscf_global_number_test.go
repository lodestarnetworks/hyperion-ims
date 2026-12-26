package app

import (
	"context"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSCSCFGlobalNumberOtherDomain: a subscriber's number written as a
// SIP URI of another domain is still the subscriber's number: the call
// goes to the home network, not out through a carrier that a rule for the
// number's prefix names (ROUTE-1).
func TestSCSCFGlobalNumberOtherDomain(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier := newCarrier(t)
	_, newUE := startIMS(t, hss, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(),
			Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "route", Trunks: []string{"a"}}}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	dlg, res, err := alice.Call(ctx, "sip:+"+bobPhone+"@example.org")
	if err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("call to the subscriber's number in another domain: %v %v (carrier got %d calls)", res, err, carrier.inviteCount())
	}
	if bob.Dialog(dlg.CallID) == nil {
		t.Fatal("the subscriber did not get the call")
	}
	if n := carrier.inviteCount(); n != 0 {
		t.Fatalf("the call went out to the carrier: %s", carrier.lastInvite().RequestURI)
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
	// Another network's number in the same form still goes the way the
	// rules say.
	dlg, res, err = alice.Call(ctx, "sip:+442079460000@example.org")
	if err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("call to another network's number: %v %v", res, err)
	}
	_, _ = alice.Hangup(ctx, dlg)
	if carrier.inviteCount() != 1 {
		t.Fatalf("the carrier got %d calls, want 1", carrier.inviteCount())
	}
}
