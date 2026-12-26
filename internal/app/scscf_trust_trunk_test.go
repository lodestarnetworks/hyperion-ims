package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSCSCFTrustIPv6TrunkFailover: a call that fails on an IPv4 carrier
// goes on to a carrier on an IPv6 address, whose From and To carry the
// address in brackets; the node does not panic on it (SCSCF-04).
func TestSCSCFTrustIPv6TrunkFailover(t *testing.T) {
	v6, err := ua.Listen("[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	t.Cleanup(v6.Close)
	got := make(chan *sip.Message, 4)
	v6.SetHandler(func(m *sip.Message) {
		if m.Method == sip.MethodInvite {
			got <- m
			v6.Respond(m, 486, "Busy Here", "v6")
		}
	})
	hss := &fakeHSS{}
	hss.start(t)
	primary := newCarrier(t)
	primary.mu.Lock()
	primary.reject = 503
	primary.mu.Unlock()
	_, newUE := startIMS(t, hss, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "s6", Proto: "udp", Address: "[::1]:26062"})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "s6")
		c.Routing.Trunks = []config.Trunk{
			{ID: "a", Name: "V4", Enabled: true, Address: primary.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
			{ID: "b", Name: "V6", Enabled: true, Address: v6.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
		}
		c.Routing.Rules = []config.Rule{{ID: "outside", Name: "Outside", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"a", "b"}}}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	phone := newUE("001010000000001")
	if err := phone.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	_, res, _ := phone.Call(ctx, "tel:+442079460000")
	if primary.inviteCount() == 0 {
		t.Fatal("the IPv4 carrier was not tried first")
	}
	select {
	case inv := <-got:
		for _, h := range []string{sip.HdrFrom, sip.HdrTo} {
			a, err := sip.ParseAddr(inv.Get(h))
			if err != nil || a.URI.Host != "[::1]" {
				t.Fatalf("%s to the IPv6 carrier: %q (%v)", h, inv.Get(h), err)
			}
		}
		if !strings.Contains(inv.Get(sip.HdrFrom), alicePhone) {
			t.Fatalf("From to the IPv6 carrier lost the caller's number: %s", inv.Get(sip.HdrFrom))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the call did not fail over to the IPv6 carrier (%v)", res)
	}
}

// TestSCSCFTrustOffnetSIPURI: a number written as a SIP URI of another
// domain is barred and routed as the number, and a request routed by DNS
// does not go to a carrier (SCSCF-05).
func TestSCSCFTrustOffnetSIPURI(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier := newCarrier(t)
	at := carrier.tr.Local().String()
	_, newUE := startIMS(t, hss, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{
			{ID: "a", Name: "Carrier", Enabled: true, Address: at, Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
		}
		c.Routing.Rules = []config.Rule{
			{ID: "premium", Name: "Block premium", Priority: 10, Enabled: true, Match: config.Match{Direction: "originating", Prefixes: []string{"449"}}, Action: "reject", Code: 403, Reason: "Barred by operator"},
			{ID: "london", Name: "London", Priority: 20, Enabled: true, Match: config.Match{Direction: "originating", Prefixes: []string{"4420"}}, Action: "route", Trunks: []string{"a"}},
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := newUE("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"sip:+449012345678@" + at,     // a barred number
		"sip:+33123456789@" + at,      // a number no rule routes, to the carrier
		"sip:+33-1-23-45-67-89@" + at, // the same, written with separators
		"sip:someone@" + at,           // no number at all
	} {
		_, res, _ := alice.Call(ctx, target)
		if res == nil || res.StatusCode < 400 {
			t.Fatalf("%s: %v, want a refusal", target, res)
		}
		if n := carrier.inviteCount(); n != 0 {
			t.Fatalf("%s reached the carrier directly: %s", target, carrier.lastInvite().RequestURI)
		}
	}
	// A number the rules route goes the way they say.
	dlg, res, err := alice.Call(ctx, "sip:+442079460000@"+at)
	if err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("routed number: %v %v", res, err)
	}
	_, _ = alice.Hangup(ctx, dlg)
	inv := carrier.lastInvite()
	if inv == nil || !strings.HasPrefix(inv.RequestURI, "sip:442079460000@") {
		t.Fatalf("carrier got %v, want the number through the trunk", inv)
	}
}

// TestSCSCFTrustHandsetRoutingNumber: number portability data the handset
// writes (rn, npdi) does not choose the number a carrier dials: a barred
// number cannot be reached as the routing number of an allowed one
// (SCSCF-08).
func TestSCSCFTrustHandsetRoutingNumber(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier := newCarrier(t)
	_, newUE := startIMS(t, hss, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{
			{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164", NumberPortability: "replace"},
		}
		c.Routing.Rules = []config.Rule{
			{ID: "premium", Name: "Block premium", Priority: 10, Enabled: true, Match: config.Match{Direction: "originating", Prefixes: []string{"449"}}, Action: "reject", Code: 403},
			{ID: "out", Name: "Out", Priority: 20, Enabled: true, Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"a"}},
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := newUE("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	dlg, res, err := alice.Call(ctx, "tel:+442079460000;npdi;rn=+449012345678")
	if err == nil && dlg != nil {
		_, _ = alice.Hangup(ctx, dlg)
	}
	inv := carrier.lastInvite()
	if inv == nil {
		t.Fatalf("the call did not reach the carrier: %v %v", res, err)
	}
	if !strings.HasPrefix(inv.RequestURI, "sip:442079460000@") || strings.Contains(inv.RequestURI, "449012345678") {
		t.Fatalf("carrier dialled %s, want the number the handset dialled", inv.RequestURI)
	}
}
