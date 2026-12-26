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

// scscfTrustNet runs the IMS with one carrier trunk ("a", the carrier at
// 127.0.0.2) taking every originating call, and alice and bob registered.
func scscfTrustNet(t *testing.T, tweak func(c *config.Config)) (*App, *fakeCarrier, *ua.UA, *ua.UA) {
	t.Helper()
	hss := &fakeHSS{}
	hss.start(t)
	carrier := newCarrier(t)
	a, newUE := startIMS(t, hss, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "First", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}}}
		c.Routing.Rules = []config.Rule{{ID: "outside", Name: "Outside", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"a"}}}
		if tweak != nil {
			tweak(c)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	return a, carrier, alice, bob
}

// scscfTrustListen opens a SIP socket on another loopback address, a host
// outside the IMS core.
func scscfTrustListen(t *testing.T, addr string) *ua.Transport {
	t.Helper()
	tr, err := ua.Listen(addr + ":0")
	if err != nil {
		t.Skipf("cannot bind %s: %v", addr, err)
	}
	t.Cleanup(tr.Close)
	return tr
}

// scscfTrustOrigInvite is an INVITE dressed as alice's originating
// request: the S-CSCF's Service-Route marker and her number asserted.
func scscfTrustOrigInvite(from *ua.Transport, ruri, callID string) *sip.Message {
	inv := &sip.Message{Method: sip.MethodInvite, RequestURI: ruri}
	inv.Headers = []sip.Header{
		{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrRoute, Value: "<sip:orig@scscf." + testDomain + ":26060;lr>"},
		{Name: sip.HdrFrom, Value: "<sip:attacker@evil.example>;tag=atk1"},
		{Name: sip.HdrTo, Value: "<" + ruri + ">"},
		{Name: sip.HdrCallID, Value: callID},
		{Name: sip.HdrCSeq, Value: "1 INVITE"},
		{Name: sip.HdrContact, Value: "<sip:attacker@" + from.Local().String() + ">"},
		{Name: sip.HdrPAssertedIdentity, Value: "<tel:+" + alicePhone + ">"},
		{Name: sip.HdrPServedUser, Value: "<tel:+" + alicePhone + ">;sescase=orig;regstate=reg"},
	}
	inv.SetBody("application/sdp", pcmaSDP(42000))
	return inv
}

// TestSCSCFTrustOrigFromOutside: a host outside the core that sends the
// S-CSCF a request carrying the Service-Route marker and a registered
// subscriber's identity is refused; nothing leaves on the trunk in her
// name (SCSCF-01).
func TestSCSCFTrustOrigFromOutside(t *testing.T) {
	_, carrier, _, _ := scscfTrustNet(t, nil)
	atk := scscfTrustListen(t, "127.0.0.3")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := atk.Do(ctx, scscfTrustOrigInvite(atk, "tel:+442079460000", "forged-orig-1@test"), netip.MustParseAddrPort("127.0.0.1:26060"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 403 {
		t.Fatalf("forged originating request answered %d %s, want 403", res.StatusCode, res.Reason)
	}
	if n := carrier.inviteCount(); n != 0 {
		t.Fatalf("the forged request left on the trunk (%d INVITEs): %s", n, carrier.lastInvite().Get(sip.HdrFrom))
	}
}

// TestSCSCFTrustOrigThroughICSCF: the I-CSCF takes requests from outside
// the core, so it drops their route beyond itself and what they assert
// before the S-CSCF sees them: a call routed to bob through it is a
// terminating call from the outsider, not alice's originating call.
func TestSCSCFTrustOrigThroughICSCF(t *testing.T) {
	_, carrier, _, bob := scscfTrustNet(t, nil)
	got := make(chan *sip.Message, 2)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { got <- inv; return 486, nil })
	atk := scscfTrustListen(t, "127.0.0.3")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	inv := scscfTrustOrigInvite(atk, "tel:+"+bobPhone, "forged-orig-2@test")
	inv.Prepend(sip.HdrRoute, "<sip:127.0.0.1:24060;lr>")
	res, err := atk.Do(ctx, inv, netip.MustParseAddrPort("127.0.0.1:24060"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode < 400 {
		t.Fatalf("call answered %d %s", res.StatusCode, res.Reason)
	}
	if n := carrier.inviteCount(); n != 0 {
		t.Fatalf("the forged request left on the trunk (%d INVITEs)", n)
	}
	select {
	case m := <-got:
		for _, h := range []string{sip.HdrPAssertedIdentity, sip.HdrPServedUser} {
			if strings.Contains(m.Get(h), alicePhone) {
				t.Fatalf("bob was called as alice (%s: %s)", h, m.Get(h))
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("bob was not called (%d %s)", res.StatusCode, res.Reason)
	}
}

// TestSCSCFTrustOrigFromTrunk: a carrier's request stays a terminating
// one whatever route it carries: with the Service-Route marker and alice's
// identity it is not routed out again as her call.
func TestSCSCFTrustOrigFromTrunk(t *testing.T) {
	_, carrier, _, _ := scscfTrustNet(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	inv := scscfTrustOrigInvite(carrier.tr, "tel:+442079460000", "forged-orig-3@test")
	res, err := carrier.tr.Do(ctx, inv, netip.MustParseAddrPort("127.0.0.1:26060"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode < 400 {
		t.Fatalf("carrier's call answered %d %s", res.StatusCode, res.Reason)
	}
	if n := carrier.inviteCount(); n != 0 {
		t.Fatalf("the carrier's request was routed out as alice's call (%d INVITEs): From %s", n, carrier.lastInvite().Get(sip.HdrFrom))
	}
}

// TestSCSCFTrustOrigFromTrustedEdge: a P-CSCF on another host of a split
// installation is core once listed in sip_guard.trusted, and its
// subscribers' calls originate as before.
func TestSCSCFTrustOrigFromTrustedEdge(t *testing.T) {
	_, carrier, _, _ := scscfTrustNet(t, func(c *config.Config) { c.SIPGuard.Trusted = append(c.SIPGuard.Trusted, "127.0.0.3/32") })
	carrier.mu.Lock()
	carrier.reject = 486
	carrier.mu.Unlock()
	edge := scscfTrustListen(t, "127.0.0.3")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	inv := scscfTrustOrigInvite(edge, "tel:+442079460000", "edge-orig-1@test")
	inv.Del(sip.HdrPServedUser)
	inv.Set(sip.HdrFrom, "<tel:+"+alicePhone+">;tag=edge1")
	res, err := edge.Do(ctx, inv, netip.MustParseAddrPort("127.0.0.1:26060"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if carrier.inviteCount() == 0 {
		t.Fatalf("the trusted edge's call did not reach the trunk: %d %s", res.StatusCode, res.Reason)
	}
	if from := carrier.lastInvite().Get(sip.HdrFrom); !strings.Contains(from, alicePhone) {
		t.Fatalf("the call left without alice's number: From %s", from)
	}
}
