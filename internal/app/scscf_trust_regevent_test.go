package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestSCSCFTrustRegEventWatchers: only the user's own devices and the
// network's own nodes may watch a registration; another subscriber, a host
// outside the core and a refresh of a subscription that never was are
// refused, and one device's subscriptions are limited (SCSCF-03).
func TestSCSCFTrustRegEventWatchers(t *testing.T) {
	a, _, alice, _ := scscfTrustNet(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bobAOR := "sip:+" + bobPhone + "@" + testDomain
	watchers := func() []string {
		rec, _ := a.S.Reg.Get(bobAOR)
		var out []string
		for _, s := range rec.Subscribers {
			out = append(out, s.Watcher)
		}
		return out
	}
	// Another subscriber, through her own P-CSCF.
	if res, err := alice.Subscribe(ctx, bobAOR, "reg", "application/reginfo+xml", 600000); err != nil || res.StatusCode != 403 {
		t.Fatalf("alice watching bob: %v %v", res, err)
	}
	// A host outside the core, as a network node.
	outside := scscfTrustListen(t, "127.0.0.3")
	sub := func(from, callID, toTag string) *sip.Message {
		m := &sip.Message{Method: sip.MethodSubscribe, RequestURI: bobAOR}
		to := "<" + bobAOR + ">"
		if toTag != "" {
			m.RequestURI, to = "sip:127.0.0.1:26060", to+";tag="+toTag
		}
		m.Headers = []sip.Header{
			{Name: sip.HdrMaxForwards, Value: "70"},
			{Name: sip.HdrFrom, Value: "<" + from + ">;tag=w1"},
			{Name: sip.HdrTo, Value: to},
			{Name: sip.HdrCallID, Value: callID},
			{Name: sip.HdrCSeq, Value: "2 SUBSCRIBE"},
			{Name: sip.HdrEvent, Value: "reg"},
			{Name: sip.HdrExpires, Value: "600000"},
			{Name: sip.HdrContact, Value: "<" + from + ">"},
		}
		return m
	}
	scscf := netip.MustParseAddrPort("127.0.0.1:26060")
	res, err := outside.Do(ctx, sub("sip:"+outside.Local().String(), "regwatch-outside@test", ""), scscf, nil)
	if err != nil || res.StatusCode != 403 {
		t.Fatalf("outside watcher: %v %v", res, err)
	}
	// A "refresh" of a subscription this node never accepted.
	inside := scscfTrustListen(t, "127.0.0.1")
	res, err = inside.Do(ctx, sub("sip:"+inside.Local().String(), "regwatch-refresh@test", "made-up"), scscf, nil)
	if err != nil || res.StatusCode != 481 {
		t.Fatalf("refresh of no subscription: %v %v", res, err)
	}
	// (The P-CSCF watches it, sip:127.0.0.1, from when bob registered.)
	for _, w := range watchers() {
		if w != "sip:127.0.0.1" {
			t.Fatalf("bob's registration gained a watcher: %q", watchers())
		}
	}
	// The user's own device may, and its new subscriptions replace its
	// oldest beyond the limit.
	aliceAOR := "sip:+" + alicePhone + "@" + testDomain
	for i := 0; i < 12; i++ {
		if res, err := alice.SubscribeReg(ctx); err != nil || res.StatusCode != 200 {
			t.Fatalf("own subscription %d: %v %v", i, res, err)
		}
	}
	rec, _ := a.S.Reg.Get(aliceAOR)
	own := 0
	for _, s := range rec.Subscribers {
		if !strings.HasPrefix(s.Watcher, "sip:127.0.0.1") {
			own++
		}
	}
	if own == 0 || own > 10 { // twice max_contacts (5)
		t.Fatalf("alice's own subscriptions kept: %d", own)
	}
}
