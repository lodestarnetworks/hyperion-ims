package app

import (
	"context"
	"crypto/md5"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestAccountsSubscriptionBounds (R9-ACC-SUBS): the subscriptions the
// network sets up towards an account's phone (here a trusted carrier's,
// as anyone who can reach the number through the core may send) are
// bounded apart from the phone's own: 70 of them do not evict the phone's
// subscription to its mailbox, whose refresh and NOTIFY still go through.
// Each eviction is counted, the table's size is exported, and a
// subscription beyond accounts.subscriptions.max is refused 503 with
// Retry-After.
func TestAccountsSubscriptionBounds(t *testing.T) {
	const edge = "127.0.0.93:5060"
	app, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-subs", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-subs"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.2"},
			Subscriptions: config.AccountSubscriptions{Max: 66}}
	})
	if app.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{relayA, relayB} {
		if err := app.A.Users.Put(accounts.User{Username: n, Number: n, HA1: accounts.HA1(n, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	rg := &relayRig{t: t, app: app, edge: netip.MustParseAddrPort(edge)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	alice := rg.phone(ctx, relayA, "127.0.0.91")
	rg.phone(ctx, relayB, "127.0.0.92")
	atAlice := spy(alice)
	carrier := listenOn(t, "127.0.0.2")
	metric := func(series string) int {
		var b strings.Builder
		app.Env.M.Reg.WriteProm(&b)
		for _, l := range strings.Split(b.String(), "\n") {
			if rest, ok := strings.CutPrefix(l, series+" "); ok {
				n, _ := strconv.ParseFloat(rest, 64)
				return int(n)
			}
		}
		return 0
	}

	// Alice's phone subscribes to its mailbox.
	callID := "mwi-bounds@phone.example"
	ruri := "sip:" + relayA + "@" + voiceDomain
	subscribe := func(cseq int, auth string) *sip.Message {
		m := &sip.Message{Method: sip.MethodSubscribe, RequestURI: ruri}
		m.Set(sip.HdrMaxForwards, "70")
		m.Set(sip.HdrRoute, "<sip:"+edge+";lr>")
		m.Set(sip.HdrFrom, "<"+ruri+">;tag=desk")
		m.Set(sip.HdrTo, "<"+ruri+">")
		m.Set(sip.HdrCallID, callID)
		m.Set(sip.HdrCSeq, fmt.Sprintf("%d SUBSCRIBE", cseq))
		m.Set(sip.HdrContact, "<"+alice.Contact+">")
		m.Set(sip.HdrEvent, "message-summary")
		m.Set(sip.HdrAccept, "application/simple-message-summary")
		m.Set(sip.HdrExpires, "600")
		if auth != "" {
			m.Set(sip.HdrProxyAuthorization, auth)
		}
		return m
	}
	ch := rg.ask(alice.T, subscribe(1, ""))
	if ch == nil || ch.StatusCode != 407 {
		t.Fatalf("SUBSCRIBE without credentials: %s", statusOf(ch))
	}
	c, err := sip.ParseAuth(ch.Get(sip.HdrProxyAuthenticate))
	if err != nil {
		t.Fatal(err)
	}
	nonce := c.Get("nonce")
	digest := sip.DigestResponse(md5.New, accounts.HA1(relayA, "lodestar", deskPass), sip.MethodSubscribe, ruri, nonce, "00000001", "0a4f113b", "auth", nil)
	ok := rg.ask(alice.T, subscribe(2, fmt.Sprintf(`Digest username="%s", realm="lodestar", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=00000001, cnonce="0a4f113b"`,
		relayA, nonce, ruri, digest)))
	if ok == nil || ok.StatusCode/100 != 2 || ok.ToTag() == "" {
		t.Fatalf("SUBSCRIBE: %s", statusOf(ok))
	}
	waitFor(t, atAlice, sip.MethodNotify, callID, "the first NOTIFY")

	// The carrier subscribes to the state of the phones' dialogs, 70 times
	// for Alice's: the last 6 take the places of the soonest to end of
	// those not accepted (the phone answers without a tag).
	towards := func(number string, i int) *sip.Message {
		m := &sip.Message{Method: sip.MethodSubscribe, RequestURI: "sip:" + number + "@" + edge}
		m.Set(sip.HdrMaxForwards, "70")
		m.Set(sip.HdrFrom, fmt.Sprintf("<sip:441632960000@carrier.example>;tag=lamp-%d", i))
		m.Set(sip.HdrTo, "<sip:"+number+"@"+voiceDomain+">")
		m.Set(sip.HdrCallID, fmt.Sprintf("lamp-%s-%d@carrier.example", number, i))
		m.Set(sip.HdrCSeq, "1 SUBSCRIBE")
		m.Set(sip.HdrContact, "<sip:carrier@"+carrier.Local().String()+">")
		m.Set(sip.HdrEvent, "dialog")
		m.Set(sip.HdrExpires, "3600")
		return m
	}
	for i := range 70 {
		if resp := rg.ask(carrier, towards(relayA, i)); resp == nil || resp.StatusCode/100 != 2 {
			t.Fatalf("subscription %d towards Alice's phone: %s", i, statusOf(resp))
		}
	}
	// The phone's own subscription is still relayed: its refresh reaches
	// the mailbox, and the NOTIFY that follows the phone.
	var routes []string
	rr := ok.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		routes = append(routes, rr[i])
	}
	target, err := sip.ParseAddr(ok.Get(sip.HdrContact))
	if err != nil {
		t.Fatal(err)
	}
	refresh := dialogRequest(&ua.Dialog{CallID: callID, Local: "<" + ruri + ">;tag=desk", Remote: ok.Get(sip.HdrTo), Target: target.URI.String(), RouteSet: routes},
		sip.MethodSubscribe, 3)
	refresh.Set(sip.HdrEvent, "message-summary")
	refresh.Set(sip.HdrExpires, "600")
	refresh.Set(sip.HdrContact, "<"+alice.Contact+">")
	if resp := rg.ask(alice.T, refresh); resp == nil || resp.StatusCode/100 != 2 {
		t.Fatalf("the phone's refresh of its mailbox subscription: %s", statusOf(resp))
	}
	waitFor(t, atAlice, sip.MethodNotify, callID, "the NOTIFY after the refresh")
	if n := metric(`ims_accounts_subscriptions_capped_total{leg="t",bound="account",action="evicted"}`); n != 6 {
		t.Errorf("%d evictions counted, want 6", n)
	}
	if n := metric("ims_accounts_subscriptions"); n != 65 {
		t.Errorf("table size %d, want 65", n)
	}
	// The table's bound: one more fits, towards Bob's phone, and the next
	// is refused.
	if resp := rg.ask(carrier, towards(relayB, 0)); resp == nil || resp.StatusCode/100 != 2 {
		t.Fatalf("the last subscription the table takes: %s", statusOf(resp))
	}
	if resp := rg.ask(carrier, towards(relayB, 1)); resp == nil || resp.StatusCode != 503 || resp.Get(sip.HdrRetryAfter) == "" {
		t.Errorf("a subscription beyond the table's bound: %s, Retry-After %q", statusOf(resp), resp.Get(sip.HdrRetryAfter))
	}
	if n := metric(`ims_accounts_subscriptions_capped_total{leg="t",bound="total",action="refused"}`); n != 1 {
		t.Errorf("%d refusals at the table's bound counted, want 1", n)
	}
	rg.refused(map[string]int{`kind="request",reason="capped"`: 1})
}
