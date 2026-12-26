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

// TestAccountsOwnSubscriptionsBeyondBound (R10-ACC-SUBS-OWN): a phone
// that keeps opening new subscriptions to its mailbox without ending the
// old ones goes on getting 2xx beyond its account's share
// (accounts.subscriptions.per_account): each new one takes the place of
// the phone's own ending soonest, which is counted, and whose refresh is
// then in no dialog. Subscriptions the network sets up towards the phone,
// many more than the share holds, never take the place of the phone's
// own: its mailbox subscription, the one lasting longest, keeps its
// refreshes and NOTIFYs throughout.
func TestAccountsOwnSubscriptionsBeyondBound(t *testing.T) {
	const edge = "127.0.0.108:5060"
	app, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-own-subs", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-own-subs"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.2"},
			Subscriptions: config.AccountSubscriptions{PerAccount: 4}}
	})
	if app.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	if err := app.A.Users.Put(accounts.User{Username: relayA, Number: relayA, HA1: accounts.HA1(relayA, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	rg := &relayRig{t: t, app: app, edge: netip.MustParseAddrPort(edge)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	phone := rg.phone(ctx, relayA, "127.0.0.109")
	atPhone := spy(phone)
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

	// subscribe has the phone subscribe to its mailbox in a dialog of its
	// own, answering the accounts function's challenge, and returns the
	// 2xx once the first NOTIFY has reached the phone.
	ruri := "sip:" + relayA + "@" + voiceDomain
	subscribe := func(callID string, expires int) *sip.Message {
		t.Helper()
		build := func(cseq int, auth string) *sip.Message {
			m := &sip.Message{Method: sip.MethodSubscribe, RequestURI: ruri}
			m.Set(sip.HdrMaxForwards, "70")
			m.Set(sip.HdrRoute, "<sip:"+edge+";lr>")
			m.Set(sip.HdrFrom, "<"+ruri+">;tag=desk-"+callID)
			m.Set(sip.HdrTo, "<"+ruri+">")
			m.Set(sip.HdrCallID, callID)
			m.Set(sip.HdrCSeq, fmt.Sprintf("%d SUBSCRIBE", cseq))
			m.Set(sip.HdrContact, "<"+phone.Contact+">")
			m.Set(sip.HdrEvent, "message-summary")
			m.Set(sip.HdrAccept, "application/simple-message-summary")
			m.Set(sip.HdrExpires, strconv.Itoa(expires))
			if auth != "" {
				m.Set(sip.HdrProxyAuthorization, auth)
			}
			return m
		}
		ch := rg.ask(phone.T, build(1, ""))
		if ch == nil || ch.StatusCode != 407 {
			t.Fatalf("%s: SUBSCRIBE without credentials: %s", callID, statusOf(ch))
		}
		c, err := sip.ParseAuth(ch.Get(sip.HdrProxyAuthenticate))
		if err != nil {
			t.Fatal(err)
		}
		nonce := c.Get("nonce")
		digest := sip.DigestResponse(md5.New, accounts.HA1(relayA, "lodestar", deskPass), sip.MethodSubscribe, ruri, nonce, "00000001", "0a4f113b", "auth", nil)
		ok := rg.ask(phone.T, build(2, fmt.Sprintf(`Digest username="%s", realm="lodestar", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=00000001, cnonce="0a4f113b"`,
			relayA, nonce, ruri, digest)))
		if ok == nil || ok.StatusCode/100 != 2 || ok.ToTag() == "" {
			t.Fatalf("%s: SUBSCRIBE: %s", callID, statusOf(ok))
		}
		waitFor(t, atPhone, sip.MethodNotify, callID, callID+": the first NOTIFY")
		return ok
	}
	// refresh has the phone refresh a subscription in its dialog, and
	// returns the final response.
	refresh := func(callID string, ok *sip.Message, cseq int) *sip.Message {
		t.Helper()
		var routes []string
		rr := ok.Values(sip.HdrRecordRoute)
		for i := len(rr) - 1; i >= 0; i-- {
			routes = append(routes, rr[i])
		}
		target, err := sip.ParseAddr(ok.Get(sip.HdrContact))
		if err != nil {
			t.Fatal(err)
		}
		m := dialogRequest(&ua.Dialog{CallID: callID, Local: "<" + ruri + ">;tag=desk-" + callID, Remote: ok.Get(sip.HdrTo), Target: target.URI.String(), RouteSet: routes},
			sip.MethodSubscribe, cseq)
		m.Set(sip.HdrEvent, "message-summary")
		m.Set(sip.HdrExpires, "3600")
		m.Set(sip.HdrContact, "<"+phone.Contact+">")
		return rg.ask(phone.T, m)
	}

	// The phone's mailbox subscription, lasting longest.
	mwi := subscribe("own-mwi@phone.example", 3600)

	// The network subscribes to the state of the phone's dialogs 70 times,
	// many more than the account's share: the phone's own stays.
	for i := range 70 {
		m := &sip.Message{Method: sip.MethodSubscribe, RequestURI: "sip:" + relayA + "@" + edge}
		m.Set(sip.HdrMaxForwards, "70")
		m.Set(sip.HdrFrom, fmt.Sprintf("<sip:441632960000@carrier.example>;tag=lamp-%d", i))
		m.Set(sip.HdrTo, "<sip:"+relayA+"@"+voiceDomain+">")
		m.Set(sip.HdrCallID, fmt.Sprintf("own-lamp-%d@carrier.example", i))
		m.Set(sip.HdrCSeq, "1 SUBSCRIBE")
		m.Set(sip.HdrContact, "<sip:carrier@"+carrier.Local().String()+">")
		m.Set(sip.HdrEvent, "dialog")
		m.Set(sip.HdrExpires, "3600")
		if resp := rg.ask(carrier, m); resp == nil || resp.StatusCode/100 != 2 {
			t.Fatalf("subscription %d towards the phone: %s", i, statusOf(resp))
		}
	}
	if resp := refresh("own-mwi@phone.example", mwi, 3); resp == nil || resp.StatusCode/100 != 2 {
		t.Fatalf("the refresh of the phone's mailbox subscription after the network's: %s", statusOf(resp))
	}
	waitFor(t, atPhone, sip.MethodNotify, "own-mwi@phone.example", "the NOTIFY after the refresh")

	// The phone subscribes again and again without ending its old
	// subscriptions: five more, each accepted, the account's share holding
	// four. The two of them ending soonest make room.
	var again []*sip.Message
	for i := range 5 {
		again = append(again, subscribe(fmt.Sprintf("own-again-%d@phone.example", i), 600+60*i))
	}
	if n := metric(`ims_accounts_subscriptions_capped_total{leg="o",bound="account",action="evicted"}`); n != 2 {
		t.Errorf("%d of the phone's own evicted, counted, want 2", n)
	}
	if n := metric(`ims_accounts_subscriptions_capped_total{leg="o",bound="account",action="refused"}`); n != 0 {
		t.Errorf("%d of the phone's own refused, counted, want none", n)
	}
	if resp := refresh("own-again-0@phone.example", again[0], 3); resp == nil || resp.StatusCode != 481 {
		t.Errorf("the refresh of the phone's subscription ending soonest, evicted: %s, want 481", statusOf(resp))
	}
	if resp := refresh("own-again-4@phone.example", again[4], 3); resp == nil || resp.StatusCode/100 != 2 {
		t.Errorf("the refresh of the phone's latest subscription: %s", statusOf(resp))
	}
	if resp := refresh("own-mwi@phone.example", mwi, 4); resp == nil || resp.StatusCode/100 != 2 {
		t.Fatalf("the refresh of the phone's mailbox subscription at the end: %s", statusOf(resp))
	}
	waitFor(t, atPhone, sip.MethodNotify, "own-mwi@phone.example", "the NOTIFY after the last refresh")
	if n := metric(`ims_accounts_subscriptions_capped_total{leg="t",bound="account",action="evicted"}`); n != 66 {
		t.Errorf("%d of the network's evicted, counted, want 66", n)
	}
	rg.refused(map[string]int{`kind="request",reason="no_dialog"`: 1})
}
