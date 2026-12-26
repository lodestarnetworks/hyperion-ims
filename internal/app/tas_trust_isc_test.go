package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// tasAddr is the TAS listener of startTAS.
var tasAddr = netip.MustParseAddrPort("127.0.0.1:27060")

// separateCore makes the test's handsets (on 127.0.0.1) outside the IMS
// core, as they are in a real network: only the in-memory hand-over
// between this node's functions stays inside it.
func separateCore(a *App) {
	a.Engine.SetCore([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
}

// trustTrunk is a SIP endpoint standing for a carrier trunk: it records
// the requests that reach it.
func trustTrunk(t *testing.T) (*ua.Transport, <-chan *sip.Message) {
	t.Helper()
	trunk, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(trunk.Close)
	got := make(chan *sip.Message, 8)
	trunk.SetHandler(func(m *sip.Message) {
		select {
		case got <- m:
		default:
		}
		if m.Method != sip.MethodAck {
			trunk.Respond(m, 486, "Busy Here", "t1")
		}
	})
	return trunk, got
}

func trustSender(t *testing.T) *ua.Transport {
	t.Helper()
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	return tr
}

func tasTrustRequest(tr *ua.Transport, method, ruri string, extra ...sip.Header) *sip.Message {
	m := proxy.NewRequest(method, ruri, "<sip:attacker@evil.invalid>;tag=x1", "<"+ruri+">", sip.NewCallID(""), 1)
	m.Add(sip.HdrContact, "<sip:attacker@"+tr.Local().String()+">")
	m.Headers = append(m.Headers, extra...)
	if method == sip.MethodInvite {
		m.SetBody("application/sdp", pcmaSDP(41010))
	}
	return m
}

func noRequestAt(t *testing.T, what string, got <-chan *sip.Message) {
	t.Helper()
	select {
	case m := <-got:
		t.Fatalf("%s: the TAS relayed %s %s to the trunk", what, m.Method, m.RequestURI)
	case <-time.After(1500 * time.Millisecond):
	}
}

// TestTASTrustOutsideCore (TAS-01): requests sent straight to the TAS from
// outside the IMS core, not handed over by the S-CSCF, are refused: a
// forged P-Served-User changes nobody's services, opens nobody's mailbox
// and subscribes to nobody's messages, and nothing is relayed to the
// Request-URI or Route the sender chose. Subscribers' own calls and
// service codes through the P-CSCF and S-CSCF carry on.
func TestTASTrustOutsideCore(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	separateCore(a)
	trunk, trunkGot := trustTrunk(t)
	tr := trustSender(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	bobServed := sip.Header{Name: sip.HdrPServedUser, Value: "<sip:+" + bobPhone + "@" + testDomain + ">;sescase=orig;regstate=reg"}
	expect403 := func(what string, m *sip.Message) {
		t.Helper()
		res, err := tr.Do(ctx, m, tasAddr, nil)
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("%s: %v %+v, want 403", what, err, res)
		}
	}

	// A service code for Bob's forwarding.
	mmi := "sip:*21*447700900999%23@" + testDomain
	expect403("forged service code", tasTrustRequest(tr, sip.MethodInvite, mmi, bobServed))
	// Bob's mailbox, without the PIN a withheld caller skips.
	expect403("forged mailbox access", tasTrustRequest(tr, sip.MethodInvite, "tel:+"+bobPhone, bobServed, sip.Header{Name: sip.HdrPrivacy, Value: "id"}))
	// Bob's message waiting indications.
	sub := tasTrustRequest(tr, sip.MethodSubscribe, "sip:+"+bobPhone+"@"+testDomain, bobServed,
		sip.Header{Name: sip.HdrEvent, Value: "message-summary"}, sip.Header{Name: sip.HdrExpires, Value: "600"})
	expect403("forged subscription", sub)
	// A call straight to a trunk, with a caller ID of the sender's choosing.
	relay := tasTrustRequest(tr, sip.MethodInvite, "sip:+449012345678@"+trunk.Local().String()+";user=phone",
		sip.Header{Name: sip.HdrPAssertedIdentity, Value: "<tel:+447700900555>"})
	relay.Set(sip.HdrTo, "<sip:+449012345678@"+trunk.Local().String()+">")
	expect403("open relay", relay)
	// A request made to look like part of a dialog, routed to the trunk.
	bye := tasTrustRequest(tr, sip.MethodBye, "sip:+449012345678@"+trunk.Local().String(),
		sip.Header{Name: sip.HdrRoute, Value: "<sip:" + tasAddr.String() + ";lr>"})
	bye.Set(sip.HdrTo, "<sip:+449012345678@"+trunk.Local().String()+">;tag=y1")
	expect403("in-dialog relay", bye)
	noRequestAt(t, "requests from outside the core", trunkGot)
	time.Sleep(500 * time.Millisecond)
	if s, _ := a.T.Services(bobPhone); s.Forwarding.Unconditional != "" {
		t.Fatalf("Bob's forwarding was set to %q by a request from outside the core", s.Forwarding.Unconditional)
	}

	// Through the P-CSCF and S-CSCF: Alice's own service code and her call
	// to Bob.
	if _, res, err := alice.Call(ctx, "sip:*21*447700900103%23@"+testDomain); err != nil || res.StatusCode != 200 {
		t.Fatalf("Alice's service code: %v %+v", err, res)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if s, _ := a.T.Services(alicePhone); s.Forwarding.Unconditional == "+447700900103" {
			break
		}
		if time.Now().After(deadline) {
			s, _ := a.T.Services(alicePhone)
			t.Fatalf("Alice's own service code did not set her forwarding: %+v", s.Forwarding)
		}
		time.Sleep(100 * time.Millisecond)
	}
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 200, pcmaSDP(41020) })
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("Alice's call to Bob: %v %+v", err, res)
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// TestTASTrustNoOpenRelay (TAS-01): even from inside the core, a request
// the TAS does not serve goes back along its route to the S-CSCF, never
// to whatever host its Request-URI names.
func TestTASTrustNoOpenRelay(t *testing.T) {
	_, _ = startTAS(t, nil)
	trunk, trunkGot := trustTrunk(t)
	tr := trustSender(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m := tasTrustRequest(tr, sip.MethodMessage, "sip:+449012345678@"+trunk.Local().String())
	m.SetBody("text/plain", []byte("hello"))
	res, err := tr.Do(ctx, m, tasAddr, nil)
	if err != nil || res.StatusCode != 404 {
		t.Fatalf("MESSAGE without a route: %v %+v, want 404", err, res)
	}
	noRequestAt(t, "a request without a route", trunkGot)
}

// TestTASTrustLegacyOutsideCore (TAS-01): tas.legacy_sources still reach
// the FreeSWITCH-style entry from outside the core, but nothing more.
func TestTASTrustLegacyOutsideCore(t *testing.T) {
	a, _ := startTAS(t, func(cfg *config.Config) { cfg.TAS.LegacySources = []string{"127.0.0.1/32"} })
	separateCore(a)
	legacy := trustSender(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inv := tasTrustRequest(legacy, sip.MethodInvite, "sip:vm-"+bobPhone+"@"+tasAddr.String())
	inv.Set(sip.HdrFrom, "<sip:+"+alicePhone+"@"+testDomain+">;tag=k1")
	res, err := legacy.Do(ctx, inv, tasAddr, nil)
	if err != nil || res.StatusCode != 200 || !strings.Contains(string(res.Body), "PCMA") {
		t.Fatalf("vm- request from a legacy source: %v %+v", err, res)
	}
	// Its BYE reaches the TAS's own dialog.
	contact, err := sip.ParseAddr(res.First(sip.HdrContact))
	if err != nil {
		t.Fatal(err)
	}
	ack := proxy.NewRequest(sip.MethodAck, contact.URI.String(), inv.Get(sip.HdrFrom), res.Get(sip.HdrTo), inv.CallID(), 1)
	ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(legacy.Local().Port()), sip.NewBranch(), true))
	if err := legacy.Send(ack, tasAddr); err != nil {
		t.Fatal(err)
	}
	bye := proxy.NewRequest(sip.MethodBye, contact.URI.String(), inv.Get(sip.HdrFrom), res.Get(sip.HdrTo), inv.CallID(), 2)
	if res, err := legacy.Do(ctx, bye, tasAddr, nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("BYE from the legacy source: %v %+v", err, res)
	}
	// An ISC request from the same source is not believed.
	forged := tasTrustRequest(legacy, sip.MethodInvite, "sip:*21*447700900999%23@"+testDomain,
		sip.Header{Name: sip.HdrPServedUser, Value: "<sip:+" + bobPhone + "@" + testDomain + ">;sescase=orig;regstate=reg"})
	if res, err := legacy.Do(ctx, forged, tasAddr, nil); err != nil || res.StatusCode != 403 {
		t.Fatalf("ISC request from a legacy source outside the core: %v %+v, want 403", err, res)
	}
}
