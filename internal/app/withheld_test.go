package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestWithheldNumber: 141 before a number withholds the caller's number
// for that call, and 1470 sends it from a line that withholds it as a
// rule. On the edge proxy the prefix was taken and the call marked private, and
// then the number was shown all the same: the carrier leg dropped the
// mark, and a handset on the network was given the caller's asserted
// identity and its From. Now a carrier is told to withhold the number
// (Privacy: id, in the form the trunk is set to), and a handset is given
// no asserted identity and an anonymous From, while the caller's own
// phone keeps its dialog as it knows it, in both directions.
func TestWithheldNumber(t *testing.T) {
	carrier := newCarrier(t)
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.CLIRPrefix, cfg.TAS.CLIPPrefix = "141", "1470"
		trunk := func(id, mode string) config.Trunk {
			return config.Trunk{ID: id, Name: id, Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", DialFormat: "e164",
				CLIFormat: "e164", FromDomain: "carrier.test", PAI: true, PrivacyMode: mode}
		}
		cfg.Routing.Trunks = []config.Trunk{trunk("uk", ""), trunk("strict", "anonymous"), trunk("deaf", "off")}
		rule := func(id, number, trunk string, priority int) config.Rule {
			return config.Rule{ID: id, Name: id, Enabled: true, Priority: priority, Match: config.Match{Direction: "originating", Number: number},
				Action: "route", Trunks: []string{trunk}}
		}
		cfg.Routing.Rules = []config.Rule{rule("london", "^4420", "uk", 100), rule("cardiff", "^4429", "strict", 110), rule("leeds", "^44113", "deaf", 120)}
	})
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dial := func(digits string) string { return "tel:" + digits + ";phone-context=" + testDomain }

	var mu sync.Mutex
	var rang *sip.Message
	var byeAtBob, byeAtAlice *sip.Message
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		mu.Lock()
		rang = inv
		mu.Unlock()
		return 200, pcmaSDP(41000)
	})
	bob.SetHooks(nil, func(m *sip.Message) { mu.Lock(); byeAtBob = m; mu.Unlock() })
	alice.SetHooks(nil, func(m *sip.Message) { mu.Lock(); byeAtAlice = m; mu.Unlock() })
	last := func() *sip.Message {
		mu.Lock()
		defer mu.Unlock()
		m := rang
		rang = nil
		return m
	}

	// An ordinary call: Bob is shown Alice.
	dlg, res, err := alice.Call(ctx, dial("0"+bobPhone[2:]))
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	inv := last()
	if inv == nil || !strings.Contains(inv.Get(sip.HdrFrom), "001010000000001") || !strings.Contains(inv.Get(sip.HdrPAssertedIdentity), alicePhone) || sip.Withheld(inv) {
		t.Fatalf("an ordinary call reached the callee without the caller's identity: %v", inv)
	}
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}

	// 141: Bob is shown no one, and Alice's phone notices nothing.
	dlg, res, err = alice.Call(ctx, dial("1410"+bobPhone[2:]))
	if err != nil {
		t.Fatalf("141 call: %v %+v", err, res)
	}
	inv = last()
	if inv == nil {
		t.Fatal("the 141 call did not ring the other handset")
	}
	if strings.Contains(inv.String(), alicePhone) {
		t.Errorf("the withheld number reached the called handset:\n%s", inv.String())
	}
	if f := inv.Get(sip.HdrFrom); !strings.Contains(f, "sip:anonymous@anonymous.invalid") || !strings.Contains(f, "tag="+inv.FromTag()) || inv.FromTag() == "" {
		t.Errorf("From at the called handset: %q", f)
	}
	if inv.Has(sip.HdrPAssertedIdentity) || !sip.Withheld(inv) {
		t.Errorf("at the called handset: P-Asserted-Identity %q, Privacy %q", inv.Get(sip.HdrPAssertedIdentity), inv.Get(sip.HdrPrivacy))
	}
	if !withheldTarget(inv.RequestURI, inv.Get(sip.HdrTo)) {
		t.Errorf("the prefix reached the called handset: %s", inv.RequestURI)
	}
	if f := res.Get(sip.HdrFrom); !strings.Contains(f, "001010000000001") && !strings.Contains(f, alicePhone) {
		t.Errorf("the caller's own phone was answered with From %q", f)
	}
	// Bob hangs up: Alice's phone gets a BYE for her own dialog.
	bobDlg := bob.Dialog(dlg.CallID)
	if bobDlg == nil {
		t.Fatal("the called handset has no dialog")
	}
	if bye, err := bob.Hangup(ctx, bobDlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the called handset's BYE: %v %+v", err, bye)
	}
	mu.Lock()
	got := byeAtAlice
	mu.Unlock()
	if got == nil {
		t.Fatal("the called handset's BYE did not reach the caller")
	}
	if to := got.Get(sip.HdrTo); strings.Contains(to, "anonymous") || !strings.Contains(to, "tag="+dlg.LocalTag) {
		t.Errorf("the BYE reached the caller with To %q", to)
	}
	// And when Alice hangs up, Bob still sees no one.
	dlg, res, err = alice.Call(ctx, dial("1410"+bobPhone[2:]))
	if err != nil {
		t.Fatalf("second 141 call: %v %+v", err, res)
	}
	last()
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the caller's BYE: %v %+v", err, bye)
	}
	mu.Lock()
	got = byeAtBob
	mu.Unlock()
	if got == nil || strings.Contains(got.String(), alicePhone) || !strings.Contains(got.Get(sip.HdrFrom), "anonymous@anonymous.invalid") {
		t.Errorf("the caller's BYE at the called handset: %v", got)
	}
	if lc, ok := a.T.LastCaller(bobPhone); !ok || !lc.Withheld {
		t.Errorf("last caller of the called line: %+v", lc)
	}

	// To a carrier.
	toCarrier := func(digits string, extra ...sip.Header) *sip.Message {
		t.Helper()
		before := carrier.inviteCount()
		dlg, res, err := alice.CallWith(ctx, dial(digits), extra...)
		if err != nil {
			t.Fatalf("call to %s: %v %+v", digits, err, res)
		}
		if _, err := alice.Hangup(ctx, dlg); err != nil {
			t.Fatal(err)
		}
		select {
		case <-carrier.byes:
		case <-ctx.Done():
			t.Fatal("carrier did not receive BYE")
		}
		inv := carrier.lastInvite()
		if inv == nil || carrier.inviteCount() != before+1 {
			t.Fatalf("the carrier got no INVITE for %s", digits)
		}
		return inv
	}
	shown := func(inv *sip.Message) string {
		return "From " + inv.Get(sip.HdrFrom) + " | PAI " + inv.Get(sip.HdrPAssertedIdentity) + " | Privacy " + inv.Get(sip.HdrPrivacy) + " | " + inv.RequestURI
	}
	// As UK carriers take it: the number where they read it, and Privacy: id.
	inv = toCarrier("14102079460000")
	if inv.Get(sip.HdrPrivacy) != "id" || !strings.Contains(inv.Get(sip.HdrFrom), "sip:"+alicePhone+"@carrier.test") ||
		!strings.Contains(inv.Get(sip.HdrPAssertedIdentity), alicePhone) || !strings.Contains(inv.RequestURI, "sip:442079460000@") {
		t.Errorf("141 to a carrier (header): %s", shown(inv))
	}
	// A carrier that wants From anonymous as well.
	inv = toCarrier("14102920180000")
	if inv.Get(sip.HdrPrivacy) != "id" || !strings.Contains(inv.Get(sip.HdrFrom), "sip:anonymous@anonymous.invalid") ||
		strings.Contains(inv.Get(sip.HdrFrom), alicePhone) || !strings.Contains(inv.Get(sip.HdrPAssertedIdentity), alicePhone) {
		t.Errorf("141 to a carrier (anonymous): %s", shown(inv))
	}
	// A carrier that takes none of it is told nothing.
	inv = toCarrier("14101134960000")
	if inv.Has(sip.HdrPrivacy) || !strings.Contains(inv.Get(sip.HdrFrom), alicePhone) {
		t.Errorf("141 to a carrier (off): %s", shown(inv))
	}
	// No prefix, no mark.
	inv = toCarrier("02079460000")
	if inv.Has(sip.HdrPrivacy) || !strings.Contains(inv.Get(sip.HdrFrom), alicePhone) {
		t.Errorf("an ordinary call to a carrier: %s", shown(inv))
	}

	// A line that withholds its number as a rule: 1470 sends it for one call.
	setServices(t, a, alicePhone, func(s *tas.Services) { s.OIR = "temporary-restricted" })
	if inv = toCarrier("02079460000"); inv.Get(sip.HdrPrivacy) != "id" {
		t.Errorf("a line that withholds its number, to a carrier: %s", shown(inv))
	}
	if inv = toCarrier("147002079460000"); inv.Has(sip.HdrPrivacy) || !strings.Contains(inv.Get(sip.HdrFrom), alicePhone) {
		t.Errorf("1470 from a line that withholds its number: %s", shown(inv))
	}
	none := sip.Header{Name: sip.HdrPrivacy, Value: "none"}
	if inv = toCarrier("02079460000", none); sip.Withheld(inv) || !strings.Contains(inv.Get(sip.HdrFrom), alicePhone) {
		t.Errorf("temporary-mode per-call presentation: %s", shown(inv))
	}
	for _, tc := range []struct {
		digits  string
		headers []sip.Header
	}{
		{"14102079460000", []sip.Header{none}},
		{"02079460000", []sip.Header{none, {Name: sip.HdrPrivacy, Value: "user"}}},
		{"02079460000", []sip.Header{{Name: sip.HdrPrivacy, Value: "none;user"}}},
	} {
		if inv = toCarrier(tc.digits, tc.headers...); !sip.Withheld(inv) {
			t.Errorf("conflicting presentation request (%s, %v): %s", tc.digits, tc.headers, shown(inv))
		}
	}
	setServices(t, a, alicePhone, func(s *tas.Services) { s.OIR = "permanent" })
	if inv = toCarrier("147002079460000", none); !sip.Withheld(inv) {
		t.Errorf("per-call exception overrode permanent restriction: %s", shown(inv))
	}

	// 141 with nothing after it is not a call.
	if _, res, err := alice.Call(ctx, dial("141")); err == nil || res == nil || res.StatusCode != 484 {
		t.Errorf("141 alone: %v %+v, want 484", err, res)
	}
}

// This fixture's two possible destination identities contain no 141.
// The transport address is unrelated to the dialled digits. In particular,
// a randomly allocated port such as 41410 must not trigger a failure.
func withheldTarget(raw, to string) bool {
	u, err := sip.ParseURI(raw)
	if err != nil || u.User == "" || strings.Contains(u.User, "141") {
		return false
	}
	called, err := sip.ParseAddr(to)
	return err == nil && (strings.Contains(u.User, bobPhone[2:]) || strings.Contains(called.URI.User, bobPhone[2:]))
}

func TestWithheldTarget(t *testing.T) {
	const to = "<tel:+447700900102>"
	for _, tc := range []struct {
		uri  string
		want bool
	}{
		{"sip:001010000000002@127.0.0.1:41410", true},
		{"sip:+447700900102@192.0.2.141:5060", true},
		{"sip:14107700900102@127.0.0.1:41410", false},
		{"tel:14107700900102", false},
		{"sip:127.0.0.1:5060", false},
		{"invalid", false},
	} {
		if got := withheldTarget(tc.uri, to); got != tc.want {
			t.Errorf("withheldTarget(%q) = %t, want %t", tc.uri, got, tc.want)
		}
	}
	if withheldTarget("sip:001010000000002@127.0.0.1:41410", "<tel:+447700900103>") {
		t.Error("an invite without the called number was accepted")
	}
}
