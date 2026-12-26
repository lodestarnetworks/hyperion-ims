package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestTASTrustForwardingChecks (TAS-02): a forwarded call is a call by the
// diverting subscriber. Their outgoing call barring and the rating
// program's authorisation apply to the forwarded leg as to a call they
// dial: a refused diversion leaves the call with the subscriber's phone,
// and an authorised one is charged to them.
func TestTASTrustForwardingChecks(t *testing.T) {
	carrier := newCarrier(t)
	dir := t.TempDir()
	ratingLog := filepath.Join(dir, "rating.log")
	rater := filepath.Join(dir, "rating")
	script := "#!/bin/sh\necho \"$@\" >> " + ratingLog + "\ncase \"$1\" in\n" +
		"  authorize) if [ \"$3\" = 442079460001 ]; then printf 'DENY\\tno_credit\\n'; else printf 'ALLOW\\tgrant\\t60\\n'; fi ;;\n" +
		"  complete) echo OK ;;\nesac\n"
	if err := os.WriteFile(rater, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Rating = config.Rating{For: "all", Command: []string{rater}}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164"}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 200, pcmaSDP(41020) })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	carrierCalls := func() []string {
		carrier.mu.Lock()
		defer carrier.mu.Unlock()
		var out []string
		for _, m := range carrier.invites {
			out = append(out, m.RequestURI)
		}
		return out
	}
	rated := func() string {
		b, _ := os.ReadFile(ratingLog)
		return string(b)
	}
	// call has Alice call Bob and reports whether Bob's phone took it.
	call := func(what string, want int) bool {
		t.Helper()
		dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if res == nil || res.StatusCode != want {
			t.Fatalf("%s: %v %+v, want %d", what, err, res, want)
		}
		rang := dlg != nil && bob.Dialog(dlg.CallID) != nil
		if want == 200 {
			if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
				t.Fatalf("%s: BYE %v %+v", what, err, bye)
			}
		}
		return rang
	}

	// Barred from premium rate and international calls: forwarding set to
	// such numbers before the barring (the operator's console does not
	// check) is not followed.
	for _, target := range []string{"+449012345678", "+33123456789"} {
		setServices(t, a, bobPhone, func(s *tas.Services) {
			s.Barring.Premium, s.Barring.International = true, true
			s.Forwarding = tas.Forwarding{Unconditional: target}
		})
		if !call("forwarding to "+target, 200) {
			t.Fatalf("forwarding to %s: Bob's phone did not ring", target)
		}
		setServices(t, a, bobPhone, func(s *tas.Services) {
			s.DND = true
			s.Forwarding = tas.Forwarding{Busy: target}
		})
		call("busy forwarding to "+target, 486)
		setServices(t, a, bobPhone, func(s *tas.Services) { s.DND = false })
	}
	if got := carrierCalls(); len(got) != 0 {
		t.Fatalf("barred forwarding reached the carrier: %v", got)
	}

	// Not barred, but the rating program refuses: the call stays with Bob.
	setServices(t, a, bobPhone, func(s *tas.Services) {
		s.Barring = tas.Barring{}
		s.Forwarding = tas.Forwarding{Unconditional: "+442079460001"}
	})
	if !call("forwarding without credit", 200) {
		t.Fatal("forwarding without credit: Bob's phone did not ring")
	}
	if got := carrierCalls(); len(got) != 0 {
		t.Fatalf("forwarding refused by rating reached the carrier: %v", got)
	}
	if log := rated(); !strings.Contains(log, "authorize "+bobPhone+" 442079460001 ") {
		t.Fatalf("rating program not asked about Bob's forwarding:\n%s", log)
	}

	// Allowed: forwarded to the carrier and charged to Bob.
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Forwarding = tas.Forwarding{Unconditional: "+442079460000"} })
	if call("authorised forwarding", 200) {
		t.Fatal("authorised forwarding rang Bob's phone")
	}
	if got := carrierCalls(); len(got) != 1 || !strings.Contains(got[0], "442079460000") {
		t.Fatalf("authorised forwarding: carrier calls %v", got)
	}
	if log := rated(); !strings.Contains(log, "authorize "+bobPhone+" 442079460000 ") {
		t.Fatalf("authorised forwarding not rated for Bob:\n%s", log)
	}
	eventuallyApp(t, "settlement of the forwarded call", func() bool { return strings.Contains(rated(), "complete") })
}
