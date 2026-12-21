package app

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Saturate one authorization slot, then one settlement slot, on a completely
// local carrier. The emergency route must bypass both waits and preserve CLI.
func TestRatingCapacityEmergencyBypass(t *testing.T) {
	dir := t.TempDir()
	carrier := newCarrier(t)
	helper := `case "$1" in
authorize) echo "$4" >> "$0/auth"
           while ! test -f "$0/allow"; do sleep 0.01; done
           printf 'ALLOW\tfixture\t0\n';;
complete) while ! test -f "$0/settle"; do sleep 0.01; done
          echo "$2 $3" >> "$0/complete";;
esac`
	app, _ := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
		cfg.Routing.Trunks = []config.Trunk{{ID: "fake", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164", PAI: true}}
		cfg.Routing.Rules = []config.Rule{{ID: "offnet", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"fake"}}}
		cfg.Emergency.Trunks = []string{"fake"}
		cfg.Emergency.Dial = "999"
		cfg.TAS.Rating = config.Rating{Command: []string{"/bin/sh", "-c", helper, dir}, For: "flagged", MaxAuthorizing: 1, CompletionWorkers: 1, MaxOutstanding: 1, DurableCompletion: true}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	phone := func(number string, port int) *ua.UA {
		if err := app.A.Users.Put(accounts.User{Username: number, HA1: accounts.HA1(number, "lodestar", deskPass), Enabled: true, PSTN: true, Rated: true}); err != nil {
			t.Fatal(err)
		}
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: number, Username: number, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
		if err != nil {
			t.Fatal(err)
		}
		u.MediaSDP, u.MediaPort = pcmaSDP, port
		if err := u.Register(ctx, 120); err != nil {
			t.Fatal(err)
		}
		return u
	}
	first, second := phone(deskNumber, 41200), phone(deskNoPSTN, 41210)
	gate := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(condition func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !condition() {
			if time.Now().After(deadline) {
				t.Fatalf("timeout: %+v", app.T.RatingStatus())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	busy := func() {
		t.Helper()
		_, r, err := second.Call(ctx, "sip:02079460001@"+voiceDomain)
		if err == nil || r == nil || r.StatusCode != 503 {
			t.Fatalf("overload: %v %v", r, err)
		}
	}
	answered := make(chan *ua.Dialog, 1)
	go func() {
		d, _, _ := first.Call(ctx, "sip:02079460000@"+voiceDomain)
		answered <- d
	}()
	wait(func() bool { return app.T.RatingStatus().Authorizing == 1 })
	busy()
	if carrier.lastInvite() != nil {
		t.Fatal("unrated ordinary call reached carrier")
	}
	gate("allow")
	var dlg *ua.Dialog
	select {
	case dlg = <-answered:
		if dlg == nil {
			t.Fatal("permitted call failed")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := first.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return app.T.RatingStatus().Completing == 1 })
	busy()
	emergency, res, err := second.Call(ctx, "sip:112@"+voiceDomain)
	if err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("emergency call: %v %v", res, err)
	}
	inv := carrier.lastInvite()
	if inv == nil || !strings.HasPrefix(inv.RequestURI, "sip:999@") || !strings.Contains(inv.Get(sip.HdrFrom), deskNoPSTN) {
		t.Fatal("emergency route or CLI changed")
	}
	if _, err = second.Hangup(ctx, emergency); err != nil {
		t.Fatal(err)
	}
	gate("settle")
	wait(func() bool { return app.T.RatingStatus().Completed == 1 })
	if s := app.T.RatingStatus(); s.Pending != 0 || s.Active != 0 || s.Rejected != 2 || s.Degraded {
		t.Fatalf("rating state: %+v", s)
	}
	ids, _ := os.ReadFile(filepath.Join(dir, "auth"))
	result, _ := os.ReadFile(filepath.Join(dir, "complete"))
	values := strings.Fields(string(result))
	if len(values) != 2 || values[0] != strings.TrimSpace(string(ids)) || values[1] == "0" {
		t.Fatal("wrong grant or duration, or unexpected authorization")
	}
}
