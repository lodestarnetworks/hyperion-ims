package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func TestManagedHomeVoiceForwarding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "accounts", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"accounts"}, Domain: voiceDomain, Realm: "lodestar", BlockRatedForwarding: true}
		cfg.TAS.Transfer = "network"
	})
	account := accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true, Rated: true}
	if err := a.A.Users.Put(account); err != nil {
		t.Fatal(err)
	}
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	desk, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
	if err != nil {
		t.Fatal(err)
	}
	desk.MediaSDP, desk.MediaPort = pcmaSDP, 41200
	if err := desk.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	destination := "tel:+" + deskNumber
	setServices(t, a, deskNumber, func(s *tas.Services) { s.Forwarding.Unconditional = "+" + bobPhone })

	dlg, res, err := alice.Call(ctx, destination)
	if err != nil {
		t.Fatalf("call to managed account: %v %+v", err, res)
	}
	if desk.Dialog(dlg.CallID) == nil || bob.Dialog(dlg.CallID) != nil {
		t.Fatal("managed profile changed the target")
	}
	refer := sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + bobPhone + ">"}
	if res, err := alice.Send(ctx, dlg, sip.MethodRefer, "", nil, refer); err != nil || res.StatusCode != 403 {
		t.Fatalf("incoming dialogue REFER: %v %+v", err, res)
	}
	if _, err = alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}

	dlg, res, err = desk.Call(ctx, "tel:+"+alicePhone)
	if err != nil {
		t.Fatalf("managed outgoing call: %v %+v", err, res)
	}
	if res, err := desk.Send(ctx, dlg, sip.MethodRefer, "", nil, refer); err != nil || res.StatusCode != 403 {
		t.Fatalf("outgoing dialogue REFER: %v %+v", err, res)
	}
	if _, err = desk.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}

	desk.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { return 302, nil })
	_, res, _ = alice.Call(ctx, destination)
	if res == nil || res.StatusCode != 403 || res.Get(sip.HdrContact) != "" {
		t.Fatalf("managed endpoint's redirect: %+v", res)
	}

	setServices(t, a, deskNumber, func(s *tas.Services) { s.Forwarding.Unconditional = "voicemail" })
	dlg, res, err = alice.Call(ctx, destination)
	if err != nil || res.StatusCode != 200 || desk.Dialog(dlg.CallID) != nil {
		t.Fatalf("native mailbox: %v %+v", err, res)
	}
	if _, err = alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}

	// The same directory account without the site flag retains profile
	// forwarding even when a client supplies an unverified account header.
	account.Rated = false
	if err = a.A.Users.Put(account); err != nil {
		t.Fatal(err)
	}
	setServices(t, a, deskNumber, func(s *tas.Services) { s.Forwarding.Unconditional = "+" + bobPhone })
	dlg, res, err = alice.CallWith(ctx, destination, sip.Header{Name: core.HdrAccount, Value: "not-a-valid-assertion"})
	if err != nil || bob.Dialog(dlg.CallID) == nil {
		t.Fatalf("ordinary account forwarding: %v %+v", err, res)
	}
	if _, err = alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
}
