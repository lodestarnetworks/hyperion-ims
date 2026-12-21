package app

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Use an isolated PostgreSQL directory with a current heartbeat. The first
// two fixture numbers are owned, the third is inactive, and the fourth absent.
// The catch-all trunk also handles HSS fallback, so a stray external INVITE
// would visibly reach the fake carrier even for an owned but unregistered UE.
func TestOwnedMobileFromHomeVoice(t *testing.T) {
	dsn := os.Getenv("HYPERION_DIRECTORY_TEST_DSN")
	if dsn == "" {
		t.Skip("requires an isolated routing directory fixture")
	}
	const (
		imsi         = "001010000000019"
		mobile       = "441632960101"
		unknownToHSS = "441632960102"
		inactive     = "441632960103"
		external     = "441632960104"
	)
	const inactiveIMSI, externalIMSI = "001010000000020", "001010000000021"
	extra := map[string]string{imsi: mobile, inactiveIMSI: inactive, externalIMSI: external}
	carrier := newCarrier(t)
	const registrar = "127.0.0.1:28060"
	a, newMobile := startTASWithSubscribers(t, extra, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "desk", Proto: "udp", Address: registrar})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"desk"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.2/32"}}
		c.Accounts.CarrierIngressListeners = []string{"desk"}
		c.Accounts.Sync.DSN = dsn
		c.Accounts.Sync.Query = "SELECT '' AS username, '' AS ha1 WHERE false"
		c.Routing.OnNet = []string{"4477009007"}
		c.Routing.IMSDirectory = true
		c.Routing.FallbackToRules = true
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", InboundIPs: []string{"127.0.0.2/32"}}}
		c.Routing.Rules = []config.Rule{{ID: "all-external", Enabled: true, Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"carrier"}}}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	deskAccount := accounts.User{Username: deskNumber, Number: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true}
	if err := a.A.Users.Put(deskAccount); err != nil {
		t.Fatal(err)
	}
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	desk, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Password: deskPass, Domain: voiceDomain, PCSCF: netip.MustParseAddrPort(registrar)})
	if err != nil {
		t.Fatal(err)
	}
	desk.MediaSDP, desk.MediaPort = pcmaSDP, 41200
	if err := desk.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	phone, _ := newMobile(imsi)
	arrived := make(chan *ua.Dialog, 2)
	phone.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) { arrived <- d; return 200, pcmaSDP(41202) })
	// A stale registration for a currently inactive or unowned number must
	// not override the carrier directory. Both are actively reachable UAs.
	diverted := make(chan *ua.Dialog, 4)
	for _, id := range []string{inactiveIMSI, externalIMSI} {
		handset, _ := newMobile(id)
		handset.SetOnInvite(func(d *ua.Dialog, _ *sip.Message) (int, []byte) {
			diverted <- d
			return 200, pcmaSDP(41206)
		})
	}
	call := func(number string) (*ua.Dialog, *sip.Message, error) {
		return desk.Call(ctx, "sip:+"+number+"@"+voiceDomain)
	}
	dialog, res, err := call(mobile)
	if err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("owned subscriber response %v, %v", res, err)
	}
	var phoneDialog *ua.Dialog
	select {
	case phoneDialog = <-arrived:
	case <-ctx.Done():
		t.Fatal("owned call did not reach registered mobile")
	}
	if bye, err := desk.Hangup(ctx, dialog); err != nil || bye == nil || bye.StatusCode != 200 {
		t.Fatalf("desk hangup: %v, %v", bye, err)
	}
	waitEnded(t, "mobile after desk hangup", phoneDialog.Ended, 2*time.Second)
	// Even a PSTN-entitled caller must keep these failures inside the IMS.
	deskAccount.PSTN = true
	if err := a.A.Users.Put(deskAccount); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		num  string
		code int
	}{{unknownToHSS, 404}, {inactive, 480}} {
		_, res, err := call(tc.num)
		if err == nil || res == nil || res.StatusCode != tc.code {
			t.Fatalf("local failure: got %v, %v; want %d", res, err, tc.code)
		}
	}
	if inv := carrier.lastInvite(); inv != nil {
		t.Fatal("owned or inactive subscriber escaped to carrier")
	}
	dialog, res, err = call(external)
	if err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("external control: %v, %v", res, err)
	}
	inv := carrier.lastInvite()
	if inv == nil || !strings.Contains(inv.RequestURI, external) {
		t.Fatal("external control did not reach carrier")
	}
	if _, err := desk.Hangup(ctx, dialog); err != nil {
		t.Fatal(err)
	}

	// Carrier's trusted trunk calls a mobile or an enabled retail number.
	// For positive calls the specific destination UA must receive INVITE and BYE.
	retail := make(chan *ua.Dialog, 4)
	desk.SetOnInvite(func(d *ua.Dialog, _ *sip.Message) (int, []byte) {
		retail <- d
		return 200, pcmaSDP(41200)
	})
	for _, ingress := range []struct{ name, address string }{{"main trunk", "127.0.0.1:26060"}, {"compatibility trunk", registrar}} {
		t.Run(ingress.name, func(t *testing.T) {
			trunk, err := ua.Listen("127.0.0.2:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(trunk.Close)
			origin, err := ua.New(trunk, ua.Config{IMSI: "441632960901", Domain: "trunk.test", Password: "fixture",
				PCSCF: netip.MustParseAddrPort(ingress.address)})
			if err != nil {
				t.Fatal(err)
			}
			origin.MediaSDP, origin.MediaPort = pcmaSDP, 41500
			for _, tc := range []struct {
				number string
				status int
				rang   <-chan *ua.Dialog
			}{{mobile, 200, arrived}, {inactive, 480, nil}, {external, 404, nil}, {"441632960109", 404, nil}, {deskNumber, 200, retail}} {
				d, res, err := origin.Call(ctx, "sip:+"+tc.number+"@"+testDomain)
				if res == nil || res.StatusCode != tc.status || (err != nil) != (tc.status != 200) {
					t.Fatalf("carrier to %s: response %v, %v; want %d", tc.number, res, err, tc.status)
				}
				if tc.rang == nil {
					continue
				}
				select {
				case recipient := <-tc.rang:
					if bye, err := origin.Hangup(ctx, d); err != nil || bye == nil || bye.StatusCode != 200 {
						t.Fatalf("carrier BYE: %v, %v", bye, err)
					}
					waitEnded(t, "registered recipient after carrier BYE", recipient.Ended, 2*time.Second)
				case <-ctx.Done():
					t.Fatal("carrier call missed its registered destination")
				}
			}
		})
	}
	select {
	case <-diverted:
		t.Fatal("carrier call reached an ineligible registered mobile")
	default:
	}
}
