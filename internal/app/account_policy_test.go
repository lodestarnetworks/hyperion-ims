package app

import (
	"context"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// An unreachable TAS cannot silently turn a barred desk phone into an
// unrestricted trunk user. The emergency path precedes the TAS entirely.
func TestFixedPolicySurvivesUnavailableTAS(t *testing.T) {
	carrier := newCarrier(t)
	silent, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	seen := make(chan bool, 8)
	silent.SetHandler(func(m *sip.Message) {
		if m.Method == sip.MethodInvite {
			select {
			case seen <- true:
			default:
			}
		}
	})
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar", BlockRatedForwarding: true}
		c.TAS.Name = "sip:" + silent.Local().String()
		c.SCSCF.ISC.Timeout = config.D(250 * time.Millisecond)
		c.Routing.Trunks = []config.Trunk{{ID: "fake", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "outside", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"fake"}}}
		c.Emergency.Trunks = []string{"fake"}
		c.Emergency.Dial = "999"
	})
	desk := deskPhone(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	_, r, err := desk.Call(ctx, "sip:02079460001@"+voiceDomain)
	if len(seen) == 0 {
		t.Fatal("fixture did not exercise silent TAS")
	}
	if carrier.lastInvite() != nil {
		t.Fatal("barred ordinary call was routed on TAS failure")
	}
	if err == nil || r == nil || (r.StatusCode != 408 && r.StatusCode != 503) {
		t.Fatalf("missing ordinary call rejection: %v", err)
	}
	d, resp, err := desk.Call(ctx, "sip:112@"+voiceDomain)
	if err != nil || resp == nil || resp.StatusCode != 200 || carrier.lastInvite() == nil {
		t.Fatal("emergency route depended on TAS", err)
	}
	if _, err := desk.Hangup(ctx, d); err != nil {
		t.Fatal(err)
	}
}
