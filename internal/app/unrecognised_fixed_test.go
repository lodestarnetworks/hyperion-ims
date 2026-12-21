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
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func TestUnrecognisedRatedHomeVoice(t *testing.T) {
	carrier := newCarrier(t)
	carrier.mu.Lock()
	carrier.reject = 404
	carrier.mu.Unlock()
	dir := t.TempDir()
	log := filepath.Join(dir, "rating.log")
	rater := filepath.Join(dir, "rating")
	if err := os.WriteFile(rater, []byte("#!/bin/sh\necho \"$@\" >> "+log+"\ncase \"$1\" in\n  authorize) printf 'ALLOW\\tgrant\\t30\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0755); err != nil {
		t.Fatal(err)
	}
	a, _ := startTAS(t, func(c *config.Config) {
		on := true
		c.TAS.BuiltinVoice = &on
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", SRTP: "off", EarlyRingback: &on}
		c.SCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 34000, 34999
		c.Routing.Trunks = []config.Trunk{{ID: "fake", Name: "Fake", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", AnchorMedia: true, DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Enabled: true, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"fake"}}}
		c.TAS.Rating = config.Rating{For: "flagged", Command: []string{rater}}
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true, Rated: true}); err != nil {
		t.Fatal(err)
	}
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	u, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
	if err != nil {
		t.Fatal(err)
	}
	rtp := rtpSocket(t)
	u.MediaSDP, u.MediaPort = pcmaSDP, portOf(rtp)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := u.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	var early *sip.Message
	u.OnProvisional = func(m *sip.Message) {
		if m.StatusCode == 183 {
			early = m
		}
	}
	_, res, err := u.Call(ctx, "sip:02079460000@"+voiceDomain)
	if err == nil || res == nil || res.StatusCode != 404 || early == nil {
		t.Fatalf("expected 183 followed by 404 got %v %+v", err, res)
	}
	dec, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	pcm, n := receiveCodec(rtp, dec, 8, 200*time.Millisecond)
	loud := 0
	for _, v := range pcm {
		if v > 800 || v < -800 {
			loud++
		}
	}
	if n < 120 || loud < 2000 {
		t.Fatalf("missing announcement %d %d", n, loud)
	}
	t.Logf("received %d PCMA packets with %d non-quiet samples", n, loud)
	eventuallyApp(t, "clean release and zero settlement", func() bool {
		raw, _ := os.ReadFile(log)
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		return len(lines) == 2 && strings.HasPrefix(lines[0], "authorize ") && strings.HasPrefix(lines[1], "complete ") && strings.HasSuffix(lines[1], " 0") && a.T.Media().Active() == 0 && a.T.Status().Calls == 0 && a.Env.Calls.LiveCount() == 0 && len(a.relay.Load().Sessions()) == 0
	})
}
