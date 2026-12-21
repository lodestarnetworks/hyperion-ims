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

// TestAppServerBeside: an application server on a host the node shares
// (FreeSWITCH beside Kamailio on the edge proxy) calls subscribers back. Its
// requests to an account's number ring the phones without a challenge
// (accounts.trusted), and the S-CSCF takes its calls as from a trunk named
// by address and port, so the node's own traffic from that address is not
// mistaken for it. Only accounts flagged rated go through the rating
// program (tas.rating.for: flagged).
func TestAppServerBeside(t *testing.T) {
	carrier := newCarrier(t)
	as, err := ua.Listen("127.0.0.3:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.3: %v", err)
	}
	t.Cleanup(as.Close)
	other, err := ua.Listen("127.0.0.3:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	asAddr := as.Local().String()
	dir := t.TempDir()
	ratingLog := filepath.Join(dir, "rating.log")
	script := filepath.Join(dir, "rating")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> "+ratingLog+"\ncase \"$1\" in\n  authorize) printf 'ALLOW\\tres-1\\t0\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const plain = "441632960702"
	a, _ := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{asAddr}}
		cfg.Routing.Trunks = []config.Trunk{
			{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
				DialFormat: "e164", CLIFormat: "e164", FromDomain: "out.carrier.example", PAI: true, InboundIPs: []string{"127.0.0.2/32"}},
			{ID: "freeswitch", Name: "FreeSWITCH", Enabled: true, Address: asAddr, Transport: "udp",
				DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{asAddr}},
		}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
		cfg.TAS.Rating = config.Rating{Command: []string{script}, For: "flagged"}
	})
	for _, u := range []accounts.User{
		{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true, Rated: true},
		{Username: plain, HA1: accounts.HA1(plain, "lodestar", deskPass), Enabled: true, PSTN: true},
	} {
		if err := a.A.Users.Put(u); err != nil {
			t.Fatal(err)
		}
	}
	desk := func(user string) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
		if err != nil {
			t.Fatal(err)
		}
		u.MediaSDP, u.MediaPort = pcmaSDP, 41200
		return u
	}
	rated, plainPhone := desk(deskNumber), desk(plain)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	for _, p := range []*ua.UA{rated, plainPhone} {
		if err := p.Register(ctx, 600); err != nil {
			t.Fatalf("REGISTER: %v", err)
		}
	}
	rang := make(chan *sip.Message, 4)
	rated.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- inv; return 200, pcmaSDP(41200) })
	invite := func(from *ua.Transport, dst string, callID string) *sip.Message {
		t.Helper()
		in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + deskNumber + "@" + dst}
		in.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:lodestar-live@127.0.0.3>;tag=as1"},
			{Name: sip.HdrTo, Value: "<sip:" + deskNumber + "@" + dst + ">"}, {Name: sip.HdrCallID, Value: callID},
			{Name: sip.HdrCSeq, Value: "1 INVITE"}, {Name: sip.HdrContact, Value: "<sip:as@" + from.Local().String() + ">"}}
		in.SetBody("application/sdp", pcmaSDP(41600))
		resp, err := from.Do(ctx, in, netip.MustParseAddrPort(dst), nil)
		if err != nil {
			t.Fatalf("INVITE to %s: %v", dst, err)
		}
		return resp
	}
	hangup := func(callID string) {
		t.Helper()
		if d := rated.Dialog(callID); d == nil {
			t.Fatalf("no dialog for %s", callID)
		} else if _, err := rated.Hangup(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	// 1. The trusted application server calls the account's number at the
	// accounts listener: the phone rings, no challenge.
	if resp := invite(as, "127.0.0.1:28060", "as-1@test"); resp.StatusCode != 200 {
		t.Fatalf("trusted call: %d %s", resp.StatusCode, resp.Reason)
	}
	select {
	case <-rang:
	default:
		t.Fatal("the phone did not ring for the trusted source")
	}
	hangup("as-1@test")
	// 2. Another port on the same host is not trusted: challenged.
	if resp := invite(other, "127.0.0.1:28060", "as-2@test"); resp.StatusCode != 407 && resp.StatusCode != 401 {
		t.Fatalf("untrusted call answered %d %s", resp.StatusCode, resp.Reason)
	}
	// 3. Through the S-CSCF, the application server is the freeswitch
	// trunk (its address and port) and reaches the account.
	if resp := invite(as, "127.0.0.1:26060", "as-3@test"); resp.StatusCode != 200 {
		t.Fatalf("call from the application server through the S-CSCF: %d %s", resp.StatusCode, resp.Reason)
	}
	select {
	case <-rang:
	case <-time.After(3 * time.Second):
		t.Fatal("the phone did not ring for the S-CSCF call")
	}
	hangup("as-3@test")

	// 4. Rating only for the flagged account.
	for _, p := range []*ua.UA{plainPhone, rated} {
		dlg, res, err := p.Call(ctx, "sip:02079460000@"+voiceDomain)
		if err != nil {
			t.Fatalf("outbound call: %v %+v", err, res)
		}
		if _, err := p.Hangup(ctx, dlg); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	logb, _ := os.ReadFile(ratingLog)
	if strings.Contains(string(logb), "authorize "+plain) || !strings.Contains(string(logb), "authorize "+deskNumber+" 442079460000 ") {
		t.Fatalf("rating calls:\n%s", logb)
	}
}
