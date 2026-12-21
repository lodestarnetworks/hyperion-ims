package app

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// startEmergency runs the IMS with the application server, online
// charging, SIP accounts and two emergency trunks: the first refuses
// calls, the second answers. pcscfDetect turns on the P-CSCF's own
// emergency detection.
func startEmergency(t *testing.T, trunks []string, pcscfDetect bool) (*App, *fakeHSS, *fakeCarrier, *fakeCarrier, func(imsi string) (*ua.UA, *net.UDPConn)) {
	t.Helper()
	dead, live := newCarrier(t), newCarrier(t)
	dead.set(nil, 0)
	dead.mu.Lock()
	dead.reject = 503
	dead.mu.Unlock()
	dir := t.TempDir()
	script := filepath.Join(dir, "rating")
	_ = os.WriteFile(script, []byte("#!/bin/sh\ncase \"$1\" in\n  authorize) printf 'DENY\\tno_credit\\n' ;;\n  *) echo OK ;;\nesac\n"), 0o755)
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Ro"}
		cfg.SCSCF.Charging.Enabled, cfg.SCSCF.Charging.Scope = true, "all"
		cfg.PCSCF.Emergency.Enabled = pcscfDetect
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:27060"},
			config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.TAS.Enabled, cfg.TAS.Listeners = true, []string{"t"}
		cfg.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 46000, PortMax: 46999, Codecs: []string{"PCMA"}}
		cfg.TAS.Rating = config.Rating{Command: []string{script}}
		cfg.Accounts = config.Accounts{Enabled: true, BlockRatedForwarding: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
		cfg.Routing.Trunks = []config.Trunk{
			{ID: "dead", Name: "Emergency A", Enabled: true, Address: dead.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164", Privacy: true},
			{ID: "live", Name: "Emergency B", Enabled: true, Address: live.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164", Privacy: true,
				InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Emergency.Trunks = trunks
	})
	if a.T == nil || a.A == nil {
		t.Fatal("the application server or SIP accounts did not start")
	}
	return a, hss, dead, live, func(imsi string) (*ua.UA, *net.UDPConn) {
		u := newUE(imsi)
		rtp := rtpSocket(t)
		u.MediaPort = rtp.LocalAddr().(*net.UDPAddr).Port
		u.MediaSDP = pcmaSDP
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", imsi, err)
		}
		return u, rtp
	}
}

// deskPhone registers a SIP account's phone (no PSTN access).
func deskPhone(t *testing.T, a *App) *ua.UA {
	t.Helper()
	if err := a.A.Users.Put(accounts.User{Username: deskNoPSTN, HA1: accounts.HA1(deskNoPSTN, "lodestar", deskPass), Enabled: true, Rated: true}); err != nil {
		t.Fatal(err)
	}
	tr, _ := ua.Listen("127.0.0.1:0")
	t.Cleanup(tr.Close)
	desk, _ := ua.New(tr, ua.Config{IMSI: deskNoPSTN, Username: deskNoPSTN, Domain: voiceDomain, Password: deskPass,
		PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
	desk.MediaSDP, desk.MediaPort = pcmaSDP, 41210
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := desk.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	return desk
}

// sentElsewhere checks a handset's emergency call was answered 380 with
// the emergency type and no request to register for emergencies here.
func sentElsewhere(t *testing.T, what string, res *sip.Message) {
	t.Helper()
	if res == nil || res.StatusCode != 380 || !strings.Contains(string(res.Body), "<type>emergency</type>") ||
		strings.Contains(string(res.Body), "emergency-registration") {
		t.Fatalf("%s: want 380 to another network, got %+v", what, res)
	}
}

// TestEmergencyCalls: handsets are not offered emergency calls (they place
// them on another network), while a Home Voice phone with neither PSTN
// access nor credit, and caller ID withheld, reaches the emergency trunk
// with its number and without charging; the emergency service can then
// call it back past barring.
func TestEmergencyCalls(t *testing.T) {
	emergencyScenario(t, false)
}

// Fill the normal UDP transaction budget with real authenticated
// registrations. Then verify the full routing scenario over the wire.
func TestEmergencyDuringAdmissionPressure(t *testing.T) {
	emergencyScenario(t, true)
}

func emergencyScenario(t *testing.T, pressure bool) {
	a, hss, dead, live, newUE := startEmergency(t, []string{"dead", "live"}, true)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	desk := deskPhone(t, a)
	setServices(t, a, deskNoPSTN, func(s *tas.Services) {
		s.OIR = "permanent"
		s.Barring.AllIncoming = true
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if pressure {
		cfg := *a.Env.Cfg()
		cfg.Admission.Server = 512
		a.applyGuard(&cfg)
		for i := 0; i < 520; i++ {
			if err := desk.Register(ctx, 600); err != nil {
				break
			}
		}
		if _, resp, err := desk.Call(ctx, "sip:02079460000@"+voiceDomain); err == nil || resp == nil || resp.StatusCode != 503 {
			t.Fatalf("normal call did not receive overload response: %v %v", resp, err)
		}
		saturated := false
		for _, x := range a.TL.Usage() {
			if x.Resource == "server" && x.Class == "ordinary" && x.Used == x.Max && x.Refused > 0 {
				saturated = true
			}
		}
		if !saturated {
			t.Fatalf("no admission pressure: %+v", a.TL.Usage())
		}
	}
	for _, c := range []struct {
		who    *ua.UA
		target string
	}{{alice, "urn:service:sos"}, {bob, "sip:112@" + testDomain + ";user=phone"}} {
		_, res, err := c.who.Call(ctx, c.target)
		if err == nil {
			t.Fatalf("%s: a handset's emergency call was connected", c.target)
		}
		sentElsewhere(t, c.target, res)
		if pai := res.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, "sip:term@") {
			t.Fatalf("%s: the 380 does not assert the P-CSCF's Path: %q", c.target, pai)
		}
	}
	if live.lastInvite() != nil || dead.lastInvite() != nil {
		t.Fatal("a handset's emergency call reached an emergency trunk")
	}
	ccrs := func() int { hss.mu.Lock(); defer hss.mu.Unlock(); return len(hss.ccrs) }
	before := ccrs()
	dlg, res, err := desk.Call(ctx, "sip:999@"+voiceDomain)
	if err != nil {
		t.Fatalf("Home Voice 999: %v %+v", err, res)
	}
	inv := live.lastInvite()
	if inv == nil || !strings.HasPrefix(inv.RequestURI, "sip:999@") {
		t.Fatalf("the emergency trunk got %v", inv)
	}
	if f := inv.Get(sip.HdrFrom); !strings.Contains(f, deskNoPSTN) || strings.Contains(strings.ToLower(f), "anonymous") {
		t.Fatalf("caller ID to the emergency trunk: %q", f)
	}
	if dead.lastInvite() == nil {
		t.Fatal("the first emergency trunk was not tried")
	}
	if n := ccrs(); n != before {
		t.Fatalf("the emergency call was charged: %d credit control requests", n-before)
	}
	if _, err := desk.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	// The emergency service calls back: all incoming calls are barred, but
	// the callback window lets it through.
	rang := make(chan struct{}, 1)
	desk.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		rang <- struct{}{}
		return 200, pcmaSDP(41210)
	})
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + deskNoPSTN + "@127.0.0.1:26060"}
	in.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:999@psap.example>;tag=cb1"},
		{Name: sip.HdrTo, Value: "<sip:" + deskNoPSTN + "@carrier.example>"}, {Name: sip.HdrCallID, Value: "psap-callback@carrier"},
		{Name: sip.HdrCSeq, Value: "1 INVITE"}, {Name: sip.HdrContact, Value: "<sip:psap@" + live.tr.Local().String() + ">"}}
	in.SetBody("application/sdp", pcmaSDP(41500))
	if resp, err := live.tr.Do(ctx, in, netip.MustParseAddrPort("127.0.0.1:26060"), nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("callback: %v %+v", err, resp)
	}
	select {
	case <-rang:
	default:
		t.Fatal("the callback did not reach the desk phone")
	}
	if pressure {
		for _, x := range a.TL.Usage() {
			if x.Resource == "server" && x.Class == "emergency" && (x.Used == 0 || x.Refused != 0) {
				t.Fatalf("emergency reserve: %+v", x)
			}
		}
	}
	var b strings.Builder
	a.Env.M.Reg.WriteProm(&b)
	if !strings.Contains(b.String(), `ims_emergency_calls_total{result="answered"} 1`) {
		t.Fatalf("metrics:\n%s", grepLines(b.String(), "emergency"))
	}
}

// TestEmergencyWithoutRoute: a handset's 999 is sent to another network
// by the S-CSCF too (the P-CSCF's detection off); with no emergency trunk
// a Home Voice 999 fails at once, loudly.
func TestEmergencyWithoutRoute(t *testing.T) {
	a, _, _, _, newUE := startEmergency(t, nil, false)
	alice, _ := newUE("001010000000001")
	desk := deskPhone(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, res, _ := alice.Call(ctx, "sip:999@"+testDomain+";user=phone")
	sentElsewhere(t, "handset 999", res)
	if _, res, err := desk.Call(ctx, "sip:999@"+voiceDomain); err == nil || res == nil || res.StatusCode != 503 {
		t.Fatalf("expected 503, got %v %+v", err, res)
	}
	found := false
	for _, ev := range a.Env.Events.Recent(50, "", "") {
		found = found || ev.Type == "call.emergency_failed"
	}
	if !found {
		t.Fatal("no call.emergency_failed event")
	}
	for _, c := range a.Checks() {
		if c.ID == "emergency" && c.Status != "fail" {
			t.Fatalf("emergency check: %+v", c)
		}
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
