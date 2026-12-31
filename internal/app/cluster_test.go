package app

import (
	"context"
	"fmt"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// clusterNodeLog replaces the nodes' logger where a test keeps their log.
var clusterNodeLog *slog.Logger

// clusterNode starts one node of a test cluster: "edge" runs a P-CSCF,
// "core" an I-CSCF and an S-CSCF. All share the S-CSCF pool name the fake
// HSS hands out, so the HSS sees one S-CSCF.
func clusterNode(t *testing.T, hss *fakeHSS, name, site, kind string, port int, join *App, tweaks ...func(*config.Config)) *App {
	t.Helper()
	cfg := config.Default()
	old := cfg.IMS.Domain
	cfg.IMS.Domain = testDomain
	cfg.RederiveDomain(old)
	cfg.Node.Name, cfg.Node.Site = name, site
	switch kind {
	case "edge":
		cfg.Listeners = []config.Listener{{Name: "p", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port)}}
		cfg.PCSCF.Listeners = []string{"p"}
		cfg.ICSCF.Enabled, cfg.SCSCF.Enabled = false, false
		cfg.PCSCF.ICSCF = "sip:icscf.pool.test"
	case "full":
		cfg.Listeners = []config.Listener{{Name: "i", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port)},
			{Name: "s", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port+1)},
			{Name: "t", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port+2)},
			{Name: "acc", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port+3)}}
		cfg.ICSCF.Listeners, cfg.SCSCF.Listeners = []string{"i"}, []string{"s"}
		cfg.PCSCF.Enabled = false
		cfg.SCSCF.Name = "sip:scscf." + testDomain + ":26060"
		cfg.SCSCF.Diameter.OriginHost = "scscf-" + name + "." + testDomain
		cfg.ICSCF.Diameter.OriginHost = "icscf-" + name + "." + testDomain
		cfg.TAS.Enabled, cfg.TAS.Listeners = true, []string{"t"}
		cfg.TAS.Name = "sip:tas-" + name + "." + testDomain + fmt.Sprintf(":%d", port+2)
		cfg.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 40000 + (port%100)*100, PortMax: 40000 + (port%100)*100 + 99, Codecs: []string{"PCMA"}}
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 30000+(port%100)*100, 30000+(port%100)*100+99
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar",
			Name: fmt.Sprintf("sip:127.0.0.1:%d", port+3)}
	case "core":
		cfg.Listeners = []config.Listener{{Name: "i", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port)},
			{Name: "s", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port+1)}}
		cfg.ICSCF.Listeners, cfg.SCSCF.Listeners = []string{"i"}, []string{"s"}
		cfg.PCSCF.Enabled = false
		cfg.SCSCF.Name = "sip:scscf." + testDomain + ":26060"
		cfg.SCSCF.Diameter.OriginHost = "scscf-" + name + "." + testDomain
		cfg.ICSCF.Diameter.OriginHost = "icscf-" + name + "." + testDomain
	}
	cfg.PCSCF.Diameter.OriginHost = "pcscf-" + name + "." + testDomain
	cfg.Diameter.Peers = []config.DiameterPeer{{Host: "hss.test", Realm: testDomain, Address: hss.addr, Transport: "tcp", Applications: []string{"Cx"}}}
	cfg.PCSCF.Subscribe = false
	cfg.SCSCF.RegEvent = true
	cfg.Routing.OnNet = []string{"4477009"}
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Data.Dir = t.TempDir()
	cfg.Security.AdminPassword = "test"
	cfg.Cluster = config.Cluster{Enabled: true, Listen: "127.0.0.1:0",
		Pools:     config.ClusterPools{SCSCF: "scscf." + testDomain, ICSCF: "icscf.pool.test"},
		Heartbeat: config.D(100 * time.Millisecond), DeadAfter: config.D(700 * time.Millisecond), FailoverTimeout: config.D(time.Second)}
	if join == nil {
		if err := cluster.Init(filepath.Join(cfg.Data.Dir, "cluster"), "test", name); err != nil {
			t.Fatal(err)
		}
	} else {
		tok, err := cluster.NewToken(join.Cluster.Dir(), join.Cluster.Addr(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.Join(filepath.Join(cfg.Data.Dir, "cluster"), name, tok, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		cfg.Cluster.Peers = []string{join.Cluster.Addr()}
	}
	for _, f := range tweaks {
		f(cfg)
	}
	cfg.ApplyDefaults()
	log := clusterNodeLog
	if log == nil {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	a, err := New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); cancel() })
	if kind == "core" || kind == "full" {
		eventuallyApp(t, name+" Diameter", func() bool {
			for _, n := range a.DiameterNodes() {
				if n.OpenPeers() == 0 && n != a.DiameterNodes()["pcscf"] {
					return false
				}
			}
			return true
		})
	}
	// For three heartbeats a node that has just come is named last in the
	// pools, its own included. What the tests expect is the order after that.
	time.Sleep(4 * cfg.Cluster.Heartbeat.Duration)
	return a
}

func eventuallyApp(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestClusterCoreFailover: handsets register through an edge in
// Manchester, served by the Manchester core; their registrations reach the
// London core. When the Manchester core stops, calls and re-registrations
// go to London without the handsets noticing.
func TestClusterCoreFailover(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	man := clusterNode(t, hss, "man-1", "manchester", "core", 24171, nil)
	lon := clusterNode(t, hss, "lon-1", "london", "core", 24181, man)
	edge := clusterNode(t, hss, "edge-1", "manchester", "edge", 25171, man)
	for _, a := range []*App{man, lon, edge} {
		eventuallyApp(t, a.Cluster.Name()+" sees the cluster", func() bool {
			return a.Cluster.Alive("man-1") && a.Cluster.Alive("lon-1") && a.Cluster.Alive("edge-1")
		})
	}
	newUE := func(imsi string) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort("127.0.0.1:25171")})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	// Served in Manchester (the edge's site), known in London.
	if _, ok := man.S.Reg.Get("tel:+447700900101"); !ok {
		t.Fatal("alice is not registered at the Manchester core")
	}
	eventuallyApp(t, "alice's registration in London", func() bool {
		r, ok := lon.S.Reg.Get("tel:+447700900101")
		return ok && len(r.Contacts) == 1
	})
	if len(alice.ServiceRoute) == 0 || !strings.Contains(alice.ServiceRoute[0], "scscf."+testDomain) {
		t.Fatalf("Service-Route should name the S-CSCF pool: %v", alice.ServiceRoute)
	}
	call := func(label string) string {
		t.Helper()
		dlg, res, err := bob.Call(ctx, "tel:+447700900101")
		if err != nil {
			t.Fatalf("%s: %v %+v", label, err, res)
		}
		if bye, err := bob.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("%s BYE: %v %+v", label, err, bye)
		}
		return dlg.CallID
	}
	first := call("call through Manchester")
	if !servedBy(man, first) || servedBy(lon, first) {
		t.Fatal("the first call should be served by the Manchester core only")
	}
	// Manchester goes down.
	man.Close()
	eventuallyApp(t, "Manchester seen gone", func() bool { return !edge.Cluster.Alive("man-1") && !lon.Cluster.Alive("man-1") })
	second := call("call after Manchester stopped")
	if !servedBy(lon, second) {
		t.Fatal("the call after the failure should be served in London")
	}
	// Re-registration lands in London with the registration it already has.
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatalf("re-register after failover: %v", err)
	}
	if r, ok := lon.S.Reg.Get("tel:+447700900101"); !ok || len(r.Contacts) != 1 {
		t.Fatalf("alice in London after re-registering: %+v %v", r, ok)
	}
	// The cluster's view.
	st := edge.Cluster.Status()
	states := map[string]string{}
	for _, m := range st.Members {
		states[m.Name] = m.State
	}
	if states["lon-1"] != "alive" || states["man-1"] == "alive" {
		t.Fatalf("edge's view: %v", states)
	}
}

func servedBy(a *App, callID string) bool {
	for _, c := range a.Calls.Recent(50, "") {
		if c.CallID == callID && c.Function == "scscf" {
			return true
		}
	}
	return false
}

// TestPCSCFRestoration: when the P-CSCF a handset registered through stops
// answering, a call to it makes the S-CSCF ask the HSS (SAR-Flags) to move
// the handset to another P-CSCF (TS 23.380 §5.4).
func TestPCSCFRestoration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		hss     *fakeHSS
		event   string
		restore bool
	}{
		{"supported", &fakeHSS{restoreFeature: true}, "reg.pcscf_restoration", true},
		{"old HSS", &fakeHSS{}, "reg.pcscf_restoration_unavailable", false},
		{"serving node unsupported", &fakeHSS{restoreFeature: true, restoreServingUnsupported: true}, "reg.pcscf_restoration_rejected", false},
		{"multiple private identities", &fakeHSS{restoreFeature: true, restoreSecondIMPI: true}, "reg.pcscf_restoration_unavailable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hss := tc.hss
			hss.start(t)
			// Only Alice's P-CSCF should fail here. A transient loss of a
			// pool member must not turn Bob's first hop into a resolution
			// failure. TestClusterCoreFailover exercises named service routes.
			const interrogating = "sip:127.0.0.1:24191"
			serving := netip.MustParseAddrPort("127.0.0.1:24192")
			pinCore := func(c *config.Config) { c.PCSCF.ICSCF = interrogating }
			core := clusterNode(t, hss, "core-1", "leeds", "core", 24191, nil, func(c *config.Config) {
				c.SCSCF.Name = "sip:" + serving.String()
				c.SCSCF.ICSCF = interrogating
				c.Timers.NoResponse = config.D(2 * time.Second)
			})
			edgeA := clusterNode(t, hss, "edge-a", "leeds", "edge", 25191, core, pinCore)
			edgeB := clusterNode(t, hss, "edge-b", "leeds", "edge", 25195, core, pinCore, func(c *config.Config) {
				c.PCSCF.Media = "builtin"
				c.Media.Builtin.Address = "127.0.0.1"
				c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 33300, 33399
			})
			for _, a := range []*App{edgeA, edgeB} {
				eventuallyApp(t, a.Cluster.Name()+" joined", func() bool { return a.Cluster.Alive("core-1") })
			}
			ue := func(imsi string, pcscf string) *ua.UA {
				tr, err := ua.Listen("127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(tr.Close)
				u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort(pcscf)})
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			alice, bob := ue("001010000000001", "127.0.0.1:25191"), ue("001010000000002", "127.0.0.1:25195")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			for _, u := range []*ua.UA{alice, bob} {
				if err := u.Register(ctx, 600); err != nil {
					t.Fatalf("register %s: %v", u.IMPU, err)
				}
			}
			requireHop := func(label string, routes []string, want netip.AddrPort) {
				t.Helper()
				if len(routes) != 1 {
					t.Fatalf("%s has %d hops, want one", label, len(routes))
				}
				hop, err := sip.ParseAddr(routes[0])
				if err != nil || hop.URI.Scheme != "sip" || hop.URI.HostAddr() != want.Addr().String() ||
					hop.URI.Port != int(want.Port()) || !hop.URI.HasParam("lr") ||
					(hop.URI.Transport() != "" && !strings.EqualFold(hop.URI.Transport(), "udp")) {
					t.Fatalf("%s must be a numeric UDP route to %v", label, want)
				}
			}
			requireHop("Bob's service route", bob.ServiceRoute, serving)
			binding, ok := core.S.Reg.Get(alice.IMPU)
			if !ok || len(binding.Contacts) != 1 {
				t.Fatal("expected one contact for Alice before edge loss")
			}
			requireHop("Alice's registered path", binding.Contacts[0].Path, alice.Cfg.PCSCF)
			edgeA.Close() // alice's P-CSCF goes away
			// A node that has said goodbye is not waited for (txn.SetGone).
			failures := func() uint64 { return core.TL.Stats.Timeouts.Load() + core.TL.Stats.PeerGone.Load() }
			before := failures()
			if _, res, err := bob.Call(ctx, "tel:+447700900101"); err == nil || res == nil || res.StatusCode != 408 {
				t.Fatalf("expected 408 for dead P-CSCF: %v %+v", err, res)
			}
			eventuallyApp(t, tc.event, func() bool {
				for _, ev := range core.Env.Events.Recent(50, "", "") {
					if ev.Type == tc.event {
						return true
					}
				}
				return false
			})
			// Only the dead P-CSCF should fail to answer. The co-located
			// I-CSCF and terminating S-CSCF have to pass the failure
			// upstream instead of racing the terminal hop with CANCEL.
			if delta := failures() - before; delta != 1 {
				t.Fatalf("one unreachable P-CSCF caused %d failures at the core", delta)
			}
			eventuallyApp(t, "release of failed call legs and media", func() bool {
				relay := edgeB.relay.Load()
				return relay != nil && len(relay.Sessions()) == 0 && edgeB.Calls.LiveCount() == 0 && core.Calls.LiveCount() == 0
			})
			hss.mu.Lock()
			defer hss.mu.Unlock()
			var probes, flagged int
			for i, sat := range hss.sars {
				if sat == 0 && hss.flags[i] == 0 {
					probes++
				}
				if hss.flags[i] != 0 {
					flagged++
				}
			}
			if probes != 1 {
				t.Fatalf("saw %d read-only capability probes, want one", probes)
			}
			wantFlagged := 0
			if tc.restore || hss.restoreServingUnsupported {
				wantFlagged = 1
			}
			if flagged != wantFlagged {
				t.Fatalf("saw %d restoration requests, want %d", flagged, wantFlagged)
			}
			rec, ok := core.S.Reg.Get(alice.IMPU)
			if !ok || (rec.State == "unregistered") != tc.restore || (len(rec.Contacts) == 0) != tc.restore {
				t.Fatalf("unexpected registration after restoration: present %t", ok)
			}
			bobRec, ok := core.S.Reg.Get(bob.IMPU)
			if !ok || len(bobRec.Contacts) != 1 || bobRec.State != "registered" {
				t.Fatal("unrelated UE registration changed")
			}
		})
	}
}

// TestClusterAccountsAndServices: an account made at one node works at
// every node; a desk phone registered in York is rung when its number is
// called from a phone registered in Bristol; service settings, voicemail
// and flood-guard bans reach the other node.
func TestClusterAccountsAndServices(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	york := clusterNode(t, hss, "york-1", "york", "full", 24310, nil)
	bristol := clusterNode(t, hss, "bristol-1", "bristol", "full", 24320, york)
	eventuallyApp(t, "the two nodes linked", func() bool { return york.Cluster.Alive("bristol-1") && bristol.Cluster.Alive("york-1") })
	for _, u := range []accounts.User{
		{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true},
		{Username: deskNoPSTN, HA1: accounts.HA1(deskNoPSTN, "lodestar", deskPass), Enabled: true},
	} {
		if err := york.A.Users.Put(u); err != nil {
			t.Fatal(err)
		}
	}
	eventuallyApp(t, "accounts at Bristol", func() bool {
		_, a := bristol.A.Users.Get(deskNumber)
		_, b := bristol.A.Users.Get(deskNoPSTN)
		return a && b
	})
	desk := func(user string, port int) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass,
			PCSCF: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))})
		if err != nil {
			t.Fatal(err)
		}
		u.MediaSDP, u.MediaPort = pcmaSDP, 41300+port%100
		return u
	}
	inYork, inBristol := desk(deskNumber, 24313), desk(deskNoPSTN, 24323)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, p := range []*ua.UA{inYork, inBristol} {
		if err := p.Register(ctx, 600); err != nil {
			t.Fatalf("desk phone REGISTER: %v", err)
		}
	}
	eventuallyApp(t, "Bristol knows where the York phone is", func() bool {
		return len(bristol.A.RemoteNodes(deskNumber, nil)) == 1 && bristol.A.Registered(deskNumber)
	})
	// Bristol's phone calls York's: the call goes to the node holding the phone.
	dlg, res, err := inBristol.Call(ctx, "sip:"+deskNumber+"@"+voiceDomain)
	if err != nil {
		t.Fatalf("call to a phone at the other node: %v %+v", err, res)
	}
	if _, err := inBristol.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	rang := false
	for _, c := range york.Calls.Recent(20, "") {
		rang = rang || c.CallID == dlg.CallID && c.Function == "accounts" && c.Leg == "term"
	}
	if !rang {
		t.Fatal("the York node did not deliver the call to its phone")
	}
	// The same account's second phone registers at Bristol: a call rings
	// both, at both nodes.
	second := desk(deskNumber, 24323)
	second.MediaPort = 41399
	if err := second.Register(ctx, 600); err != nil {
		t.Fatalf("second phone REGISTER: %v", err)
	}
	eventuallyApp(t, "York knows the Bristol phone", func() bool { return len(york.A.RemoteNodes(deskNumber, nil)) == 1 })
	rings := make(chan string, 4)
	inYork.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		rings <- "york"
		time.Sleep(300 * time.Millisecond)
		return 200, pcmaSDP(41313)
	})
	second.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		rings <- "bristol"
		return 0, nil // rings until the other answers
	})
	dlg, res, err = inBristol.Call(ctx, "sip:"+deskNumber+"@"+voiceDomain)
	if err != nil {
		t.Fatalf("call to a phone registered at two nodes: %v %+v", err, res)
	}
	got := map[string]bool{}
	for len(got) < 2 {
		select {
		case w := <-rings:
			got[w] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("only %v rang", got)
		}
	}
	if _, err := inBristol.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	// Service settings and voicemail.
	if err := york.T.Store.Set("447700900101", tas.Services{OIR: "off", Forwarding: tas.Forwarding{Unconditional: "+447700900102"}}); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "services at Bristol", func() bool {
		v, ok := bristol.T.Store.Export("447700900101")
		return ok && v.Forwarding.Unconditional == "+447700900102"
	})
	pcm := make([]int16, 8000)
	if err := york.T.Boxes.Add("447700900101", tas.Message{From: "+447700900102"}, mrf.Audio{Rate: 8000, PCM: pcm}, 0); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "voicemail at Bristol", func() bool {
		msgs := bristol.T.Boxes.List("447700900101")
		if len(msgs) != 1 {
			return false
		}
		a, err := bristol.T.Boxes.Audio("447700900101", msgs[0].ID)
		return err == nil && len(a.PCM) == 8000
	})
	id := bristol.T.Boxes.List("447700900101")[0].ID
	bristol.T.Boxes.MarkHeard("447700900101", id)
	eventuallyApp(t, "heard at York", func() bool {
		m, ok := york.T.Boxes.Message("447700900101", id)
		return ok && !m.New
	})
	if err := york.T.Boxes.Delete("447700900101", id); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "deleted at Bristol", func() bool { return len(bristol.T.Boxes.List("447700900101")) == 0 })
	// A ban at one node applies at the other.
	ip := netip.MustParseAddr("192.0.2.66")
	york.clusterBanned(ip, time.Now().Add(time.Minute), "rate")
	eventuallyApp(t, "ban at Bristol", func() bool {
		for _, b := range bristol.Engine.Guard.Load().Bans() {
			if b.Address == ip.String() {
				return true
			}
		}
		return false
	})
	// Deleting an account removes it everywhere.
	if err := bristol.A.Users.Delete(deskNoPSTN); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "account deleted at York", func() bool { _, ok := york.A.Users.Get(deskNoPSTN); return !ok })
}

// TestClusterCallSurvivesCoreFailover: a call set up through the
// Manchester core carries on when Manchester stops. The S-CSCF recorded
// its route with the pool's name, so the call's later requests (an INFO,
// then the BYE) reach London, which picks up the leg Manchester shared and
// closes its record.
func TestClusterCallSurvivesCoreFailover(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	man := clusterNode(t, hss, "man-1", "manchester", "core", 24371, nil)
	lon := clusterNode(t, hss, "lon-1", "london", "core", 24381, man)
	edge := clusterNode(t, hss, "edge-1", "manchester", "edge", 25371, man)
	for _, a := range []*App{man, lon, edge} {
		eventuallyApp(t, a.Cluster.Name()+" sees the cluster", func() bool {
			return a.Cluster.Alive("man-1") && a.Cluster.Alive("lon-1") && a.Cluster.Alive("edge-1")
		})
	}
	newUE := func(imsi string) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort("127.0.0.1:25371")})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	infos, byes := make(chan string, 4), make(chan struct{}, 4)
	alice.SetHooks(func(m *sip.Message) { infos <- string(m.Body) }, func(m *sip.Message) { byes <- struct{}{} })
	dlg, res, err := bob.Call(ctx, "tel:+447700900101")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	rr := strings.Join(res.Values(sip.HdrRecordRoute), ", ")
	if !strings.Contains(rr, "scscf."+testDomain+":26060") || strings.Contains(rr, ":24372") {
		t.Fatalf("the S-CSCF must record-route with the pool's name: %s", rr)
	}
	if !servedBy(man, dlg.CallID) && func() bool {
		for _, c := range man.Calls.Live() {
			if c.CallID == dlg.CallID {
				return false
			}
		}
		return true
	}() {
		t.Fatal("the call should be set up through Manchester")
	}
	eventuallyApp(t, "the answered leg shared with London", func() bool {
		for _, it := range lon.Cluster.Items(NSDlg) {
			if strings.Contains(it.Key, dlg.CallID) && !it.Del {
				return true
			}
		}
		return false
	})
	man.Close()
	eventuallyApp(t, "Manchester seen gone", func() bool { return !edge.Cluster.Alive("man-1") && !lon.Cluster.Alive("man-1") })
	// Mid-call request: through London.
	if r, err := bob.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n")); err != nil || r.StatusCode != 200 {
		t.Fatalf("INFO after the failover: %v %+v", err, r)
	}
	select {
	case b := <-infos:
		if !strings.Contains(b, "Signal=5") {
			t.Fatalf("INFO body %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("alice did not get the INFO")
	}
	// The end of the call.
	if bye, err := bob.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE after the failover: %v %+v", err, bye)
	}
	select {
	case <-byes:
	case <-time.After(3 * time.Second):
		t.Fatal("alice did not get the BYE")
	}
	if !servedBy(lon, dlg.CallID) {
		t.Fatal("London did not close the call's record")
	}
	for _, c := range lon.Calls.Recent(20, "") {
		if c.CallID == dlg.CallID && (c.State != "ended" || c.Answered.IsZero() || c.Duration <= 0) {
			t.Fatalf("London's record: %+v", c)
		}
	}
}
