package app

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
)

const edgeVIP = "192.0.2.10"

// testEdge is a node with nothing but a P-CSCF whose phones go with its address.
// It is started with phones on its disk.
func testEdge(t *testing.T, name string, join *cluster.Cluster, phones ...string) *App {
	t.Helper()
	return configuredEdge(t, name, join, nil, phones...)
}

func configuredEdge(t *testing.T, name string, join *cluster.Cluster, adjust func(*config.Config), phones ...string) *App {
	t.Helper()
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.Node.Name, cfg.Node.Site = name, name
	cfg.Listeners = []config.Listener{{Name: "p", Proto: "udp", Address: edgeVIP + ":5060"}}
	cfg.PCSCF.Listeners, cfg.PCSCF.Subscribe = []string{"p"}, false
	cfg.Cluster.Enabled, cfg.Cluster.RecoverMobileCalls = true, true
	cfg.Cluster.Floating = []config.FloatingAddress{{Address: edgeVIP + "/24", Interface: "eth9"}}
	if adjust != nil {
		adjust(cfg)
	}
	cfg.ApplyDefaults()
	dir := cfg.ClusterDir()
	opt := cluster.Options{Dir: dir, Node: name, Listen: "127.0.0.1:0", Heartbeat: 50 * time.Millisecond, DeadAfter: 500 * time.Millisecond, Log: slog.New(slog.DiscardHandler)}
	if join == nil {
		if err := cluster.Init(dir, "test", name); err != nil {
			t.Fatal(err)
		}
	} else {
		tok, err := cluster.NewToken(join.Dir(), join.Addr(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.Join(dir, name, tok, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		opt.Peers = []string{join.Addr()}
	}
	a := &App{Log: opt.Log, Env: core.NewEnv(cfg, opt.Log, nil, events.NewBus(64), nil)}
	a.P = pcscf.New(a.Env, diameter.NewNode(diameter.Config{Logger: opt.Log}), nil)
	if err := a.shareEdge(cfg); err != nil {
		t.Fatal(err)
	}
	var saved []map[string]any
	for i, impi := range phones {
		src := fmt.Sprintf("198.51.100.%d:5060", i+1)
		saved = append(saved, map[string]any{"contact": "sip:" + strings.TrimSuffix(impi, "@ims.test") + "@" + src, "source": src, "proto": "UDP", "impi": impi,
			"impus": []string{"sip:" + impi}, "expires": time.Now().Add(time.Hour), "registered": time.Now(), "refreshed": time.Now()})
	}
	path := filepath.Join(cfg.Data.Dir, "pcscf-ues.json")
	b, _ := json.Marshal(saved)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	a.P.Start(path)
	cl, err := cluster.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	a.Cluster = cl
	cl.SetLocal([]string{"pcscf"}, nil, []string{a.edge.phones.ns, a.edge.calls.ns}, "")
	a.edge.start(cl)
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Stop(); a.P.Stop(path) })
	return a
}

// TestEdgePhonesShared: the phones of the node that has the address reach the
// nodes that stand by, also one that starts later. What they get names nobody,
// can be read with the cluster's secret alone and in no other place, and is not
// on any disk. A node without the option, or at another address, gets nothing.
func TestEdgePhonesShared(t *testing.T) {
	a := testEdge(t, "edge-a", nil, "alice@ims.test", "bob@ims.test")
	b := testEdge(t, "edge-b", a.Cluster)
	other := joinCluster(t, a.Cluster, "core") // of an earlier version: it takes everything it is offered
	other.SetLocal([]string{"scscf"}, nil, []string{NSReg}, "")
	eventuallyApp(t, "the nodes to see each other", func() bool { return a.Cluster.Alive("edge-b") && a.Cluster.Alive("core") })
	time.Sleep(300 * time.Millisecond) // what the third wants comes with its heartbeats
	if n, _ := a.P.Count(); n != 0 || b.P.StandbyPhones() != 0 {
		t.Fatalf("phones known before anybody has the address: %d, %d copies elsewhere", n, b.P.StandbyPhones())
	}
	a.P.TakePhones(0)
	a.P.ServePhones()
	eventuallyApp(t, "the copies at the node that stands by", func() bool { return b.P.StandbyPhones() == 2 })
	c := testEdge(t, "edge-c", a.Cluster)
	eventuallyApp(t, "the copies at a node that starts later", func() bool { return c.P.StandbyPhones() == 2 })
	for _, ns := range []string{a.edge.phones.ns, a.edge.calls.ns, nsPhones} {
		if n := len(other.Items(ns)); n != 0 {
			t.Errorf("%d records at a node that has nothing to do with the address", n)
		}
	}
	items := b.Cluster.Items(b.edge.phones.ns)
	if len(items) != 2 {
		t.Fatalf("%d records", len(items))
	}
	for _, it := range items {
		if raw, _ := json.Marshal(it); strings.Contains(string(raw), "alice") || strings.Contains(string(raw), "bob") || strings.Contains(string(raw), "198.51.100") {
			t.Errorf("a record says whose it is: %s", raw)
		}
		if _, err := b.edge.keep(it); err != nil {
			t.Error(err)
		}
		swapped := it
		swapped.Key = items[0].Key
		if swapped.Key == it.Key {
			swapped.Key = items[1].Key
		}
		if _, err := b.edge.keep(swapped); err == nil {
			t.Error("a record is good under another name")
		}
		if len(it.Data) > 500 {
			t.Errorf("a record of %d bytes", len(it.Data))
		}
		elsewhere := edgeRecords{ns: nsPhones + "192.0.2.11", seal: b.edge.phones.seal}
		if _, err := elsewhere.unsealed(it); err == nil {
			t.Error("a record is good for another address")
		}
	}
	stranger := testEdge(t, "stranger", nil)
	for _, it := range append(items, cluster.Item{Key: "x", Data: json.RawMessage(`"AAAA"`)}, cluster.Item{Key: "x", Data: json.RawMessage(`{}`)}) {
		if _, err := stranger.edge.keep(it); err == nil {
			t.Error("a record was read without the cluster's secret, or without a seal")
		}
	}
	if n := stranger.P.StandbyPhones(); n != 0 {
		t.Errorf("%d phones kept from another cluster", n)
	}

	// The holder is gone. The next one has the phones, and shares what is new.
	a.Cluster.Stop()
	if _, n := b.P.TakePhones(0); n != 2 {
		t.Errorf("%d phones taken over", n)
	}
	b.Cluster.Stop()
	for _, dir := range []string{a.Cluster.Dir(), b.Cluster.Dir()} {
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if raw, _ := os.ReadFile(path); err == nil && !d.IsDir() && (strings.Contains(string(raw), cluster.InMemory) || strings.Contains(string(raw), items[0].Key)) {
				t.Errorf("records of phones in %s", path)
			}
			return nil
		})
	}
}

// TestEarlierRouteKeyShared: an edge tells the others the key it signed its
// phones' routes with before they shared one, and until when that counts.
func TestEarlierRouteKeyShared(t *testing.T) {
	a := testEdge(t, "edge-a", nil)
	key, until := [32]byte{3: 9}, time.Now().Add(time.Hour)
	a.P.AcceptRouteKey("", key, until) // from its disk
	a.edge.start(a.Cluster)
	b := testEdge(t, "edge-b", a.Cluster)
	eventuallyApp(t, "the key", func() bool { it, ok := b.Cluster.Get(b.edge.phones.ns, routeKeyItem+"edge-a"); return ok && !it.Del })
	it, _ := b.Cluster.Get(b.edge.phones.ns, routeKeyItem+"edge-a")
	if strings.Contains(string(it.Data), "AAAACQ") { // the key as it is
		t.Error("the key is not sealed")
	}
	if again, err := b.edge.keep(it); again || err != nil || b.P.StandbyPhones() != 0 {
		t.Errorf("%v %v", again, err)
	}
	if _, _, own := b.P.EarlierRouteKey(); own {
		t.Error("another node's key is taken for this one's")
	}
	if it.Exp != until.UnixNano() {
		t.Errorf("the key goes at %v, want %v", time.Unix(0, it.Exp), until)
	}

	// The version before sent it as it started, without an end. It gets one here. (The
	// node has no name, so that the key can be looked at as if it were this one's.)
	at := time.Now().AddDate(0, 0, -2)
	old := cluster.Item{NS: it.NS, Key: routeKeyItem, Rev: at.UnixNano()}
	var err error
	if old.Data, err = json.Marshal(b.edge.phones.sealed(old.Key, key[:])); err != nil {
		t.Fatal(err)
	}
	if _, err := b.edge.keep(old); err != nil {
		t.Fatal(err)
	}
	if k, end, ok := b.P.EarlierRouteKey(); !ok || k != key || !end.Equal(b.P.RouteKeyEnd(at)) {
		t.Errorf("a key without an end counts: %v, until %v, want %v", ok, end, b.P.RouteKeyEnd(at))
	}
}

// TestPhonesGoWithTheElection: the phones come with the address and go with it,
// whichever way it goes, and not before it is won.
func TestPhonesGoWithTheElection(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := testEdge(t, "n1", nil, "alice@ims.test")
	a.float = newFloating(a.Env.Cfg())
	a.float.deadAfter = time.Minute
	vip := netip.MustParseAddr(edgeVIP)
	self := func() cluster.Member { return member("n1", true, a.float.holds(vip), 100) }
	phones := func() int { n, _ := a.P.Count(); return n }
	check := func(what string, held bool, want int) {
		t.Helper()
		if a.float.holds(vip) != held || phones() != want {
			t.Errorf("%s: the address is here: %v, %d phones known, want %v and %d", what, a.float.holds(vip), phones(), held, want)
		}
	}
	other := member("n2", false, true, 200)
	other.Floating[0].Since = time.Now().Add(time.Hour).UnixNano() // its clock is fast
	fi.set(func(fi *fakeInterface) { fi.broken = fmt.Errorf("no such device") })
	a.electAmong("n1", []cluster.Member{self()})
	check("the address could not be put on the interface", false, 0)
	fi.set(func(fi *fakeInterface) { fi.broken = nil })
	a.electAmong("n1", []cluster.Member{self()})
	check("elected", true, 1)
	if since := a.float.claims()[0].Since; since == 0 || since > time.Now().UnixNano() {
		t.Errorf("claims the address since %d", since)
	}
	a.electAmong("n1", []cluster.Member{self(), other})
	check("another holder that outranks this node", false, 0)
	if a.P.StandbyPhones() != 1 {
		t.Error("the phone was not kept as a copy")
	}
	gone := other
	gone.State = "dead"
	a.electAmong("n1", []cluster.Member{self(), gone})
	check("that one has gone", true, 1)
	if since := a.float.claims()[0].Since; since <= other.Floating[0].Since {
		t.Errorf("claims the address since %d, which is before the last holder", since)
	}
	close(a.float.stop) // the node stops
	a.dropFloating(failover.Address{Prefix: netip.MustParsePrefix(edgeVIP + "/24"), Interface: "eth9"})
	check("stopping", false, 0)
}

// TestPhonesHandoverCheck: the console says whether another node can take the
// phones over, and what is missing where one stands by and cannot.
func TestPhonesHandoverCheck(t *testing.T) {
	a := testEdge(t, "n1", nil)
	m := func(name string, change func(m *cluster.Member)) cluster.Member {
		m := cluster.Member{Name: name, State: "alive", Wants: []string{NSCfg, a.edge.phones.ns, a.edge.calls.ns}, SIP: map[string][]string{"pcscf": {"tcp:" + edgeVIP + ":5060", "udp:" + edgeVIP + ":5060"}},
			Floating: []failover.Claim{{Address: edgeVIP}}, SPIs: "4096-8192"}
		if change != nil {
			change(&m)
		}
		return m
	}
	self := m("n1", func(m *cluster.Member) { m.Self = true })
	behind := func(by int, held bool) func(m *cluster.Member) {
		return func(m *cluster.Member) { m.Floating[0].Behind, m.Floating[0].Held = by, held }
	}
	for _, tc := range []struct {
		name, status, says string
		others             []cluster.Member
	}{
		{"alone", "warn", "No other node", nil},
		{"waiting for a permit", "warn", "Address control is enabled on n2", []cluster.Member{m("n2", func(m *cluster.Member) { m.Floating[0].Permit = permitWaiting; m.Floating[0].Waiting = true })}},
		{"with one that has just started", "warn", "yet. Still catching up: n2.", []cluster.Member{m("n2", behind(failover.LacksMany, false))}},
		{"with one that is ready and one that has just started", "ok", "n2 can take " + edgeVIP + " over with its phones and their calls. Still catching up: n3.", []cluster.Member{m("n2", nil), m("n3", behind(failover.LacksMany, false))}},
		{"with one that lacks a phone", "ok", "n2 can take", []cluster.Member{m("n2", behind(failover.LacksFew, false))}},
		{"with a holder that has just started", "ok", "n2 can take", []cluster.Member{m("n2", behind(failover.LacksMany, true))}},
		{"with one that is ready", "ok", "n2 can take", []cluster.Member{m("n2", nil), m("core", func(m *cluster.Member) { m.Floating = nil })}},
		{"with one that has stopped", "warn", "No other node", []cluster.Member{m("n2", func(m *cluster.Member) { m.State = "dead" })}},
		{"with one of an earlier version", "fail", "n3 does not keep its phones", []cluster.Member{m("n2", nil), m("n3", func(m *cluster.Member) { m.Wants = []string{NSCfg, NSMedia} })}},
		{"with one of the version before", "fail", "n2 keeps its phones but not their calls", []cluster.Member{m("n2", func(m *cluster.Member) { m.Wants = []string{NSCfg, a.edge.phones.ns} })}},
		{"with one that listens elsewhere", "fail", "n2 does not listen where", []cluster.Member{m("n2", func(m *cluster.Member) { m.SIP["pcscf"] = m.SIP["pcscf"][:1] })}},
		{"with one that has other SPIs", "fail", "n2 takes SPIs from 9000-9999 and this node from 4096-8192", []cluster.Member{m("n2", func(m *cluster.Member) { m.SPIs = "9000-9999" })}},
		{"with one without IPsec", "fail", "n2 takes SPIs from nowhere", []cluster.Member{m("n2", func(m *cluster.Member) { m.SPIs = "" })}},
	} {
		if c := a.edge.check(append([]cluster.Member{self}, tc.others...)); c.Status != tc.status || !strings.Contains(c.Detail, tc.says) || (c.Hint == "") != (tc.status == "ok") {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
	// Where a PCF tells of lost bearers has to go along.
	a.P.N5 = &n5.Client{}
	for uri, want := range map[string]string{"": "ok", "http://" + edgeVIP + ":7781": "ok", "http://edge.test:7781": "ok", "http://192.0.2.11:7781": "warn"} {
		a.Env.Cfg().PCSCF.Rx.NotifyURI = uri
		if c := a.edge.check([]cluster.Member{self, m("n2", nil)}); c.Status != want || (c.Hint == "") != (want == "ok") {
			t.Errorf("notifications to %q: %+v", uri, c)
		}
	}
}
