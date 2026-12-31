package app

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

const paired6 = "2001:db8::10"

func pairedConfig(c *config.Config) {
	c.Cluster.Floating[0].Priority = 200
	c.Cluster.Floating = append([]config.FloatingAddress{{Address: paired6 + "/64", Interface: "eth6", Priority: 200}}, c.Cluster.Floating...)
	c.Listeners = append(c.Listeners, config.Listener{Name: "v6", Proto: "udp", Address: "[" + paired6 + "]:5060"})
	c.PCSCF.Listeners = append(c.PCSCF.Listeners, "v6")
}

func pairMember(name string, self bool, priority int) cluster.Member {
	m := member(name, self, false, priority)
	m.Floating[0].Together = paired6
	m.Floating = append(m.Floating, failover.Claim{Address: paired6, Together: edgeVIP, Priority: priority})
	return m
}

func TestDualStackElection(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := configuredEdge(t, "n1", nil, pairedConfig, "alice@ims.test")
	f := newFloating(a.Env.Cfg())
	a.float = f
	f.ready = time.Now()
	f.deadAfter = time.Minute
	v4, v6 := netip.MustParseAddr(edgeVIP), netip.MustParseAddr(paired6)
	f.carries(v4)
	f.copies[v6] = f.copies[v4]
	state := map[netip.Addr]bool{}
	var moves []string
	reject6 := true
	f.acquire = func(addr failover.Address) error {
		ip := addr.Prefix.Addr()
		moves = append(moves, "take "+ip.String())
		if f.holds(v4) || f.holds(v6) {
			t.Fatal("announced ownership during acquisition")
		}
		if ip == v6 && reject6 {
			return errors.New("second interface down")
		}
		state[ip] = true
		return nil
	}
	f.release = func(addr failover.Address) error {
		moves = append(moves, "give "+addr.Prefix.Addr().String())
		state[addr.Prefix.Addr()] = false
		return nil
	}
	f.present = func(addr failover.Address) (bool, error) { return state[addr.Prefix.Addr()], nil }
	f.renew = func(addr failover.Address) error {
		if !state[addr.Prefix.Addr()] {
			return failover.ErrGone
		}
		return nil
	}
	f.refresh = func(addr failover.Address) error {
		ip := addr.Prefix.Addr()
		if ip == v6 && reject6 {
			return errors.New("no IPv6")
		}
		state[ip] = true
		return nil
	}
	assert := func(held bool) {
		t.Helper()
		n, _ := a.P.Count()
		if state[v4] != held || state[v6] != held || f.holds(v4) != held || f.holds(v6) != held || a.P.PhonesAway() == held || n != map[bool]int{false: 0, true: 1}[held] {
			t.Fatalf("wanted both held=%v, interfaces=%v, claims=%+v phones=%d", held, state, f.claims(), n)
		}
		if claims := f.claims(); len(claims) > 0 {
			if _, ok := pairedClaims(cluster.Member{Floating: claims}, v4, v6); !ok || claims[0].Held != held {
				t.Fatalf("divergent claims %+v", claims)
			}
		}
	}
	self := pairMember("n1", true, 200)
	peer := pairMember("n2", false, 100)
	both := []cluster.Member{self, peer}
	a.electAmong("n1", both)
	assert(false)
	if !slices.Equal(moves, []string{"take " + edgeVIP, "take " + paired6, "give " + edgeVIP}) || len(f.claims()) != 0 {
		t.Fatalf("partial acquisition: %v %+v", moves, f.claims())
	}
	reject6 = false
	a.electAmong("n1", []cluster.Member{self})
	assert(true)
	if len(f.claims()) != 2 || f.claims()[0].Since == 0 {
		t.Fatal("missing tenure")
	}
	state[v6] = false
	f.missing.Store(true)
	a.electAmong("n1", both)
	assert(true)
	state[v6] = false
	reject6 = true
	f.missing.Store(true)
	a.electAmong("n1", both)
	assert(false)
	if len(f.claims()) != 0 {
		t.Fatal("left the other address in the election")
	}
	reject6 = false
	a.electAmong("n1", []cluster.Member{self})
	assert(true)
	a.stopFailover()
	assert(false)
}

func TestDualStackMixedClaims(t *testing.T) {
	fi := &fakeInterface{}
	fi.install(t)
	a := configuredEdge(t, "n1", nil, pairedConfig)
	f := newFloating(a.Env.Cfg())
	a.float = f
	f.ready = time.Now()
	f.deadAfter = time.Minute
	self := pairMember("n1", true, 200)
	peer := pairMember("n2", false, 100)
	for _, m := range []*cluster.Member{&self, &peer} {
		m.Wants = []string{a.edge.phones.ns, a.edge.calls.ns, NSMedia}
		m.SIP = map[string][]string{"pcscf": {"udp:" + edgeVIP + ":5060", "udp:[" + paired6 + "]:5060"}}
	}
	if a.edge.phones.ns == nsPhones+edgeVIP || a.edge.calls.ns == nsCalls+edgeVIP {
		t.Fatal("shares single-stack records")
	}
	if c := a.edge.check([]cluster.Member{self, peer}); c.Status != "ok" || !strings.Contains(c.Detail, paired6) {
		t.Fatalf("%+v", c)
	}
	for _, change := range []func(*cluster.Member){
		func(m *cluster.Member) { m.Floating = m.Floating[1:] },
		func(m *cluster.Member) { m.Floating = m.Floating[:1] },
		func(m *cluster.Member) { m.Floating[1].Together = "" },
		func(m *cluster.Member) { m.Floating[0].Held = true },
		func(m *cluster.Member) { m.Floating[0].Priority++ },
		func(m *cluster.Member) { m.Floating = append(m.Floating, m.Floating[0]) },
	} {
		broken := peer
		broken.Floating = slices.Clone(peer.Floating)
		change(&broken)
		members := []cluster.Member{self, broken}
		if c := a.edge.check(members); c.Status != "fail" {
			t.Errorf("accepted %+v", broken.Floating)
		}
		a.electAmong("n1", members)
		if f.holds(a.edge.at) || f.holds(a.edge.other) {
			t.Fatalf("acquired with incompatible peer %+v", broken.Floating)
		}
	}
	no6 := peer
	no6.SIP = map[string][]string{"pcscf": peer.SIP["pcscf"][:1]}
	if c := a.edge.check([]cluster.Member{self, no6}); c.Status != "fail" {
		t.Error("standby needs both families")
	}
	no6 = peer
	no6.Wants = nil
	if a.edge.has(t.Context(), nil, no6) {
		t.Fatal("no copy counted as a complete standby")
	}
	single := floatApp(t, floatConfig("n1", 200))
	single.electAmong("n1", []cluster.Member{member("n1", true, false, 200), peer})
	if single.float.holds(a.edge.at) {
		t.Fatal("independent election took half the pair")
	}
}

func TestDualStackIPsecOrder(t *testing.T) {
	cfg := floatConfig("n1", 200)
	cfg.Cluster.Enabled, cfg.Cluster.RecoverMobileCalls = true, true
	cfg.Listeners = []config.Listener{{Name: "v4", Proto: "udp", Address: edgeVIP + ":5060"}}
	cfg.PCSCF.Listeners = []string{"v4"}
	pairedConfig(cfg)
	cfg.PCSCF.IPsec.Enabled = true
	sides := []config.IPsecAddress{{Address: edgeVIP, SPIMin: 4096, SPIMax: 5100}, {Address: paired6, SPIMin: 6100, SPIMax: 7100}}
	cfg.PCSCF.IPsec.Addresses = sides
	cfg.ApplyDefaults()
	orig := edgeSPIs(cfg)
	slices.Reverse(sides)
	if orig != edgeSPIs(cfg) {
		t.Error("listener ordering changed the reported ranges")
	}
	sides[0].Address, sides[1].Address = sides[1].Address, sides[0].Address
	if orig == edgeSPIs(cfg) {
		t.Error("the protected ranges were swapped between families")
	}
}

func TestDualStackLeaseRecheck(t *testing.T) {
	for _, cause := range []string{"expired", "first removed", "second stalled", "late announcement"} {
		t.Run(cause, func(t *testing.T) {
			f := &floating{deadAfter: 5 * time.Second, heartbeat: time.Second, gave: map[netip.Addr]int64{}}
			f.until = time.Now().Add(4 * time.Second)
			group := []failover.Address{
				{Prefix: netip.MustParsePrefix(edgeVIP + "/24"), Until: f.until, Keep: 30 * time.Second},
				{Prefix: netip.MustParsePrefix(paired6 + "/64"), Until: f.until, Keep: 30 * time.Second},
			}
			var owned []netip.Addr
			f.acquire = func(addr failover.Address) error {
				if addr.Keep > 3*time.Second {
					t.Fatal("used an old lease")
				}
				owned = append(owned, addr.Prefix.Addr())
				if len(owned) == 1 && cause == "expired" {
					group[1].Until = time.Now().Add(100 * time.Millisecond)
				}
				if len(owned) == 2 && cause == "second stalled" {
					f.until = time.Now().Add(-time.Second)
				}
				if cause == "late announcement" {
					return failover.ErrNotAnnounced
				}
				return nil
			}
			f.release = func(addr failover.Address) error {
				if owned[len(owned)-1] != addr.Prefix.Addr() {
					t.Fatal("released wrong address")
				}
				owned = owned[:len(owned)-1]
				return nil
			}
			f.renew = func(addr failover.Address) error {
				if cause == "first removed" {
					return failover.ErrGone
				}
				return nil
			}
			notes, err := f.acquireGroup(group)
			if cause == "late announcement" {
				if err != nil || len(owned) != 2 || notes[0] != failover.ErrNotAnnounced || notes[1] != notes[0] {
					t.Fatal("an announcement can be retried without abandoning an address")
				}
			} else if err == nil || len(owned) != 0 || f.gave[group[0].Prefix.Addr()] == 0 {
				t.Fatalf("failed promotion left %v, got %v", owned, err)
			}
		})
	}
}

func TestDualStackUnrestoredAudio(t *testing.T) {
	defer failover.SetFloating(failover.Floating())
	a := configuredEdge(t, "paired", nil, pairedConfig)
	f := newFloating(a.Env.Cfg())
	a.float = f
	v4, v6 := a.edge.at, a.edge.other
	f.ready = time.Now()
	f.carries(v4)
	f.copies[v6] = f.copies[v4]
	for i := range f.addrs {
		f.addrs[i].Preempt = true
	}
	r, err := media.NewRelay([]media.Interface{{Bind: v4}, {Name: "access6", Bind: v6}, {Name: "core", Bind: v4}}, 43300, 43399, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r.SetMobilePair(v4, v6)
	snap := media.Snapshot{Key: "pcscf|paired|orig", CallID: "paired", Incarnation: strings.Repeat("ab", 16), Addr: v4, IfA: "access6", IfB: "core",
		Mobile: &media.MobileBindings{IPv6: v6, Caller: v6, Callee: v6}} // the peer's core actually uses IPv6
	store := func(exp time.Time) cluster.Item {
		t.Helper()
		it, err := a.Cluster.Put(NSMedia, snap.Key, snap, exp)
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	check := func(missing bool) {
		t.Helper()
		if f.pairedMediaMissing(a.Cluster) != missing {
			t.Fatalf("missing should be %v", missing)
		}
		f.caughtUp(v4, 0, true) // even when store checks say in step
		claims := f.claims()
		if len(claims) != 2 {
			t.Fatalf("missing paired claims: %+v", claims)
		}
		for _, c := range claims {
			if c.Preempt == missing || (c.Behind == failover.LacksMany) != missing || c.Waiting {
				t.Fatalf("missing=%v: %+v", missing, c)
			}
			if !failover.Decide("paired", c, nil, 1, 1, false) {
				t.Fatal("no last resort")
			}
		}
		p := standbyProgress{preferred: true, patience: time.Second, deadAfter: time.Second, holder: "edge", begun: true, all: true, since: time.Now().Add(-time.Minute)}
		p.look(time.Now(), standbyLook{holder: "edge", shared: true, inStep: true, mediaMissing: missing})
		if p.asks() == missing || p.all == missing {
			t.Fatalf("incorrect preemption after patience: %+v", p)
		}
	}
	check(false)
	it := store(time.Time{})
	a.restoreMediaItem(r, it)
	check(true)
	if x := f.missedMedia[it.Key]; x.Rev != it.Rev || x.Data != nil {
		t.Fatal("keep only the failed revision, not the audio payload")
	}
	a.restoreMediaItem(r, it)
	check(true)
	snap.Mobile.Callee = v4
	it = store(time.Time{})
	a.restoreMediaItem(nil, it)
	check(true)
	a.restoreMediaItem(r, it)
	check(false)
	if !r.DropStandby(it.Key) {
		t.Fatal("no copy after correcting the interface")
	}
	a.restoreMediaItem(nil, it)
	check(true)
	a.Cluster.Delete(NSMedia, it.Key)
	check(false)
	a.restoreMediaItem(nil, store(time.Now().Add(-time.Minute)))
	check(false)
	a.restoreMediaItem(nil, store(time.Time{}))
	check(true)
	f.pairedCopy(cluster.Item{Key: it.Key, Del: true}, true)
	check(false)
}
