package scscf

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// nameTrunks configures trunks whose addresses are these names.
func nameTrunks(s *SCSCF, names ...string) *config.Config {
	cfg := config.Default()
	for i, n := range names {
		cfg.Routing.Trunks = append(cfg.Routing.Trunks, config.Trunk{ID: "t" + sip.Itoa(i), Enabled: true, Address: "sip:" + n + ";transport=tcp"})
	}
	s.SetConfig(cfg)
	return cfg
}

// offnetCode is offnetHop's answer to an INVITE to ruri.
func offnetCode(s *SCSCF, ruri string) int {
	_, code, _ := s.offnetHop(context.Background(), &sip.Message{Method: sip.MethodInvite, RequestURI: ruri})
	return code
}

// waitOffnet waits for offnetHop to answer an INVITE to ruri with want.
func waitOffnet(t *testing.T, s *SCSCF, ruri string, want int) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		code := offnetCode(s, ruri)
		if code == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d, want %d", ruri, code, want)
		}
	}
}

// The trunks' names are looked up away from the requests: all at once,
// a request never waiting for a lookup, the slowest name not holding the
// others up, a panic in one lookup losing only that name's
// (R7-TRUNK-LOOKUPS).
func TestTrunkNameLookups(t *testing.T) {
	var fromRequests atomic.Bool
	var requested atomic.Int32
	var inFlight, most atomic.Int32
	both := make(chan struct{})
	var bothOnce sync.Once
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	addr := func(a string) []transport.Target {
		return []transport.Target{{Proto: "TCP", Addr: netip.AddrPortFrom(netip.MustParseAddr(a), 5060)}}
	}
	pool := func(host string, port int, proto, key string) ([]transport.Target, bool) {
		if fromRequests.Load() {
			requested.Add(1)
		}
		switch host {
		case "one.slow.example", "two.slow.example":
			// Each waits, for a while, until the other is looked up too.
			n := inFlight.Add(1)
			defer inFlight.Add(-1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			if n >= 2 {
				bothOnce.Do(func() { close(both) })
			}
			select {
			case <-both:
			case <-time.After(time.Second):
			}
			if host == "one.slow.example" {
				return addr("192.0.2.61"), true
			}
			return addr("192.0.2.62"), true
		case "stuck.example":
			entered <- struct{}{}
			<-release
			return addr("192.0.2.64"), true
		case "panic.example":
			panic("a lookup that fails badly")
		}
		return nil, false
	}

	s := newHopSCSCF(t)
	s.Node.E.Res.SetPools(pool)
	nameTrunks(s, "one.slow.example", "two.slow.example")
	s.refreshTrunkEnds(context.Background())
	if most.Load() < 2 {
		t.Error("the trunks' names were looked up one after the other")
	}
	for _, a := range []string{"sip:x@192.0.2.61", "sip:x@192.0.2.62"} {
		if code := offnetCode(s, a); code != 403 {
			t.Errorf("%s: %d, want 403", a, code)
		}
	}

	// A panic in one lookup loses only that name's addresses.
	before := safe.Panics()
	nameTrunks(s, "one.slow.example", "panic.example")
	inFlight.Store(0)
	s.refreshTrunkEnds(context.Background())
	if safe.Panics() == before {
		t.Error("no panic recovered")
	}
	if code := offnetCode(s, "sip:x@192.0.2.61"); code != 403 {
		t.Errorf("beside a lookup that panicked: %d, want 403", code)
	}

	// While a lookup is stuck, requests go on with what is known.
	s2 := newHopSCSCF(t)
	s2.Node.E.Res.SetPools(pool)
	nameTrunks(s2, "stuck.example")
	done := make(chan struct{})
	go func() {
		defer close(done)
		s2.refreshTrunkEnds(context.Background())
	}()
	<-entered
	fromRequests.Store(true)
	start := time.Now()
	for _, ruri := range []string{"sip:x@192.0.2.64", "sip:x@stuck.example", "sip:x@192.0.2.40"} {
		want := map[string]int{"sip:x@192.0.2.64": 0, "sip:x@stuck.example": 403, "sip:x@192.0.2.40": 0}[ruri]
		if code := offnetCode(s2, ruri); code != want {
			t.Errorf("during a lookup, %s: %d, want %d", ruri, code, want)
		}
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("requests took %v during a lookup", took)
	}
	fromRequests.Store(false)
	if n := requested.Load(); n != 0 {
		t.Errorf("%d lookups by requests", n)
	}
	close(release)
	<-done
	if code := offnetCode(s2, "sip:x@192.0.2.64"); code != 403 {
		t.Errorf("after the lookup: %d, want 403", code)
	}
}

// The S-CSCF looks the trunks' names up when it starts, again when its
// configuration changes, and stops looking them up when it stops
// (R7-TRUNK-LOOKUPS).
func TestTrunkNameLookupsLifecycle(t *testing.T) {
	var at atomic.Pointer[string]
	var lookups atomic.Int32
	pool := func(host string, port int, proto, key string) ([]transport.Target, bool) {
		if !strings.HasSuffix(host, ".carrier.example") {
			return nil, false
		}
		lookups.Add(1)
		return []transport.Target{{Proto: proto, Addr: netip.AddrPortFrom(netip.MustParseAddr(*at.Load()), 5060)}}, true
	}
	set := func(a string) { at.Store(&a) }
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "b", Enabled: true, Address: "sip:sbc.carrier.example;transport=tcp"}}
	s := New(core.NewEnv(cfg, slog.Default(), eng, events.NewBus(16), table), d.NewNode(d.Config{OriginHost: "scscf.test", OriginRealm: "test"}))
	s.Node = eng.NewNode(s, proxy.NodeConfig{})
	s.hostAddrs.setLookup(loopbackOnly)
	eng.Res.SetPools(pool)
	set("192.0.2.71")
	snapshot := filepath.Join(t.TempDir(), "registrations.json")
	s.Start(snapshot)
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			s.Stop(snapshot)
		}
	})
	waitOffnet(t, s, "sip:x@192.0.2.71", 403)

	// Another name, and the old one's addresses dropped with it.
	set("192.0.2.72")
	next := config.Default()
	next.Routing.Trunks = []config.Trunk{{ID: "b", Enabled: true, Address: "sip:sbc2.carrier.example;transport=tcp"}}
	s.SetConfig(next)
	s.Reconfigure(next)
	waitOffnet(t, s, "sip:x@192.0.2.72", 403)
	waitOffnet(t, s, "sip:x@192.0.2.71", 0)

	s.Stop(snapshot)
	stopped = true
	// A round of lookups under way when it stopped may end.
	time.Sleep(50 * time.Millisecond)
	n := lookups.Load()
	s.trunkEnds.reload()
	time.Sleep(200 * time.Millisecond)
	if lookups.Load() != n {
		t.Error("looked the trunks' names up after stopping")
	}

	// The loop itself ends when told to stop.
	stop, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		s.watchTrunkEnds(stop)
	}()
	close(stop)
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("watchTrunkEnds did not stop")
	}
}
