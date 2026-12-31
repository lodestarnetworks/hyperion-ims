package api

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/guard"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// TestHealthFollowsTheEngine: /healthz and /readyz said "ok" and "ready"
// whatever the SIP engine did. Now they report a node whose listeners stop
// answering, once that has lasted, and recover with it.
func TestHealthFollowsTheEngine(t *testing.T) {
	grace, every, wait := livenessGrace, livenessEvery, livenessWait
	livenessGrace, livenessEvery, livenessWait = 3*time.Second, 0, 400*time.Millisecond
	t.Cleanup(func() { livenessGrace, livenessEvery, livenessWait = grace, every, wait })
	s, ts, _ := testServer(t)
	mon := httptest.NewServer(s.MetricsHandler())
	defer mon.Close()
	get := func(base, path string) (int, string) {
		t.Helper()
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// Callers get the result of the last check that ended, so a change
	// shows once a check that sees it has ended.
	eventually := func(base, path string, want int) (int, string) {
		t.Helper()
		deadline := time.Now().Add(4*livenessWait + 3*time.Second)
		for {
			code, body := get(base, path)
			if code == want || time.Now().After(deadline) {
				return code, body
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	for _, base := range []string{ts.URL, mon.URL} {
		if code, body := get(base, "/healthz"); code != 200 || body != "ok\n" {
			t.Fatalf("healthz of a working node: %d %q", code, body)
		}
		if code, body := get(base, "/readyz"); code != 200 || body != "ready\n" {
			t.Fatalf("readyz of a working node: %d %q", code, body)
		}
	}
	// A listener is held to answering only once it has.
	parts := 2 // the timers and the tasks
	for _, l := range s.App.TM.Listeners() {
		if l.Proto() == "UDP" {
			parts++
		}
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		s.live.mu.Lock()
		passed := len(s.live.passed)
		s.live.mu.Unlock()
		if passed >= parts {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d parts of a working node have passed", passed, parts)
		}
		get(ts.URL, "/healthz") // begins a check when none is under way
	}
	// The engine stops answering this host, as it would if it hung.
	g := guard.New(guard.Config{Rate: 1000, Burst: 1000, Ban: time.Minute, UntrustLoopback: true})
	g.BanUntil(netip.MustParseAddr("127.0.0.1"), time.Now().Add(time.Minute), "test")
	s.App.Engine.Guard.Store(g)
	stopped := time.Now() // a check that has begun before may still pass
	if code, body := get(ts.URL, "/healthz"); code != 200 {
		t.Fatalf("one unanswered OPTIONS made the node unhealthy: %d %q", code, body)
	}
	time.Sleep(time.Until(stopped.Add(livenessGrace)))
	for _, base := range []string{ts.URL, mon.URL} {
		code, body := eventually(base, "/healthz", 503)
		if code != 503 || !strings.Contains(body, "listener") || !strings.Contains(body, "OPTIONS") {
			t.Fatalf("healthz of a node that stopped answering: %d %q", code, body)
		}
		if code, body := get(base, "/readyz"); code != 503 {
			t.Fatalf("readyz of a node that stopped answering: %d %q", code, body)
		}
	}
	s.App.Engine.Guard.Store(nil)
	if code, body := eventually(ts.URL, "/healthz", 200); code != 200 {
		t.Fatalf("healthz after the node answered again: %d %q", code, body)
	}
}

// TestHealthWithSilentListeners: some listeners never answer the node's
// own probes: an IPsec protected port takes nothing from outside a
// security association, and a host firewall may drop what the node sends
// itself on an address. With the default timings, /healthz and /readyz
// still say the node is well, and answer within about livenessWait
// however many listeners there are, also when all of them stop answering
// at once. A listener that never answered is tried again only now and
// then, and an IPsec protected port not at all.
func TestHealthWithSilentListeners(t *testing.T) {
	s, ts, _ := testServerWith(t, func(c *config.Config) {
		for i := range 20 {
			name := fmt.Sprintf("s%d", i)
			c.Listeners = append(c.Listeners, config.Listener{Name: name, Proto: "udp", Address: "127.0.0.1:0"})
			c.SCSCF.Listeners = append(c.SCSCF.Listeners, name)
		}
	})
	var heard [2]atomic.Int32
	for i, name := range []string{"quiet", "pcscf-ipsec-ps-udp"} {
		l, err := s.App.TM.Listen(transport.ListenerConfig{Name: name, Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
			func(*sip.Message) { heard[i].Add(1) })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.App.TM.CloseListener(l) })
	}
	anyone := &client{t: t, base: ts.URL}
	check := func(path string) {
		t.Helper()
		start := time.Now()
		code, body := getText(t, anyone, path)
		if took := time.Since(start); code != 200 || took > livenessWait+time.Second {
			t.Fatalf("%s: %d %q after %s", path, code, body, took.Round(time.Millisecond))
		}
	}
	for range 3 {
		check("/healthz")
		check("/readyz")
		time.Sleep(livenessEvery)
	}
	if n := heard[0].Load(); n == 0 || n > 4 {
		t.Errorf("a listener that never answered heard %d probes in three checks, want one try", n)
	}
	if n := heard[1].Load(); n != 0 {
		t.Errorf("an IPsec protected port heard %d probes", n)
	}
	// Every listener stops answering at once: the check still ends after
	// about livenessWait, and one unanswered check is not a failure.
	g := guard.New(guard.Config{Rate: 1000, Burst: 1000, Ban: time.Minute, UntrustLoopback: true})
	g.BanUntil(netip.MustParseAddr("127.0.0.1"), time.Now().Add(time.Minute), "test")
	s.App.Engine.Guard.Store(g)
	t.Cleanup(func() { s.App.Engine.Guard.Store(nil) })
	check("/healthz")
}

// TestReadyWithoutTheHSS: a node whose HSS connection is down is still
// ready: handsets registered already keep calling, and the other nodes
// of a cluster use the same HSS, so neither a restart nor a failover
// helps. /readyz?verbose=1 says so in its body (plain /readyz is exactly
// "ready", which monitors compare whole); a monitor that wants the HSS to
// count asks for /readyz?diameter=1.
func TestReadyWithoutTheHSS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	_, ts, _ := testServerWith(t, func(c *config.Config) {
		c.Diameter.Peers = []config.DiameterPeer{{Host: "hss.test", Realm: "test", Address: closed, Transport: "tcp", Applications: []string{"Cx"}}}
	})
	anyone := &client{t: t, base: ts.URL}
	if code, body := getText(t, anyone, "/readyz"); code != 200 || body != "ready\n" {
		t.Fatalf("readyz while the HSS is down: %d %q", code, body)
	}
	if code, body := getText(t, anyone, "/readyz?verbose=1"); code != 200 || !strings.HasPrefix(body, "ready\n") || !strings.Contains(body, "HSS") {
		t.Fatalf("readyz?verbose=1 while the HSS is down: %d %q", code, body)
	}
	if code, body := getText(t, anyone, "/readyz?diameter=1"); code != 503 || !strings.Contains(body, "HSS") {
		t.Fatalf("readyz?diameter=1 while the HSS is down: %d %q", code, body)
	}
	if code, body := getText(t, anyone, "/healthz"); code != 200 {
		t.Fatalf("healthz while the HSS is down: %d %q", code, body)
	}
}

// TestProbesAreNotTraffic: the liveness probes are answered, but they are
// not the network's traffic: the SIP trace does not keep them (they would
// push calls out of it), and the SIP request and reply counters do not
// count them.
func TestProbesAreNotTraffic(t *testing.T) {
	s, ts, _ := testServerWith(t, func(c *config.Config) { c.Trace.Enabled = true })
	anyone := &client{t: t, base: ts.URL}
	for range 2 {
		if code, body := getText(t, anyone, "/healthz"); code != 200 {
			t.Fatalf("healthz: %d %q", code, body)
		}
		time.Sleep(livenessEvery)
	}
	s.live.mu.Lock()
	passed := len(s.live.passed)
	s.live.mu.Unlock()
	if passed < 4 {
		t.Fatalf("%d parts of the check passed, want the timers, the tasks and both listeners", passed)
	}
	if es := s.App.Trace.Recent(trace.Filter{Text: "liveness", Limit: 100}); len(es) > 0 {
		t.Errorf("%d probe messages in the trace, such as %q", len(es), es[0].Summary)
	}
	_, page := getText(t, anyone, "/metrics")
	for _, line := range strings.Split(page, "\n") {
		if strings.Contains(line, `method="OPTIONS"`) &&
			(strings.HasPrefix(line, "ims_sip_requests_total") || strings.HasPrefix(line, "ims_sip_final_replies_total")) {
			t.Errorf("probes counted: %s", line)
		}
	}
}

// TestHSSOpen: the HSS counts as reachable when a peer with which Cx was
// negotiated is open, or when no peer is configured for Cx.
func TestHSSOpen(t *testing.T) {
	open, closed := diameter.StateOpen.String(), diameter.StateClosed.String()
	for _, c := range []struct {
		peers []diameter.PeerInfo
		want  bool
	}{
		{nil, true},
		{[]diameter.PeerInfo{{State: closed, Applications: []string{"Cx"}}}, false},
		{[]diameter.PeerInfo{{State: closed}}, false},
		{[]diameter.PeerInfo{{State: closed, Applications: []string{"*"}}}, false},
		{[]diameter.PeerInfo{{State: closed, Applications: []string{"16777216"}}}, false},
		{[]diameter.PeerInfo{{State: closed, Applications: []string{"Ro"}}}, true},
		{[]diameter.PeerInfo{{State: open, Applications: []string{"Cx", "Ro"}}, {State: closed, Applications: []string{"Cx"}}}, true},
		{[]diameter.PeerInfo{{State: open, Applications: []string{"Ro"}}, {State: closed, Applications: []string{"Cx"}}}, false},
	} {
		if got := hssOpen(c.peers); got != c.want {
			t.Errorf("%+v: %v", c.peers, got)
		}
	}
}
