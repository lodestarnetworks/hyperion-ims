package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/guard"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// compatOwnPorts moves the test node's listeners to ports of their own.
func compatOwnPorts(c *config.Config) {
	for i := range c.Listeners {
		c.Listeners[i].Address = "127.0.0.1:0"
	}
}

// compatTimed asks base for path over HTTP, as a monitor does, and fails
// unless the answer comes within limit. A monitor gives /healthz and
// /readyz a second or less; on a loaded host the round trip alone has
// taken over a tenth of a second, so the limits over HTTP are a second.
func compatTimed(t *testing.T, base, path string, limit time.Duration) (int, string) {
	t.Helper()
	start := time.Now()
	resp, err := http.Get(base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if took := time.Since(start); took > limit {
		t.Fatalf("%s answered %d %q after %s", path, resp.StatusCode, b, took.Round(time.Millisecond))
	}
	return resp.StatusCode, string(b)
}

// compatServed asks the handler h for path with no network in between,
// and fails unless it has answered within limit: what the handler itself
// takes, apart from the round trip and the scheduling of a loaded host.
func compatServed(t *testing.T, h http.Handler, path string, limit time.Duration) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	start := time.Now()
	h.ServeHTTP(rec, req)
	if took := time.Since(start); took > limit {
		t.Fatalf("%s answered %d %q after %s", path, rec.Code, rec.Body, took.Round(time.Millisecond))
	}
	return rec.Code, rec.Body.String()
}

// compatWaitIdle waits for s's check in progress, if any, to end.
func compatWaitIdle(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.live.mu.Lock()
		running := s.live.running
		s.live.mu.Unlock()
		if !running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the liveness check did not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestCompatHealthAnswersAtOnce (R11-COMPAT-HEALTH-WAIT): /healthz and
// /readyz waited up to three seconds for a check in progress: after every
// start of a node whose host firewall keeps a listener from answering
// (the first check waits the whole livenessWait for it), and whenever a
// part of a check stopped answering, while a monitor gives them a second
// or less. Now they answer at once with the last check that ended, the
// node counting as alive before the first ends, also while a part of the
// check in progress is stuck; that fails the node only once the check has
// gone on for livenessGrace. "At once" is timed on the handler itself, to
// a tenth of a second; over HTTP, where a loaded host adds delays of its
// own, the limit is a second, still far below the wait there was.
func TestCompatHealthAnswersAtOnce(t *testing.T) {
	grace, parts := livenessGrace, engineParts
	stuck := make(chan struct{})
	livenessGrace = 2 * time.Second
	engineParts = func(wait time.Duration) []livePart {
		return append(parts(wait), livePart{key: "stuck", name: "stuck", try: func() error { <-stuck; return nil }})
	}
	t.Cleanup(func() { livenessGrace, engineParts = grace, parts })
	s, ts, _ := testServerWith(t, compatOwnPorts)
	release := sync.OnceFunc(func() { close(stuck) })
	t.Cleanup(release)
	quiet, err := s.App.TM.Listen(transport.ListenerConfig{Name: "quiet", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")},
		func(*sip.Message) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.App.TM.CloseListener(quiet) })
	h := ts.Config.Handler // what the HTTP server serves, asked directly

	start := time.Now()
	if code, body := compatServed(t, h, "/healthz", 100*time.Millisecond); code != 200 || body != "ok\n" {
		t.Fatalf("healthz after the start: %d %q", code, body)
	}
	first := time.Now()
	if code, body := compatServed(t, h, "/readyz", 100*time.Millisecond); code != 200 || body != "ready\n" {
		t.Fatalf("readyz after the start: %d %q", code, body)
	}
	// Every call is 200 until the check has gone on for livenessGrace. It
	// began after start, so a call that ended before start+livenessGrace
	// was answered before then.
	for time.Since(start) < livenessGrace-300*time.Millisecond {
		for _, path := range []string{"/healthz", "/readyz"} {
			if code, body := compatTimed(t, ts.URL, path, time.Second); code != 200 && time.Since(start) < livenessGrace {
				t.Fatalf("%s while the first check is in progress: %d %q", path, code, body)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(time.Until(first.Add(livenessGrace + 50*time.Millisecond)))
	for _, path := range []string{"/healthz", "/readyz"} {
		if code, body := compatServed(t, h, path, 100*time.Millisecond); code != 503 || !strings.Contains(body, "the liveness check has not finished") {
			t.Fatalf("%s once the check had gone on for livenessGrace: %d %q", path, code, body)
		}
		if code, body := compatTimed(t, ts.URL, path, time.Second); code != 503 || !strings.Contains(body, "the liveness check has not finished") {
			t.Fatalf("%s over HTTP once the check had gone on for livenessGrace: %d %q", path, code, body)
		}
	}
	release()
	deadline := time.Now().Add(2 * time.Second)
	for {
		code, body := compatTimed(t, ts.URL, "/healthz", time.Second)
		if code == 200 && body == "ok\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("healthz after the check ended: %d %q", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code, body := compatTimed(t, ts.URL, "/readyz", time.Second); code != 200 || body != "ready\n" {
		t.Fatalf("readyz after the check ended: %d %q", code, body)
	}
}

// TestCompatHealthFailsOnlyAfterGrace: a node whose listeners stop
// answering turns unhealthy, at once for every caller, once they have not
// answered for livenessGrace, not before; and healthy again when they
// answer. "At once" is timed on the handler itself, as in
// TestCompatHealthAnswersAtOnce.
func TestCompatHealthFailsOnlyAfterGrace(t *testing.T) {
	grace, every, wait := livenessGrace, livenessEvery, livenessWait
	livenessGrace, livenessEvery, livenessWait = 3*time.Second, 0, time.Second
	t.Cleanup(func() { livenessGrace, livenessEvery, livenessWait = grace, every, wait })
	s, ts, _ := testServerWith(t, compatOwnPorts)
	h := ts.Config.Handler
	// An attempt that is not answered waits a second; a caller does not.
	const limit = 300 * time.Millisecond
	if code, body := compatServed(t, h, "/healthz", limit); code != 200 {
		t.Fatalf("healthz after the start: %d %q", code, body)
	}
	compatWaitIdle(t, s)
	s.live.mu.Lock()
	var last time.Time
	for _, at := range s.live.passed {
		if at.After(last) {
			last = at
		}
	}
	passed := len(s.live.passed)
	s.live.mu.Unlock()
	if passed < 4 {
		t.Fatalf("%d parts of the first check passed, want the timers, the tasks and both listeners", passed)
	}

	g := guard.New(guard.Config{Rate: 1000, Burst: 1000, Ban: time.Minute, UntrustLoopback: true})
	g.BanUntil(netip.MustParseAddr("127.0.0.1"), time.Now().Add(time.Minute), "test")
	s.App.Engine.Guard.Store(g)
	t.Cleanup(func() { s.App.Engine.Guard.Store(nil) })
	for {
		code, body := compatServed(t, h, "/healthz", limit)
		answered := time.Now()
		if code == 503 {
			if answered.Before(last.Add(livenessGrace)) {
				t.Fatalf("unhealthy %s after the listeners last answered: %q", answered.Sub(last).Round(time.Millisecond), body)
			}
			if !strings.Contains(body, "listener") || !strings.Contains(body, "OPTIONS was not answered for") {
				t.Fatalf("healthz of a node that stopped answering: %q", body)
			}
			break
		}
		if code != 200 || body != "ok\n" {
			t.Fatalf("healthz: %d %q", code, body)
		}
		if answered.After(last.Add(livenessGrace + 3*time.Second)) {
			t.Fatal("still healthy after its listeners stopped answering for livenessGrace")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code, body := compatServed(t, h, "/readyz", limit); code != 503 || !strings.HasPrefix(body, "unhealthy: ") {
		t.Fatalf("readyz of a node that stopped answering: %d %q", code, body)
	}
	if code, body := compatTimed(t, ts.URL, "/readyz", time.Second); code != 503 || !strings.HasPrefix(body, "unhealthy: ") {
		t.Fatalf("readyz over HTTP of a node that stopped answering: %d %q", code, body)
	}

	s.App.Engine.Guard.Store(nil)
	deadline := time.Now().Add(3 * time.Second)
	for {
		code, body := compatServed(t, h, "/healthz", limit)
		if code == 200 && body == "ok\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("healthz after the listeners answered again: %d %q", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	compatWaitIdle(t, s)
}

// compatHSS runs a Diameter peer that offers Cx, as an HSS does, and
// returns its address.
func compatHSS(t *testing.T) string {
	t.Helper()
	n := diameter.NewNode(diameter.Config{OriginHost: "hss.test", OriginRealm: "ims.test", AllowUnknownPeers: true,
		Logger: slog.New(slog.DiscardHandler)})
	n.Handle(diameter.AppSpec{ID: diameter.AppCx, Vendor: diameter.Vendor3GPP}, diameter.CmdUserAuthorization,
		func(ctx context.Context, p *diameter.Peer, req *diameter.Message) *diameter.Message {
			return req.Answer()
		})
	a, err := n.Listen("tcp", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	n.Start()
	t.Cleanup(func() { n.Close(context.Background()) })
	return a.String()
}

// TestCompatReadyBody (R11-COMPAT-READYZ-BODY): monitors that compare the
// body whole take the node as not ready unless /readyz is 200 with
// exactly "ready". While the HSS was away, after a Cx flap and in the
// seconds after every start, the body gained a line for each function
// without it. Plain /readyz is again exactly "ready" whatever the HSS;
// ?verbose=1 adds those lines, and ?diameter=1 is 503 naming the
// functions without the HSS, as before.
func TestCompatReadyBody(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	const note = "no connection to the HSS (Diameter Cx) open for the scscf"
	for _, c := range []struct {
		what string
		hss  string
		open bool
		want map[string][2]string // path -> status, body
	}{
		{"with the HSS", compatHSS(t), true, map[string][2]string{
			"/readyz":                      {"200", "ready\n"},
			"/readyz?diameter=1":           {"200", "ready\n"},
			"/readyz?verbose=1":            {"200", "ready\n"},
			"/readyz?diameter=1&verbose=1": {"200", "ready\n"},
		}},
		{"without the HSS", closed, false, map[string][2]string{
			"/readyz":                      {"200", "ready\n"},
			"/readyz?diameter=1":           {"503", note + "\n"},
			"/readyz?verbose=1":            {"200", "ready\n" + note + "\n"},
			"/readyz?diameter=1&verbose=1": {"503", note + "\n"},
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			s, ts, _ := testServerWith(t, func(cfg *config.Config) {
				compatOwnPorts(cfg)
				cfg.Diameter.Peers = []config.DiameterPeer{{Host: "hss.test", Realm: "ims.test", Address: c.hss, Transport: "tcp", Applications: []string{"Cx"}}}
			})
			if c.open {
				deadline := time.Now().Add(5 * time.Second)
				for s.App.DiameterNodes()["scscf"].OpenPeers() == 0 {
					if time.Now().After(deadline) {
						t.Fatal("the HSS connection did not open")
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			for path, want := range c.want {
				code, body := compatTimed(t, ts.URL, path, time.Second)
				if fmt.Sprint(code) != want[0] || body != want[1] {
					t.Errorf("%s: %d %q, want %s %q", path, code, body, want[0], want[1])
				}
			}
			if code, body := compatTimed(t, ts.URL, "/healthz", time.Second); code != 200 || body != "ok\n" {
				t.Errorf("healthz: %d %q", code, body)
			}
			// Without listeners the node is not ready, as before.
			for _, l := range s.App.TM.Listeners() {
				s.App.TM.CloseListener(l)
			}
			if code, body := compatTimed(t, ts.URL, "/readyz", time.Second); code != 503 || body != "no listeners\n" {
				t.Errorf("readyz without listeners: %d %q", code, body)
			}
			compatWaitIdle(t, s)
		})
	}
}

// TestCompatChecksLeaveFewTransactions (R11-COMPAT-PROBE-TXNS): polled by
// monitors, the checks of ten listeners left well over a hundred server
// transactions lingering at idle, which ims_transactions{kind="server"}
// shows. Now hardly any are left.
func TestCompatChecksLeaveFewTransactions(t *testing.T) {
	every := livenessEvery
	livenessEvery = 0 // a check after each call: more than monitors make
	t.Cleanup(func() { livenessEvery = every })
	s, ts, _ := testServerWith(t, func(c *config.Config) {
		compatOwnPorts(c)
		for i := range 8 {
			name := fmt.Sprintf("s%d", i)
			c.Listeners = append(c.Listeners, config.Listener{Name: name, Proto: "udp", Address: "127.0.0.1:0"})
			c.SCSCF.Listeners = append(c.SCSCF.Listeners, name)
		}
	})
	for range 40 {
		if code, body := compatTimed(t, ts.URL, "/healthz", time.Second); code != 200 {
			t.Fatalf("healthz: %d %q", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	compatWaitIdle(t, s)
	s.live.mu.Lock()
	passed := len(s.live.passed)
	s.live.mu.Unlock()
	if passed != 12 {
		t.Fatalf("%d parts of the checks passed, want the timers, the tasks and the ten listeners", passed)
	}
	if srv, _ := s.App.TL.Counts(); srv > 20 {
		t.Fatalf("%d server transactions after the checks of ten listeners", srv)
	}
}
