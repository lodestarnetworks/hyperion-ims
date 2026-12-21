package scscf

import (
	"slices"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestTrunkRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		field string
		want  time.Duration
	}{
		{"1", time.Second},
		{" 30 (maintenance);duration=120 ", 30 * time.Second},
		{"20 (line (A; B) \\) restored);foo=\"a;b\"", 20 * time.Second},
		{"18000;duration=3600", 5 * time.Minute},
		{"", 0}, {"0", 0}, {"+3", 0}, {"-3", 0}, {"3.5", 0},
		{"30s", 0}, {"30, 60", 0}, {"30 (oops", 0},
		{"30;duration=oops", 0}, {"30;duration=1;DURATION=2", 0},
		{"30 (busy) 60", 0}, {"30;", 0}, {"999999999999999999999", 0},
	} {
		m := &sip.Message{StatusCode: 503}
		m.Set(sip.HdrRetryAfter, tc.field)
		if got := trunkRetryAfter(m); got != tc.want {
			t.Errorf("Retry-After %q: got %v, want %v", tc.field, got, tc.want)
		}
	}
	m := &sip.Message{StatusCode: 503}
	if trunkRetryAfter(m) != 0 {
		t.Fatal("missing advice changed the next call")
	}
	m.Add(sip.HdrRetryAfter, "10")
	m.Add(sip.HdrRetryAfter, "20")
	if trunkRetryAfter(m) != 0 {
		t.Fatal("ambiguous advice changed the next call")
	}
}

func TestTrunkRetryScope(t *testing.T) {
	for _, tc := range []struct {
		method, leg, tag        string
		emergency, marked, want bool
	}{
		{"INVITE", "orig", "", false, false, true},
		{"INVITE", "orig", "tag", false, false, false},
		{"INVITE", "orig", "", true, false, false},
		{"INVITE", "orig", "", false, true, false},
		{"INVITE", "inbound", "", false, false, false},
		{"INVITE", "term", "", false, false, false},
		{"MESSAGE", "orig", "", false, false, false},
		{"OPTIONS", "orig", "", false, false, false},
	} {
		in := &sip.Message{Method: tc.method}
		if tc.tag != "" {
			in.Set(sip.HdrTo, "<sip:b@example.test>;tag="+tc.tag)
		}
		r := &proxy.Request{In: in, Out: &sip.Message{EmergencyRoute: tc.marked}}
		if retryEligible(r, routing.Decision{Emergency: tc.emergency}, "scscf|call|"+tc.leg) != tc.want {
			t.Errorf("wrong Retry-After scope: %+v", tc)
		}
	}
}

func TestTrunkRetryOrder(t *testing.T) {
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "A", Address: "carrier-a.test", Enabled: true},
		{ID: "B", Address: "carrier-b.test", Enabled: true},
		{ID: "C", Address: "carrier-c.test", Enabled: true},
		{ID: "D", Address: "carrier-d.test", Enabled: true},
	}
	s := &SCSCF{Env: &core.Env{}}
	s.SetConfig(cfg)
	tm := newTrunkManager(s)
	now := time.Unix(1000, 0)
	a := cfg.Trunk("A")
	out := &sip.Message{}
	ids := []string{"A", "B", "C", "D"}
	check := func(at time.Time, want ...string) {
		t.Helper()
		if got := tm.preferReady(s.Cfg(), ids, out, at); !slices.Equal(got, want) {
			t.Errorf("at %v got %v, want %v", at.Sub(now), got, want)
		}
		if !slices.Equal(ids, []string{"A", "B", "C", "D"}) {
			t.Fatal("mutated shared routing rule")
		}
	}
	check(now, "A", "B", "C", "D")
	// Concurrent feedback from in-flight calls must never shorten a pause.
	var wg sync.WaitGroup
	for i := 1; i <= 30; i++ {
		wg.Go(func() {
			tm.deferTrunk(a, now.Add(time.Duration(i)*time.Second))
			tm.preferReady(cfg, ids, out, now)
		})
	}
	wg.Wait()
	tm.deferTrunk(cfg.Trunk("C"), now.Add(10*time.Second))
	check(now, "B", "D", "A", "C")
	check(now.Add(10*time.Second), "B", "C", "D", "A")
	check(now.Add(30*time.Second-time.Nanosecond), "B", "C", "D", "A")
	check(now.Add(30*time.Second), "A", "B", "C", "D")
	if got := tm.preferReady(cfg, []string{"A"}, out, now); !slices.Equal(got, []string{"A"}) {
		t.Fatal("removed the only permitted trunk")
	}
	// A different target behind the same ID starts fresh. A response
	// arriving from the old target afterwards must not restore the pause.
	next := config.Default()
	next.Routing.Trunks = slices.Clone(cfg.Routing.Trunks)
	next.Trunk("A").Address = "new-a.test"
	s.SetConfig(next)
	tm.reconfigure(next)
	if tm.deferTrunk(a, now.Add(time.Minute)) {
		t.Fatal("learned stale carrier advice after reload")
	}
	check(now.Add(11*time.Second), "A", "B", "C", "D")
}

func TestTrunkRetryCodecFallback(t *testing.T) {
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "A", Address: "carrier-a.test", Enabled: true},
		{ID: "B", Address: "carrier-b.test", Enabled: true, Codecs: []string{"PCMU"}},
		{ID: "C", Address: "carrier-c.test", Enabled: true, Codecs: []string{"PCMA"}},
	}
	s := &SCSCF{Env: &core.Env{}}
	s.SetConfig(cfg)
	tm := newTrunkManager(s)
	now := time.Now()
	tm.deferTrunk(cfg.Trunk("A"), now.Add(time.Minute))
	out := &sip.Message{}
	out.SetBody("application/sdp", []byte("v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8 101 13\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n"))
	ids := []string{"A", "B", "C"}
	if got := tm.preferReady(cfg, ids[:2], out, now); !slices.Equal(got, ids[:2]) {
		t.Fatalf("incompatible alternative promoted: %v", got)
	}
	if got := tm.preferReady(cfg, ids, out, now); !slices.Equal(got, []string{"C", "A", "B"}) {
		t.Fatalf("compatible alternative missed: %v", got)
	}
}
