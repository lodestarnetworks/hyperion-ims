package app

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestRouteRestTrial uses a real 30-second Retry-After interval. Run alone
// in a disposable loopback-only network namespace with the IMS fixture:
// HX_ROUTE_REST=1 go test -count=1 -timeout=70s -v -run '^TestRouteRestTrial$' ./internal/app
func TestRouteRestTrial(t *testing.T) {
	if os.Getenv("HX_ROUTE_REST") != "1" {
		t.Skip("isolated carrier trial only")
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Flags&net.FlagLoopback == 0 || ifs[0].Flags&net.FlagUp == 0 {
		t.Fatal("requires an isolated namespace with only active loopback")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 55*time.Second)
	defer cancel()
	const (
		n         = 33
		rest      = 30 * time.Second
		gap       = 850 * time.Millisecond
		startPort = 19380
		endPort   = 19479
	)
	primary, backup := newCarrier(t), newCarrier(t)
	phoneRTP, mainRTP, spareRTP := rtpSocket(t), rtpSocket(t), rtpSocket(t)
	primary.set(func() []byte { return pcmaSDP(portOf(mainRTP)) }, 0)
	backup.set(func() []byte { return pcmaSDP(portOf(spareRTP)) }, 80*time.Millisecond)
	primary.mu.Lock()
	primary.reject, primary.retryAfter = 503, "30"
	primary.mu.Unlock()
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(c *config.Config) {
		c.PCSCF.Media, c.SCSCF.Media = "none", "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = startPort, endPort
		trunk := func(id string, peer *fakeCarrier) config.Trunk {
			return config.Trunk{ID: id, Name: id, Enabled: true, Address: peer.tr.Local().String(), Transport: "udp", DialFormat: "e164", AnchorMedia: true, RequireMediaRelay: true}
		}
		c.Routing.Trunks = []config.Trunk{trunk("primary", primary), trunk("backup", backup)}
		c.Routing.Rules = []config.Rule{{ID: "trial", Enabled: true, Match: config.Match{Direction: "originating", Number: "^442079460001$"}, Action: "route", Trunks: []string{"primary", "backup"}}}
	})
	u := newUE("001010000000001")
	u.MediaPort, u.MediaSDP = portOf(phoneRTP), pcmaSDP
	if err := u.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	waitUntil := func(at time.Time) {
		t.Helper()
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Until(at)):
		}
	}
	target := func(body []byte) netip.AddrPort {
		t.Helper()
		dst := sdpTarget(t, body)
		if !dst.Addr().IsLoopback() || dst.Port() < startPort || dst.Port() > endPort {
			t.Fatalf("unanchored media endpoint %v", dst)
		}
		return dst
	}
	main, spare := a.Env.Routing().Trunk("primary"), a.Env.Routing().Trunk("backup")
	start := time.Now()
	var resume, finalAttempt, probe time.Time
	var seq uint16
	sessions := make(map[string]string)
	earlyPackets, answeredPackets := 0, 0
	for i := 0; i <= n; i++ {
		id, carrier, peer := "backup", backup, spareRTP
		wantPrimary := 1
		if i < n {
			waitUntil(start.Add(time.Duration(i) * gap))
			finalAttempt = time.Now()
			if finalAttempt.Sub(start) >= rest {
				t.Fatalf("attempt %d outside the pause", i+1)
			}
		} else {
			id, carrier, peer = "primary", primary, mainRTP
			wantPrimary = 2
			waitUntil(resume)
			probe = time.Now()
		}
		// Check actual packet delivery while the caller processes the
		// alternate's 183, before it accepts a final answer.
		early := false
		u.OnProvisional = func(m *sip.Message) {
			if m.StatusCode != 183 || early {
				return
			}
			inv := carrier.lastInvite()
			if inv == nil || inv.CallID() != m.CallID() {
				t.Fatal("provisional response from unexpected peer")
			}
			rtpBetween(t, phoneRTP, peer, target(m.Body), target(inv.Body), 1, &seq)
			early = true
			earlyPackets++
		}
		setup, stop := context.WithTimeout(ctx, 4*time.Second)
		d, res, err := u.Call(setup, "tel:+442079460001")
		stop()
		if err != nil || res == nil || res.StatusCode != 200 {
			t.Fatalf("call %d setup: %v", i+1, err)
		}
		if i == 0 {
			// Start counting from the alternate's answer, after the 503
			// must have been processed. Make the primary answer immediately
			// if routing sends an unexpected call back to it.
			if refused := primary.lastInvite(); refused == nil || refused.CallID() != d.CallID {
				t.Fatal("the backup answer did not match the initial refused call")
			}
			resume = time.Now().Add(rest)
			primary.mu.Lock()
			primary.reject, primary.retryAfter = 0, ""
			primary.mu.Unlock()
		}
		if _, seen := sessions[d.CallID]; seen || early != (i < n) {
			t.Fatalf("unexpected dialog or provisional media for call %d", i+1)
		}
		sessions[d.CallID] = id
		inv := carrier.lastInvite()
		if inv == nil || inv.CallID() != d.CallID {
			t.Fatalf("call %d did not reach %s", i+1, id)
		}
		if primary.inviteCount() != wantPrimary || backup.inviteCount() != min(i+1, n) {
			t.Fatalf("call %d: primary=%d backup=%d", i+1, primary.inviteCount(), backup.inviteCount())
		}
		outbound, inbound := target(res.Body), target(inv.Body)
		audio := func() {
			t.Helper()
			for j := range 10 {
				if j > 0 {
					waitUntil(time.Now().Add(20 * time.Millisecond))
				}
				rtpBetween(t, phoneRTP, peer, outbound, inbound, 1, &seq)
				answeredPackets++
			}
		}
		audio()
		if i == n-1 {
			// The last alternate dialog must still pass audio and its own
			// BYE after the preferred peer becomes eligible for new calls.
			if time.Since(start) >= rest {
				t.Fatal("last alternate answered too late")
			}
			waitUntil(resume)
			audio()
		}
		release, stop := context.WithTimeout(ctx, 3*time.Second)
		bye, err := u.Hangup(release, d)
		stop()
		if err != nil || bye == nil || bye.StatusCode != 200 {
			t.Fatalf("call %d release: %v", i+1, err)
		}
		select {
		case b := <-carrier.byes:
			if b.CallID() != d.CallID {
				t.Fatalf("call %d released the wrong peer dialog", i+1)
			}
		case <-time.After(time.Second):
			t.Fatalf("call %d never reached its peer on release", i+1)
		}
		until := time.Now().Add(time.Second)
		for a.Calls.LiveCount() != 0 || main.Active.Load() != 0 || spare.Active.Load() != 0 || len(a.relay.Load().Sessions()) != 0 {
			if time.Now().After(until) {
				t.Fatalf("call %d left a live leg, carrier slot or relay", i+1)
			}
			waitUntil(time.Now().Add(5 * time.Millisecond))
		}
	}
	if main.Failed.Load() != 1 || spare.Failed.Load() != 0 || main.Total.Load() != 2 || spare.Total.Load() != n || len(primary.byes) != 0 || len(backup.byes) != 0 {
		t.Fatal("carrier bookkeeping disagrees with observed signalling")
	}
	if err := u.Register(ctx, 0); err != nil {
		t.Fatal(err)
	}
	a.Calls.Flush()
	stats := a.Calls.Stats()
	if !stats.Enabled || stats.Pending != 0 || stats.Dropped != 0 || stats.Errors != 0 || stats.Degraded {
		t.Fatalf("CDR writer: %+v", stats)
	}
	// A carrier refusal followed by another answer must leave exactly
	// one serving record, naming the peer that actually answered.
	files, err := filepath.Glob(filepath.Join(a.Env.Cfg().Data.Dir, "cdr", "cdr-*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			var c calls.Call
			if err := json.Unmarshal(scan.Bytes(), &c); err != nil {
				t.Fatal(err)
			}
			if c.Function != "scscf" {
				continue
			}
			want, ok := sessions[c.CallID]
			if !ok || c.State != "ended" || c.Answered.IsZero() || c.Duration <= 0 || c.Trunk != want {
				t.Fatalf("unexpected serving record for %s, wanted %s", c.Trunk, want)
			}
			delete(sessions, c.CallID)
		}
		if err := scan.Err(); err != nil {
			t.Fatal(err)
		}
	}
	if len(sessions) != 0 {
		t.Fatalf("%d serving records missing", len(sessions))
	}
	t.Logf("rest=%v attempts=%d last_attempt=%v post_expiry_probe=%v primary_refusals=1 backup_answers=%d post_expiry_primary_answers=1", rest, n, finalAttempt.Sub(start), probe.Sub(start), n)
	t.Logf("matching_releases=%d early_pcma_packets_each_way=%d answered_pcma_packets_each_way=%d serving_cdrs=%d live_legs=0 active_slots=0 relay_sessions=0", n+1, earlyPackets, answeredPackets, n+1)
	t.Log("Synthetic Cx peer and SIP endpoints. Local call records only. No external billing, rating, sustained speech quality or competitor run.")
}
