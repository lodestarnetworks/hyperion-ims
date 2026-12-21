package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestMillionDigestRegistration uses one real UDP REGISTER/challenge/
// authenticated REGISTER/200 exchange per synthetic line. Registration
// leases remain at the registrar while the generator retires idle handlers.
// No subscriber, password, listener or peer comes from operator settings.
func TestMillionDigestRegistration(t *testing.T) {
	if os.Getenv("HX_SCALE_REGISTER") != "1" {
		t.Skip("opt-in isolated registration test")
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("requires an isolated loopback-only network namespace")
	}
	lines := scaleParam(t, "LINES", 1000000, 1000000)
	rate := scaleParam(t, "RATE", 1664, 1750)
	workers := scaleParam(t, "WORKERS", 16, 128)
	if lines < 128 || rate < 1600 {
		t.Fatal("requires 128+ lines and 1600-1750 lines/s")
	}
	checkpoint := 500 * time.Millisecond
	if raw, set := os.LookupEnv("HX_SCALE_CHECKPOINT"); set {
		checkpoint, err = time.ParseDuration(raw)
		if err != nil || checkpoint < 100*time.Millisecond || checkpoint > time.Minute {
			t.Fatal("HX_SCALE_CHECKPOINT must be a duration between 100ms and 1m")
		}
	}
	const expiry = 3600
	dir := t.TempDir()
	old := debug.SetMemoryLimit(3200 << 20)
	defer debug.SetMemoryLimit(old)
	configure := func(c *config.Config) {
		c.Data.Dir = dir
		c.Listeners = append(c.Listeners, config.Listener{Name: "account", Proto: "udp", Address: "127.0.0.1:28060", Workers: 4})
		off := false
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"account"}, Domain: voiceDomain, Realm: "lab", Media: "builtin", MediaInterface: "outside", SRTP: "auto", EarlyRingback: &off, Registration: config.RegTimes{Min: 60, Default: expiry, Max: expiry}, Keepalive: config.D(30 * time.Second)}
		c.Accounts.BindingSnapshotInterval = config.D(checkpoint)
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 10000, 22999
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "outside", Address: "127.0.0.1"}, {Name: "core", Address: "127.0.0.1"}}
		c.Timers.Linger = config.D(32 * time.Second)
		c.SIPGuard.Trusted = []string{"127.0.0.0/8"}
		c.Performance.MemLimitMB = 3200
		c.Admission.Server = 131072
	}
	addr := netip.MustParseAddrPort("127.0.0.1:28060")
	var transports [128]*ua.Transport
	for i := range transports {
		tr, e := ua.Listen(fmt.Sprintf("127.33.0.%d:31000", i+1))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(tr.Close)
		transports[i] = tr
	}
	name := func(i int) string { return strconv.Itoa(441000000001 + i) }
	endpoint := func(i int) (*ua.UA, error) {
		id := name(i)
		return ua.New(transports[i%len(transports)], ua.Config{IMSI: id, Username: id, Password: deskPass, Domain: voiceDomain, PCSCF: addr})
	}
	logCheckpoint := func(t *testing.T, a *App, phase string) {
		t.Helper()
		st := a.A.SnapshotStatus()
		stamp := func(v time.Time) string {
			if v.IsZero() {
				return "-"
			}
			return v.UTC().Format(time.RFC3339Nano)
		}
		t.Logf("phase=%s checkpoint_interval=%s bytes=%d publications=%d failures=%d dirty_since=%s last_success=%s duration=%s", phase, checkpoint, st.Bytes, st.Publications, st.Failures, stamp(st.DirtySince), stamp(st.LastSuccess), st.Duration)
		if st.Failures != 0 {
			t.Fatalf("failed contact checkpoints: %d", st.Failures)
		}
		if phase == "closed" && (st.Publications == 0 || st.LastSuccess.IsZero() || !st.DirtySince.IsZero() || st.Bytes == 0) {
			t.Fatal("final checkpoint not confirmed")
		}
	}
	status := func(t *testing.T, a *App, phase string, want int) {
		t.Helper()
		users, bindings := a.A.Counts()
		server, client := a.TL.Counts()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		rss, peak := registrationRSS()
		t.Logf("phase=%s live_accounts=%d live_bindings=%d retained_server_tx=%d client_tx=%d heap_MiB=%d rss_MiB=%d peak_rss_MiB=%d", phase, users, bindings, server, client, m.HeapAlloc>>20, rss, peak)
		logCheckpoint(t, a, phase)
		if users != want || bindings != want {
			t.Fatalf("expected %d current registrations", want)
		}
		if peak > 3800 {
			t.Fatal("memory ceiling exceeded")
		}
		for _, v := range a.TL.Usage() {
			if v.Refused != 0 {
				t.Fatalf("unexpected transaction rejection %+v", v)
			}
		}
	}
	var start, finished time.Time
	verify := func(t *testing.T, a *App) {
		t.Helper()
		begin := time.Now()
		for i := range lines {
			id := name(i)
			b := a.A.Bindings(id)
			src := transports[i%len(transports)].Local().String()
			if len(b) != 1 || b[0].User != id || b[0].CSeq != 2 || b[0].Contact != "sip:"+id+"@"+src || b[0].Received != src || b[0].Listener != "account" || !strings.EqualFold(b[0].Proto, "udp") || b[0].Expires.Before(start.Add(expiry*time.Second)) || b[0].Expires.After(finished.Add(expiry*time.Second)) || !a.A.Registered(id) {
				t.Fatalf("missing or incorrect digest registration, lease or destination at index %d", i)
			}
		}
		t.Logf("verified every username, number lookup, Contact, received socket, UDP listener, CSeq 2 and 3600s lease: %d in %v", lines, time.Since(begin))
	}
	route := func(t *testing.T, a *App) {
		t.Helper()
		from, err := endpoint(0)
		if err != nil {
			t.Fatal(err)
		}
		defer from.Detach()
		to, err := endpoint(lines - 1)
		if err != nil {
			t.Fatal(err)
		}
		defer to.Detach()
		from.MediaSDP, from.MediaPort = pcmaSDP, 41200
		to.MediaSDP, to.MediaPort = pcmaSDP, 41202
		rang := make(chan bool, 1)
		to.SetOnInvite(func(_ *ua.Dialog, m *sip.Message) (int, []byte) {
			select {
			case rang <- strings.Contains(m.RequestURI, name(lines-1)):
			default:
			}
			return 200, pcmaSDP(to.MediaPort)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		dlg, r, e := from.Call(ctx, to.IMPU)
		if e != nil || r == nil || r.StatusCode != 200 {
			t.Fatalf("destination call failed: %v", e)
		}
		select {
		case ok := <-rang:
			if !ok {
				t.Fatal("unexpected contact")
			}
		case <-ctx.Done():
			t.Fatal("destination contact never rang")
		}
		if r, e = from.Hangup(ctx, dlg); e != nil || r == nil || r.StatusCode != 200 {
			t.Fatalf("BYE: %v", e)
		}
		t.Log("authenticated first-to-last call reached registered destination, answered and released without another REGISTER")
	}
	t.Logf("target=%d UDP generators=%d rate=%d/s workers=%d GOMAXPROCS=%d server_limit=131072 linger=32s", lines, len(transports), rate, workers, runtime.GOMAXPROCS(0))
	if !t.Run("register", func(t *testing.T) {
		a, _ := startTAS(t, configure)
		entries := make([]accounts.User, lines)
		for i := range entries {
			id := name(i)
			entries[i] = accounts.User{Username: id, Number: id, HA1: accounts.HA1(id, "lab", deskPass), Enabled: true, Source: accounts.SourceSync}
		}
		st := accounts.SyncStatus{}
		if err := a.A.Users.Sync(entries, &st); err != nil || st.Added != lines || st.Skipped != 0 {
			t.Fatalf("directory load: %v, added=%d skipped=%d", err, st.Added, st.Skipped)
		}
		entries = nil
		debug.FreeOSMemory()
		status(t, a, "directory", 0)
		start = time.Now()
		for base := 0; base < lines; base += 100000 {
			n := min(100000, lines-base)
			wave := runWave(n, workers, time.Duration(n)*time.Second/time.Duration(rate), func(i int) error {
				u, e := endpoint(i + base)
				if e != nil {
					return e
				}
				defer u.Detach()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				return u.Register(ctx, expiry)
			})
			wave.report(t, "digest")
			status(t, a, "register", base+n)
		}
		finished = time.Now()
		var tx, rx uint64
		for _, tr := range transports {
			tx += tr.Sent.Load()
			rx += tr.Recv.Load()
		}
		t.Logf("elapsed=%v completed=%d average=%.1f/s generator_tx=%d generator_rx=%d", finished.Sub(start), lines, float64(lines)/finished.Sub(start).Seconds(), tx, rx)
		if tx < 2*uint64(lines) || rx < 2*uint64(lines) {
			t.Fatal("incomplete challenge exchange count")
		}
		verify(t, a)
		route(t, a)
		// Avoid retaining two application instances through the old UDP
		// transaction timers during an in-process reload of a full node.
		if lines >= 100000 {
			deadline := time.Now().Add(45 * time.Second)
			for {
				srv, cli := a.TL.Counts()
				if srv+cli == 0 && a.Calls.LiveCount() == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("drain timeout: server=%d client=%d", srv, cli)
				}
				time.Sleep(100 * time.Millisecond)
			}
			for _, v := range a.TL.Usage() {
				if v.Used != 0 || v.Refused != 0 {
					t.Fatalf("transaction accounting residual: %+v", v)
				}
			}
		}
		status(t, a, "before_shutdown", lines)
		begin := time.Now()
		a.Close()
		t.Logf("graceful shutdown and final publication=%v", time.Since(begin))
		logCheckpoint(t, a, "closed")
	}) {
		return
	}
	debug.FreeOSMemory()
	t.Run("fresh_app", func(t *testing.T) {
		begin := time.Now()
		a, _ := startTAS(t, configure)
		t.Logf("fresh application start with saved directory and contacts=%v", time.Since(begin))
		status(t, a, "restored", lines)
		verify(t, a)
		route(t, a)
		status(t, a, "restored_and_routed", lines)
	})
}

func registrationRSS() (rss, peak int) {
	b, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "VmRSS:":
			rss, _ = strconv.Atoi(f[1])
		case "VmHWM:":
			peak, _ = strconv.Atoi(f[1])
		}
	}
	return rss / 1024, peak / 1024
}
