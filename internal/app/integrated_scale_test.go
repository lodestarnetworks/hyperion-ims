package app

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func scaleParam(t *testing.T, key string, def, limit int) int {
	if s := os.Getenv("HX_SCALE_" + key); s != "" {
		v, e := strconv.Atoi(s)
		if e != nil || v < 1 || v > limit {
			t.Fatalf("invalid %s", key)
		}
		return v
	}
	return def
}

type wave struct {
	elapsed time.Duration
	times   []time.Duration
	errors  int
	first   error
}

func runWave(total, workers int, spread time.Duration, fn func(i int) error) wave {
	var result wave
	result.times = make([]time.Duration, total)
	var wg sync.WaitGroup
	var mu sync.Mutex
	start := time.Now()
	for k := 0; k < workers; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := k; i < total; i += workers {
				if spread != 0 {
					time.Sleep(time.Until(start.Add(time.Duration(float64(i) * float64(spread) / float64(total)))))
				}
				at := time.Now()
				err := fn(i)
				result.times[i] = time.Since(at)
				if err != nil {
					mu.Lock()
					result.errors++
					if result.first == nil {
						result.first = fmt.Errorf("index=%d: %w", i, err)
					}
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	result.elapsed = time.Since(start)
	sort.Slice(result.times, func(i, j int) bool { return result.times[i] < result.times[j] })
	return result
}
func (v wave) report(t *testing.T, title string) {
	n := len(v.times)
	t.Logf("%s count=%d failed=%d seconds=%.3f rate=%.1f/s p50=%s p95=%s p99=%s max=%s", title, n, v.errors, v.elapsed.Seconds(), float64(n)/v.elapsed.Seconds(), v.times[n/2], v.times[n*95/100], v.times[n*99/100], v.times[n-1])
	if v.first != nil {
		t.Fatalf("%s first failure: %v", title, v.first)
	}
}

func scaleTarget(b []byte) (netip.AddrPort, error) {
	s, err := sdp.Parse(b)
	if err != nil || len(s.Media) == 0 {
		return netip.AddrPort{}, fmt.Errorf("invalid SDP")
	}
	addr, ok := s.Addr(s.Media[0])
	port := s.Media[0].Port
	if !ok || !addr.IsLoopback() || port < 10000 || port >= 23000 {
		return netip.AddrPort{}, fmt.Errorf("outside test relay")
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

// Use the same monotonic clock at both synthetic endpoints. Include the
// planned send time in the diagnostic, but measure actual send-to-receive
// separately so a CPU-starved generator does not get reported as wire delay.
type delayCounts [1001]uint64

func (h *delayCounts) observe(d time.Duration) {
	h[max(0, min(int64(d/(100*time.Microsecond)), 1000))]++
}
func (h *delayCounts) add(src delayCounts) {
	for i, n := range src {
		h[i] += n
	}
}
func (h delayCounts) quantile(p float64) time.Duration {
	var total, seen uint64
	for _, n := range h {
		total += n
	}
	for j, n := range h {
		seen += n
		if float64(seen) >= p*float64(total) {
			return time.Duration(j) * 100 * time.Microsecond
		}
	}
	return 100 * time.Millisecond
}

// TestIntegratedVoiceLoad measures authenticated subscribers using a fixed
// number of local SIP transports, two account legs per call, built-in TAS,
// real RTP endpoints, and the live compiled proxy and media implementations.
// It deliberately cannot run on a host with any non-loopback interface.
func TestIntegratedVoiceLoad(t *testing.T) {
	if os.Getenv("HX_SCALE_VOICE") != "1" {
		t.Skip("isolated qualification only")
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("run in a private loopback-only namespace")
	}
	lines := scaleParam(t, "LINES", 2000, 100000)
	calls := scaleParam(t, "CALLS", 100, 1500)
	if calls*2 > lines {
		t.Fatal("too few lines")
	}
	workers := scaleParam(t, "WORKERS", 16, 128)
	seconds := scaleParam(t, "SECONDS", 15, 7200)
	rounds := scaleParam(t, "ROUNDS", 1, 200)
	if seconds > 100*rounds {
		t.Fatal("renew more often")
	}
	offset := scaleParam(t, "OFFSET", 1, 2000000)
	paired := os.Getenv("HX_SCALE_PAIR") == "1"
	configure := func(c *config.Config) {
		off := false
		if !paired {
			c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060", Workers: 4})
		}
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lab", Name: c.Accounts.Name, Media: "builtin", MediaInterface: "outside", SRTP: "auto", EarlyRingback: &off, Registration: config.RegTimes{Min: 60, Default: 120, Max: 180}, Keepalive: config.D(30 * time.Second)}
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 10000, 22999
		if paired {
			c.Cluster.Heartbeat = config.D(250 * time.Millisecond)
			c.Cluster.DeadAfter = config.D(3 * time.Second)
			c.Media.Builtin.PortMax = 16499
			if c.Node.Name == "south" {
				c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 16500, 22999
			}
		}
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "outside", Address: "127.0.0.1"}, {Name: "core", Address: "127.0.0.1"}}
		c.Timers.Linger = config.D(32 * time.Second)
		c.SIPGuard.Trusted = []string{"127.0.0.0/8"}
		c.Performance.MemLimitMB = 3200
	}
	var nodes []*App
	ports := []int{28060}
	if paired {
		hss := &fakeHSS{}
		hss.start(t)
		one := clusterNode(t, hss, "north", "alpha", "full", 24310, nil, configure)
		two := clusterNode(t, hss, "south", "beta", "full", 24320, one, configure)
		eventuallyApp(t, "cluster up", func() bool { return one.Cluster.Alive("south") && two.Cluster.Alive("north") })
		nodes = []*App{one, two}
		ports = []int{24313, 24323}
	} else {
		one, _ := startTAS(t, configure)
		nodes = []*App{one}
	}
	totals := func() (sessions, free, all, live, answered, server, client int) {
		for _, a := range nodes {
			relay := a.relay.Load()
			if relay == nil {
				t.Fatal("no media engine")
			}
			s, f, n, _ := relay.Capacity()
			l, b := a.Calls.Count()
			r, c := a.TL.Counts()
			sessions += s
			free += f
			all += n
			live += l
			answered += b
			server += r
			client += c
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds+360)*time.Second)
	defer cancel()

	transports := make([]*ua.Transport, min(128, lines))
	for i := range transports {
		tr, e := ua.Listen(fmt.Sprintf("127.33.0.%d:31000", i+1))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(tr.Close)
		transports[i] = tr
	}
	users := make([]*ua.UA, lines)
	entries := make([]accounts.User, lines)
	for i := range users {
		id := fmt.Sprintf("441%09d", offset+i)
		entries[i] = accounts.User{Username: id, Number: id, HA1: accounts.HA1(id, "lab", deskPass), Enabled: true, Source: accounts.SourceSync}
		addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(ports[i%len(ports)]))
		u, e := ua.New(transports[i%len(transports)], ua.Config{IMSI: id, Username: id, Password: deskPass, Domain: voiceDomain, PCSCF: addr})
		if e != nil {
			t.Fatal(e)
		}
		users[i] = u
	}
	for _, a := range nodes {
		status := accounts.SyncStatus{}
		if err := a.A.Users.Sync(entries, &status); err != nil || status.Added != lines || status.Skipped != 0 {
			t.Fatalf("directory load: %v added=%d skipped=%d", err, status.Added, status.Skipped)
		}
	}
	entries = nil
	counts := func(want int) {
		t.Helper()
		acc, bindings := 0, 0
		for _, a := range nodes {
			m, n := a.A.Counts()
			acc += m
			bindings += n
		}
		if acc != want || bindings != want {
			t.Fatalf("accounts=%d bindings=%d want=%d", acc, bindings, want)
		}
	}
	register := func(exp int) func(int) error { return func(i int) error { return users[i].Register(ctx, exp) } }
	// Synchronize independent isolated pairs. Use wall time for comparing
	// machines, and a monotonic clock for each pair's packet pacing.
	if x := os.Getenv("HX_SCALE_START"); x != "" {
		stamp, err := strconv.ParseInt(x, 10, 64)
		delay := time.Until(time.Unix(stamp, 0))
		if err != nil || delay < 0 || delay > 5*time.Minute {
			t.Fatal("test start time must be in the next 5 minutes")
		}
		time.Sleep(delay)
	}
	runWave(lines, workers, 0, register(180)).report(t, "register")
	counts(lines)
	checkPeer := func(present bool) {
		if !paired {
			return
		}
		before := time.Now()
		eventuallyApp(t, "all replicated contacts", func() bool {
			for i := range users {
				other := nodes[(i+1)%2]
				if (len(other.A.RemoteNodes(users[i].Cfg.Username, other.Cluster.Alive)) == 1) != present {
					return false
				}
			}
			return true
		})
		t.Logf("peer convergence lines=%d present=%v elapsed=%s", lines, present, time.Since(before))
	}
	checkPeer(true)
	endpoints := make([]*net.UDPConn, 2*calls)
	targets := make([]netip.AddrPort, 2*calls)
	offers := make([]chan []byte, calls)
	dialogs := make([]*ua.Dialog, calls)
	for i := range endpoints {
		sock, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { sock.Close() })
		endpoints[i] = sock
		users[i].MediaSDP = pcmaSDP
		users[i].MediaPort = sock.LocalAddr().(*net.UDPAddr).Port
		if i%2 == 1 {
			offer := make(chan []byte, 1)
			offers[i/2] = offer
			users[i].SetOnInvite(func(_ *ua.Dialog, req *sip.Message) (int, []byte) {
				select {
				case offer <- req.Body:
					return 200, pcmaSDP(users[i].MediaPort)
				default:
					return 486, nil
				}
			})
		}
	}
	runWave(calls, min(workers, 24), 0, func(i int) error {
		x := 2 * i
		d, resp, err := users[x].Call(ctx, users[x+1].IMPU)
		if err != nil {
			return err
		}
		dialogs[i] = d
		select {
		case b := <-offers[i]:
			if targets[x+1], err = scaleTarget(b); err != nil {
				return err
			}
			targets[x], err = scaleTarget(resp.Body)
			return err
		case <-time.After(3 * time.Second):
			return fmt.Errorf("callee never rang")
		}
	}).report(t, "setup")
	sessions, free, all, live, answered, _, _ := totals()
	t.Logf("held=%d call_legs=%d answered_legs=%d anchors=%d pool_used=%d pool_total=%d", calls, live, answered, sessions, all-free, all)
	if sessions != calls*2 || answered < 2*calls {
		t.Fatal("insufficient active calls")
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	t.Logf("lab_including_endpoints_heap=%d stacks=%d goroutines=%d", stats.HeapAlloc, stats.StackInuse, runtime.NumGoroutine())
	// Pace the registration renewals through the same interval as both-way
	// 20 ms G.711 traffic. Two real anchor legs must relay each packet.
	renew := make(chan wave, 1)
	duration := time.Duration(seconds) * time.Second
	go func() {
		renew <- runWave(lines*rounds, workers, duration, func(i int) error { return users[i%lines].Register(ctx, 180) })
	}()
	const frame = 20 * time.Millisecond
	var delivered atomic.Int64
	var late, lateSend, lateDelivery atomic.Int64
	var aggregateMu sync.Mutex
	var delivery, sendLag delayCounts
	var wg sync.WaitGroup
	errors := make(chan error, 2*len(endpoints))
	base := time.Now().Add(50 * time.Millisecond)
	frames := seconds * 50
	for i, sock := range endpoints {
		wg.Add(2)
		start := base.Add(time.Duration(i/2) * frame / time.Duration(calls))
		go func() {
			defer wg.Done()
			var lag delayCounts
			defer func() { aggregateMu.Lock(); sendLag.add(lag); aggregateMu.Unlock() }()
			var packet [172]byte
			packet[0] = 128
			packet[1] = 8
			binary.BigEndian.PutUint32(packet[8:], uint32(i+11001))
			for step := 0; step < frames; step++ {
				due := start.Add(time.Duration(step) * frame)
				time.Sleep(time.Until(due))
				binary.BigEndian.PutUint16(packet[2:], uint16(step+1))
				binary.BigEndian.PutUint32(packet[4:], uint32(step*160))
				now := time.Now()
				lag.observe(now.Sub(due))
				if now.Sub(due) > frame {
					lateSend.Add(1)
				}
				binary.BigEndian.PutUint64(packet[12:20], uint64(now.Sub(base)))
				if _, e := sock.WriteToUDPAddrPort(packet[:], targets[i]); e != nil {
					errors <- e
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			var buf [2048]byte
			var sample delayCounts
			defer func() { aggregateMu.Lock(); delivery.add(sample); aggregateMu.Unlock() }()
			for step := 0; step < frames; step++ {
				due := start.Add(time.Duration(step) * frame)
				sock.SetReadDeadline(due.Add(2 * time.Second))
				sz, src, e := sock.ReadFromUDPAddrPort(buf[:])
				if e != nil || sz != 172 || src != targets[i] || buf[1] != 8 || binary.BigEndian.Uint16(buf[2:]) != uint16(step+1) || binary.BigEndian.Uint32(buf[8:]) != uint32((i^1)+11001) {
					errors <- fmt.Errorf("invalid media endpoint=%d frame=%d bytes=%d err=%v", i, step, sz, e)
					return
				}
				arrival := time.Now()
				delta := arrival.Sub(base) - time.Duration(binary.BigEndian.Uint64(buf[12:20]))
				if delta < 0 {
					errors <- fmt.Errorf("invalid payload timestamp")
					return
				}
				sample.observe(delta)
				if delta > frame {
					lateDelivery.Add(1)
				}
				delivered.Add(1)
				if arrival.Sub(due) > frame {
					late.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	finishedAt := time.Now()
	elapsed := finishedAt.Sub(base)
	if abs := (finishedAt.UnixNano() - base.UnixNano()) - int64(elapsed); abs > int64(50*time.Millisecond) || abs < -int64(50*time.Millisecond) {
		t.Error("lab clock changed during traffic")
	}
	t.Logf("traffic nodes=%d first_line=%d lines=%d calls=%d begin_ns=%d end_ns=%d", len(nodes), offset, lines, calls, base.UnixNano(), finishedAt.UnixNano())
	if sessions, _, _, live, answered, _, _ := totals(); sessions != calls*2 || answered < 2*calls || live < answered {
		t.Errorf("call disappeared before release: sessions=%d live=%d answered=%d", sessions, live, answered)
	}
	close(errors)
	refresh := <-renew
	t.Logf("media_expected=%d delivered=%d elapsed=%s after_20ms=%d failed_endpoints=%d", frames*len(endpoints), delivered.Load(), elapsed, late.Load(), len(errors))
	t.Logf("sender_after_20ms=%d delivery_over_20ms=%d sender_p99=%s wire_p50=%s wire_p95=%s wire_p99=%s wire_p999=%s (100us bins capped at 100ms)", lateSend.Load(), lateDelivery.Load(), sendLag.quantile(0.99), delivery.quantile(0.5), delivery.quantile(0.95), delivery.quantile(0.99), delivery.quantile(0.999))
	if lateDelivery.Load()*100 > delivered.Load() || lateSend.Load()*100 > delivered.Load() {
		t.Error("over 1% delivery or generator timestamps exceeded one frame interval")
	}
	refresh.report(t, "refresh")
	counts(lines)
	if e := <-errors; e != nil {
		t.Fatal(e)
	}
	if elapsed > duration+250*time.Millisecond || delivered.Load() != int64(frames*len(endpoints)) {
		t.Error("pacing or packet count failed")
	}
	runWave(calls, workers, 0, func(i int) error {
		resp, e := users[i*2].Hangup(ctx, dialogs[i])
		if e != nil {
			return e
		}
		if resp.StatusCode != 200 {
			return fmt.Errorf("BYE %d", resp.StatusCode)
		}
		return nil
	}).report(t, "release")
	runWave(lines, workers, 0, register(0)).report(t, "deregister")
	counts(0)
	checkPeer(false)
	end := time.Now().Add(42 * time.Second)
	for {
		sessions, free, all, live, _, srv, cli := totals()
		if srv+cli+live+sessions == 0 && free == all {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("leak: server=%d client=%d legs=%d media=%d free=%d/%d", srv, cli, live, sessions, free, all)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, a := range nodes {
		st := a.A.SnapshotStatus()
		t.Logf("checkpoint completed=%d bytes=%d failed=%d elapsed=%v", st.Publications, st.Bytes, st.Failures, st.Duration)
		if st.Failures != 0 || !st.DirtySince.IsZero() {
			t.Errorf("checkpoint not healthy: %+v", st)
		}
		for _, v := range a.TL.Usage() {
			if v.Used != 0 || v.Refused != 0 {
				t.Fatalf("unexpected transaction pressure: %+v", v)
			}
		}
	}
	t.Log("drained all registrations, call legs, transactions and media")
}
