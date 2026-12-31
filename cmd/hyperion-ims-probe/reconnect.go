package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A finite lab refresh wave. The same synthetic UAs and sockets first
// register, refresh a seeded subset, then withdraw. This is a signalling
// measurement only. A successful REGISTER does not establish reachability.
type reconnectPlan struct {
	Population     int           `json:"population"`
	First          int           `json:"first"`
	Percent        int           `json:"percent"`
	Seed           uint64        `json:"seed"`
	PerSocket      int           `json:"ues_per_socket"`
	Concurrent     int           `json:"max_in_flight"`
	Ramp           time.Duration `json:"ramp_ns"`
	Window         time.Duration `json:"window_ns"`
	FrontLoaded    bool          `json:"front_loaded"`
	Retries        int           `json:"max_retries"`
	RefreshTimeout time.Duration `json:"refresh_timeout_ns"`
	CheckInbound   bool          `json:"check_inbound"`
	Then           string        `json:"then,omitempty"` // the edge that the wave registers with, unless it is the same

	// before, when set, is called once every device is registered. The wave
	// starts when it returns, with what it says was done to the servers.
	before func(context.Context) (string, error)
}

// leased is how long a registration is asked for. The wave has to come before
// the first ones run out.
const leased = time.Hour

func (p reconnectPlan) size() int { return (p.Population*p.Percent + 50) / 100 }

func labDestination(addr string) (netip.AddrPort, error) {
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.AddrPort{}, errors.New("supply -pcscf with a loopback IPv4 address and port")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return netip.AddrPort{}, err
	}
	return dst, checkLab(dst, ifs)
}

// labIMSI is the nth synthetic identity, from 1 on.
func labIMSI(n int) string { return fmt.Sprintf("9997%011d", n) }

func labUE(tr *ua.Transport, id string, dst netip.AddrPort) (*ua.UA, error) {
	return ua.New(tr, ua.Config{IMSI: id, Domain: "ims.mnc070.mcc999.3gppnetwork.org", K: demoK, OPc: demoOPc, PCSCF: dst})
}

func checkLab(dst netip.AddrPort, ifs []net.Interface) error {
	if len(ifs) != 1 || ifs[0].Flags&net.FlagLoopback == 0 || ifs[0].Flags&net.FlagUp == 0 ||
		!dst.Addr().Is4() || !dst.Addr().IsLoopback() || dst.Port() == 0 {
		return errors.New("probe requires an isolated loopback-only namespace and an explicit IPv4 loopback P-CSCF port")
	}
	return nil
}

func (p reconnectPlan) validate() error {
	if p.Population < 1 || p.Population > 100000 || p.Percent < 1 || p.Percent > 100 || p.size() == 0 {
		return errors.New("choose 1..100000 UEs and 1..100 percent, with at least one selected UE")
	}
	if p.First < 1 || p.First+p.Population > 1000000 {
		return errors.New("choose identities from 1 to 999999")
	}
	if p.PerSocket < 1 || p.PerSocket > 64 || p.Population > 4096*p.PerSocket || p.Concurrent < 1 || p.Concurrent > 256 {
		return errors.New("choose 1..64 UEs per socket, at most 4096 sockets and 1..256 concurrent registrations")
	}
	if p.Ramp < time.Second || p.Ramp > 20*time.Minute || p.Window < time.Second || p.Window > 20*time.Minute {
		return errors.New("ramp and window must be between 1s and 20m")
	}
	if p.Retries < 0 || p.Retries > 3 || p.Ramp+p.Window*time.Duration(1+p.Retries) > 50*time.Minute {
		return errors.New("allow 0..3 retries with ramp plus all possible waves within 50m")
	}
	if p.RefreshTimeout < 100*time.Millisecond || p.RefreshTimeout > 10*time.Second {
		return errors.New("choose a refresh deadline between 100ms and 10s")
	}
	if p.CheckInbound && (p.Population < 2 || p.Population > 999) {
		return errors.New("inbound lab checks require 2..999 devices with distinct synthetic aliases")
	}
	if p.CheckInbound && (p.First != 1 || p.Then != "" && p.Percent != 100) {
		return errors.New("inbound lab checks start with the first device, and need all of them to move when any does")
	}
	return nil
}

func (p reconnectPlan) cohort() []int {
	r := rand.New(rand.NewPCG(p.Seed, 1))
	return r.Perm(p.Population)[:p.size()]
}

type timings struct {
	P50  float64 `json:"p50"`
	P95  float64 `json:"p95"`
	P99  float64 `json:"p99"`
	P999 float64 `json:"p99_9"`
	Max  float64 `json:"max"`
}

func percentiles(values []time.Duration) *timings {
	if len(values) == 0 {
		return nil
	}
	slices.Sort(values)
	// Nearest rank, including the worst observation in small samples.
	at := func(n int) float64 {
		return float64(values[(len(values)*n-1)/1000]) / float64(time.Millisecond)
	}
	return &timings{at(500), at(950), at(990), at(999), at(1000)}
}

type waveReport struct {
	Scheduled   int      `json:"scheduled"`
	Attempted   int      `json:"attempted"`
	Sent        int      `json:"sent_procedures"`
	Datagrams   int      `json:"register_datagrams_sent"`
	WriteErrors int      `json:"register_write_errors"`
	Challenged  int      `json:"challenged_procedures"`
	Challenges  int      `json:"challenges_received"`
	OK          int      `json:"ok"`
	Failed      int      `json:"failed"`
	Timeouts    int      `json:"timeouts_in_failed"`
	Refused     int      `json:"registrar_refusals_in_failed"`
	Missed      int      `json:"generator_misses"`
	Elapsed     float64  `json:"elapsed_seconds"`
	Dispatch    *timings `json:"dispatch_lag_ms"`
	Latency     *timings `json:"successful_registration_ms"`
}

type observation struct {
	attempted, ok, timeout bool
	stats                  ua.RegistrationStats
	lag, latency           time.Duration
}

// A front-loaded wave offers the first four fifths of the same seeded
// cohort in the first fifth of the original window. Keep absolute deadlines.
func slotOffset(i, n int, window time.Duration, frontLoaded bool) time.Duration {
	if !frontLoaded || n < 2 {
		return window * time.Duration(i) / time.Duration(n)
	}
	early := n * 4 / 5
	if i < early {
		return (window / 5) * time.Duration(i) / time.Duration(early)
	}
	return window/5 + (window-window/5)*time.Duration(i-early)/time.Duration(n-early)
}

type waveIDs struct {
	attempted, timedOut []int
}

type wavePlan struct {
	window, timeout       time.Duration
	limit                 int
	measured, frontLoaded bool
}

// The measurement schedules one unique device per slot without waiting for
// responses. A saturated generator misses its slot rather than building a
// queue or replaying a burst. Priming and cleanup can wait for a worker.
func (w wavePlan) run(parent context.Context, order []int, register func(context.Context, int, *ua.RegistrationStats) error) (waveReport, waveIDs) {
	ctx, cancel := context.WithTimeout(parent, w.window+2*w.timeout)
	defer cancel()
	slots := make(chan struct{}, w.limit)
	results := make([]observation, len(order))
	var workers sync.WaitGroup
	start := time.Now()
	for i, id := range order {
		due := start.Add(slotOffset(i, len(order), w.window, w.frontLoaded))
		if wait := time.Until(due); wait > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
		if ctx.Err() != nil {
			break
		}
		if w.measured {
			select {
			case slots <- struct{}{}:
			default:
				continue
			}
		} else {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				continue
			}
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer safe.Recover(nil, "registration wave")
			at := time.Now()
			if ctx.Err() != nil || w.measured && (at.Sub(due) > 20*time.Millisecond || at.Sub(start) >= w.window) {
				return
			}
			out := &results[i]
			out.attempted, out.lag = true, at.Sub(due)
			request, stop := context.WithTimeout(ctx, w.timeout)
			defer stop()
			err := register(request, id, &out.stats)
			out.latency, out.ok = time.Since(at), err == nil
			out.timeout = errors.Is(err, ua.ErrTimeout) || errors.Is(err, context.DeadlineExceeded)
		}()
	}
	workers.Wait()
	r := waveReport{Scheduled: len(order), Elapsed: time.Since(start).Seconds()}
	var ids waveIDs
	var lag, latency []time.Duration
	for i, item := range results {
		if !item.attempted {
			continue
		}
		ids.attempted = append(ids.attempted, order[i])
		lag = append(lag, item.lag)
		if item.stats.Datagrams > 0 {
			r.Sent++
		}
		r.Datagrams += item.stats.Datagrams
		r.WriteErrors += item.stats.WriteErrors
		if item.stats.Challenges > 0 {
			r.Challenged++
		}
		r.Challenges += item.stats.Challenges
		if item.ok {
			latency = append(latency, item.latency)
		}
		if item.timeout {
			r.Timeouts++
			ids.timedOut = append(ids.timedOut, order[i])
		} else if item.stats.Refused {
			r.Refused++
		}
	}
	r.Attempted, r.OK = len(ids.attempted), len(latency)
	r.Missed, r.Failed = r.Scheduled-r.Attempted, r.Attempted-r.OK
	r.Dispatch, r.Latency = percentiles(lag), percentiles(latency)
	return r, ids
}

type reconnectReport struct {
	Plan     reconnectPlan   `json:"plan"`
	Prime    waveReport      `json:"prime"`
	Mark     string          `json:"mark,omitempty"` // what the wave waited for
	Waited   float64         `json:"waited_seconds,omitempty"`
	Refresh  *waveReport     `json:"refresh"`
	Withdraw waveReport      `json:"withdraw"`
	Retries  []waveReport    `json:"retry_waves,omitempty"`
	Recovery *recoveryReport `json:"recovery,omitempty"`
	Inbound  *inboundReport  `json:"inbound,omitempty"`
}

type recoveryReport struct {
	Eligible  int `json:"eligible"`
	Retried   int `json:"unique_retried"`
	Extra     int `json:"additional_attempts"`
	Recovered int `json:"recovered_on_retry"`
	Completed int `json:"unique_completed"`
	Missing   int `json:"still_missing"`
}

func (p reconnectPlan) run(ctx context.Context, register func(context.Context, int, int, *ua.RegistrationStats) error, check inboundCheck) reconnectReport {
	all := make([]int, p.Population)
	for i := range all {
		all[i] = i
	}
	attach := func(ctx context.Context, id int, stats *ua.RegistrationStats) error {
		return register(ctx, id, int(leased.Seconds()), stats)
	}
	ramp := wavePlan{window: p.Ramp, timeout: 10 * time.Second, limit: p.Concurrent}
	prime, initial := ramp.run(ctx, all, attach)
	r := reconnectReport{Plan: p, Prime: prime}
	ready := prime.OK == p.Population
	if ready && p.before != nil {
		// Leave time for every wave before the first registration ends.
		spare := leased - p.Ramp - p.Window*time.Duration(1+p.Retries) - time.Minute
		since := time.Now()
		waiting, enough := context.WithTimeout(ctx, spare)
		mark, err := p.before(waiting)
		enough()
		r.Mark, r.Waited, ready = mark, time.Since(since).Seconds(), err == nil
	}
	if ready && ctx.Err() == nil {
		cohort := p.cohort()
		start := time.Now()
		wave := wavePlan{window: p.Window, timeout: p.RefreshTimeout, limit: p.Concurrent, measured: true, frontLoaded: p.FrontLoaded}
		first, ids := wave.run(ctx, cohort, attach)
		r.Refresh = &first
		recovery := &recoveryReport{Eligible: len(cohort), Completed: first.OK}
		// Only transaction timeouts may be retried. Explicit SIP refusals
		// may carry Retry-After advice the UA does not expose. Never retry
		// those, or generator misses, or an already successful identity.
		rng := rand.New(rand.NewPCG(p.Seed, 2))
		for round := 0; round < p.Retries && len(ids.timedOut) > 0 && ctx.Err() == nil; round++ {
			backoff := 250 * time.Millisecond << round
			select {
			case <-ctx.Done():
			case <-time.After(backoff + time.Duration(rng.Int64N(int64(backoff)))):
			}
			if ctx.Err() != nil {
				break
			}
			// Spread retries at no greater mean rate than the original
			// workload, even when the original distribution was bursty.
			wave.frontLoaded = false
			wave.window = max(backoff, p.Window*time.Duration(len(ids.timedOut))/time.Duration(len(cohort)))
			next, nextIDs := wave.run(ctx, ids.timedOut, attach)
			r.Retries = append(r.Retries, next)
			if round == 0 {
				recovery.Retried = next.Attempted
			}
			recovery.Extra += next.Attempted
			recovery.Recovered += next.OK
			recovery.Completed += next.OK
			ids = nextIDs
		}
		recovery.Missing = recovery.Eligible - recovery.Completed
		r.Recovery = recovery
		if p.CheckInbound && check != nil {
			r.Inbound = measureInbound(ctx, start, cohort, check)
		}
	}
	// A timed-out REGISTER may still have created a binding.
	r.Withdraw, _ = ramp.run(context.Background(), initial.attempted,
		func(ctx context.Context, id int, stats *ua.RegistrationStats) error {
			return register(ctx, id, 0, stats)
		})
	return r
}

func (r reconnectReport) complete() bool {
	return r.Recovery != nil && r.Recovery.Missing == 0 && r.Withdraw.OK == r.Plan.Population &&
		(!r.Plan.CheckInbound || r.Inbound != nil && r.Inbound.Missing == 0 && r.Inbound.ReleaseFailures == 0)
}

// firstLine waits for a line with something in it.
func firstLine(ctx context.Context, in io.Reader) (string, error) {
	got := make(chan string, 1)
	go func() {
		defer close(got)
		lines := bufio.NewScanner(in)
		for lines.Scan() {
			if s := strings.TrimSpace(lines.Text()); s != "" {
				got <- s
				return
			}
		}
	}()
	select {
	case s, ok := <-got:
		if !ok {
			return "", errors.New("no line came")
		}
		return s, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func labReconnect(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("lab-reconnect", flag.ContinueOnError)
	addr := fs.String("pcscf", "", "isolated lab P-CSCF (127.x.x.x:port)")
	isolated := fs.Bool("isolated-lab", false, "the lab is a network of its own: take a private or documentation address too")
	wait := fs.Bool("wait", false, "start the refresh wave when a line comes on the standard input, such as: site 1 removed")
	var p reconnectPlan
	fs.StringVar(&p.Then, "then", "", "P-CSCF that the devices register with from the refresh wave on (empty: the same)")
	fs.IntVar(&p.Population, "ues", 100, "distinct synthetic devices starting at 999700000000001")
	fs.IntVar(&p.First, "first", 1, "number of the first of them, for several generators side by side")
	fs.IntVar(&p.Percent, "percent", 53, "percentage selected for re-registration")
	fs.Uint64Var(&p.Seed, "seed", 1, "seed for membership and order")
	fs.IntVar(&p.PerSocket, "per-socket", 1, "devices per UDP socket (consecutive IDs)")
	fs.IntVar(&p.Concurrent, "concurrency", 8, "max simultaneous procedures")
	fs.DurationVar(&p.Ramp, "ramp", 10*time.Second, "window for each of initial registration and withdrawal")
	fs.DurationVar(&p.Window, "window", 5*time.Minute, "window for the first refresh wave")
	fs.BoolVar(&p.FrontLoaded, "front-loaded", false, "schedule the first 80% of devices in the first 20% of the window")
	fs.IntVar(&p.Retries, "retries", 0, "extra refresh attempts for transaction timeouts only (0..3)")
	fs.DurationVar(&p.RefreshTimeout, "refresh-timeout", 10*time.Second, "deadline for each refresh procedure (100ms..10s)")
	fs.BoolVar(&p.CheckInbound, "check-inbound", false, "verify incoming calls to all selected devices after the final wave")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	dst, err := labTarget(*addr, *isolated)
	if err != nil {
		return err
	}
	if err := p.validate(); err != nil {
		return err
	}
	next := dst
	if p.Then != "" {
		if next, err = labTarget(p.Then, *isolated); err != nil {
			return err
		}
	}
	local, err := localFor(dst)
	if err != nil {
		return err
	}
	var tr *ua.Transport
	users := make([]*ua.UA, p.Population)
	for i := range users {
		id := labIMSI(p.First + i)
		if i%p.PerSocket == 0 {
			tr, err = ua.Listen(netip.AddrPortFrom(local, 0).String())
			if err != nil {
				return err
			}
			defer tr.Close()
		}
		users[i], err = labUE(tr, id, dst)
		if err != nil {
			return err
		}
	}
	p.before = func(ctx context.Context) (mark string, err error) {
		if *wait {
			fmt.Fprintf(os.Stderr, "%d devices are registered: type a line to start the wave\n", p.Population)
			mark, err = firstLine(ctx, in)
		}
		for _, u := range users {
			u.Cfg.PCSCF = next
		}
		return mark, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	r := p.run(ctx, func(ctx context.Context, i, expiry int, stats *ua.RegistrationStats) error {
		return users[i].RegisterObserved(ctx, expiry, stats)
	}, inboundCalls(users))
	if err := json.NewEncoder(out).Encode(r); err != nil {
		return err
	}
	if !r.complete() {
		return errors.New("incomplete lab wave, see JSON results")
	}
	return nil
}
