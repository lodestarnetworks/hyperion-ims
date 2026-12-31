package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func trialPlan() reconnectPlan {
	return reconnectPlan{Population: 100, First: 1, Percent: 53, Seed: 123, Concurrent: 8, PerSocket: 1, Ramp: 10 * time.Second, Window: 300 * time.Second, RefreshTimeout: 10 * time.Second}
}

func TestReconnectLimits(t *testing.T) {
	d := netip.MustParseAddrPort("127.0.0.2:5060")
	lo := []net.Interface{{Flags: net.FlagLoopback | net.FlagUp}}
	p := trialPlan()
	if err := checkLab(d, lo); err != nil {
		t.Fatal(err)
	}
	if checkLab(d, append(lo, net.Interface{})) == nil || checkLab(d, nil) == nil ||
		checkLab(netip.MustParseAddrPort("192.0.2.1:5060"), lo) == nil ||
		checkLab(netip.MustParseAddrPort("127.0.0.1:0"), lo) == nil {
		t.Fatal("isolation check accepted a non-lab address, invalid port or interface")
	}
	for _, change := range []func(*reconnectPlan){
		func(p *reconnectPlan) { p.Population = 100001 },
		func(p *reconnectPlan) { p.Population = 4097 },
		func(p *reconnectPlan) { p.PerSocket = 0 },
		func(p *reconnectPlan) { p.Concurrent = 257 },
		func(p *reconnectPlan) { p.Percent = 101 },
		func(p *reconnectPlan) { p.Window = 0 },
		func(p *reconnectPlan) { p.Ramp = 21 * time.Minute },
		func(p *reconnectPlan) { p.Retries = -1 },
		func(p *reconnectPlan) { p.Retries = 4 },
		func(p *reconnectPlan) { p.Retries = 3; p.Window = 15 * time.Minute },
		func(p *reconnectPlan) { p.RefreshTimeout = 99 * time.Millisecond },
		func(p *reconnectPlan) { p.RefreshTimeout = 11 * time.Second },
		func(p *reconnectPlan) { p.CheckInbound = true; p.Population = 1 },
		func(p *reconnectPlan) { p.CheckInbound = true; p.Population = 1000 },
		func(p *reconnectPlan) { p.CheckInbound = true; p.First = 2 },
		func(p *reconnectPlan) { p.CheckInbound = true; p.Then = "127.0.0.3:5060" },
		func(p *reconnectPlan) { p.First = 0 },
		func(p *reconnectPlan) { p.First = 999901 },
	} {
		q := p
		change(&q)
		if q.validate() == nil {
			t.Errorf("invalid plan accepted: %+v", q)
		}
	}
	p.Population, p.PerSocket = 100000, 64
	if p.validate() != nil || p.size() != 53000 {
		t.Fatal("wrong trial cohort")
	}
}

func TestReconnectSeedAndWithdrawal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := trialPlan()
		order := p.cohort()
		if len(order) != 53 || !slices.Equal(order, p.cohort()) {
			t.Fatal("seed not repeatable")
		}
		p.Seed++
		if slices.Equal(order, p.cohort()) {
			t.Fatal("seed ignored")
		}
		p.Seed--
		seen := make(map[int]bool)
		for _, i := range order {
			if seen[i] || i < 0 || i >= p.Population {
				t.Fatalf("invalid identity %d", i)
			}
			seen[i] = true
		}
		var mu sync.Mutex
		events := make([][]int, p.Population)
		r := p.run(t.Context(), func(_ context.Context, id, expiry int, stats *ua.RegistrationStats) error {
			mu.Lock()
			events[id] = append(events[id], expiry)
			mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			return nil
		}, nil)
		if r.Refresh == nil || r.Prime.OK != 100 || r.Refresh.OK != 53 || r.Withdraw.OK != 100 ||
			r.Refresh.Latency.P99 != 5 || r.Refresh.Dispatch.Max != 0 {
			t.Fatalf("unexpected report: %+v / %+v", r, r.Refresh)
		}
		for i, got := range events {
			want := []int{3600, 0}
			if seen[i] {
				want = []int{3600, 3600, 0}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("device %d got %v want %v", i, got, want)
			}
		}
	})
}

func TestReconnectSaturatedGenerator(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// One free worker and a 100ms slot. A 150ms response must
		// miss every other slot without shifting scheduled arrivals.
		t0 := time.Now()
		wave := wavePlan{window: 600 * time.Millisecond, timeout: 10 * time.Second, limit: 1, measured: true}
		got, attempted := wave.run(t.Context(), []int{0, 1, 2, 3, 4, 5},
			func(_ context.Context, id int, stats *ua.RegistrationStats) error {
				if elapsed := time.Since(t0); elapsed != time.Duration(id)*100*time.Millisecond {
					t.Errorf("device %d at %v", id, elapsed)
				}
				time.Sleep(150 * time.Millisecond)
				switch id {
				case 2:
					return ua.ErrTimeout
				case 4:
					return errors.New("simulated refusal")
				}
				return nil
			})
		if !slices.Equal(attempted.attempted, []int{0, 2, 4}) || got.Scheduled != 6 || got.Attempted != 3 || got.Missed != 3 ||
			got.OK != 1 || got.Failed != 2 || got.Timeouts != 1 {
			t.Fatalf("miscounted %+v, %v", got, attempted)
		}
	})
}

func TestReconnectFailedPrime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := trialPlan()
		p.Population = 5
		r := p.run(t.Context(), func(ctx context.Context, id, expiry int, stats *ua.RegistrationStats) error {
			if expiry > 0 && id == 3 {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}, nil)
		if r.Refresh != nil || r.Prime.OK != 4 || r.Prime.Timeouts != 1 || r.Withdraw.OK != 5 {
			t.Fatalf("incomplete baseline ran a refresh or skipped cleanup: %+v", r)
		}
	})
}

// noLine is an input that nobody types on.
type noLine struct{ ctx context.Context }

func (n noLine) Read([]byte) (int, error) { <-n.ctx.Done(); return 0, io.EOF }

// The wave starts when whoever runs it says that a site is gone, and not at all
// when nobody does before the registrations run out.
func TestReconnectWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := trialPlan()
		began, first := time.Now(), time.Duration(0) // when the wave's first device registered
		register := func(_ context.Context, id, expiry int, _ *ua.RegistrationStats) error {
			if at := time.Since(began); expiry > 0 && at > p.Ramp && first == 0 {
				first = at
			}
			return nil
		}
		p.before = func(ctx context.Context) (string, error) {
			time.Sleep(4 * time.Minute)
			return "site 1 removed", nil
		}
		r := p.run(t.Context(), register, nil)
		if r.Mark != "site 1 removed" || r.Waited != 240 || r.Refresh == nil || r.Refresh.OK != 53 || first < 4*time.Minute {
			t.Errorf("mark %q after %v s, wave %+v from %v on", r.Mark, r.Waited, r.Refresh, first)
		}
		p.before = func(ctx context.Context) (string, error) { return firstLine(ctx, noLine{t.Context()}) }
		began = time.Now()
		r = p.run(t.Context(), register, nil)
		if waited := time.Since(began); r.Refresh != nil || r.Withdraw.OK != 100 || waited >= leased {
			t.Errorf("without a line: %+v after %v", r, waited)
		}
	})
	if s, err := firstLine(t.Context(), strings.NewReader("\n  \n site 2 removed \nmore\n")); s != "site 2 removed" || err != nil {
		t.Errorf("got %q, %v", s, err)
	}
	if _, err := firstLine(t.Context(), strings.NewReader("\n")); err == nil {
		t.Error("the end of the input counts as a line")
	}
}
