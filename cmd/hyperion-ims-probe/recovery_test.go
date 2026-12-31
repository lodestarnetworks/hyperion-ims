package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func TestFrontLoadedSchedule(t *testing.T) {
	p := trialPlan()
	p.Population, p.Percent = 10, 100
	order := p.cohort()
	p.FrontLoaded = true
	if !slices.Equal(order, p.cohort()) {
		t.Fatal("arrival profile changed cohort")
	}
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		want := []int64{0, 25, 50, 75, 100, 125, 150, 175, 200, 600}
		wave := wavePlan{window: time.Second, timeout: time.Second, limit: 2, measured: true, frontLoaded: true}
		r, ids := wave.run(t.Context(), order, func(_ context.Context, id int, stats *ua.RegistrationStats) error {
			i := slices.Index(order, id)
			if elapsed := time.Since(t0).Milliseconds(); elapsed != want[i] {
				t.Errorf("slot %d arrived at %dms", i, elapsed)
			}
			return nil
		})
		if r.OK != 10 || !slices.Equal(ids.attempted, order) {
			t.Fatalf("lost or repeated identities %+v", r)
		}
	})
}

func TestRecoveryRetryBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := trialPlan()
		p.Population, p.Percent, p.Retries, p.RefreshTimeout = 5, 100, 3, 100*time.Millisecond
		p.FrontLoaded = true
		calls := make([]int, 5)
		r := p.run(t.Context(), func(ctx context.Context, id, expiry int, stats *ua.RegistrationStats) error {
			if expiry == 0 {
				return nil
			}
			calls[id]++
			if calls[id] == 1 {
				return nil
			} // prime
			switch id {
			case 0:
				if calls[id] == 2 {
					return ua.ErrTimeout
				}
			case 1:
				<-ctx.Done()
				return ctx.Err()
			case 2:
				stats.Refused = true
				return errors.New("REGISTER: 503 Service Unavailable")
			}
			return nil
		}, nil)
		if r.complete() || r.Refresh.OK != 2 || r.Refresh.Timeouts != 2 || r.Refresh.Refused != 1 || len(r.Retries) != 3 || r.Withdraw.OK != 5 {
			t.Fatalf("incorrect retry reporting %+v, %+v", r, r.Refresh)
		}
		want := recoveryReport{Eligible: 5, Retried: 2, Extra: 4, Recovered: 1, Completed: 3, Missing: 2}
		if *r.Recovery != want || !slices.Equal(calls, []int{3, 5, 2, 2, 2}) {
			t.Fatalf("wrong unique counts %+v, attempts %v", r.Recovery, calls)
		}
	})
}

func TestRecoveryAfterSingleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := trialPlan()
		p.Population, p.Percent, p.Retries, p.CheckInbound = 2, 100, 3, true
		var starts []time.Time
		r := p.run(t.Context(), func(ctx context.Context, id, expiry int, stats *ua.RegistrationStats) error {
			if expiry == 0 || id != p.cohort()[1] {
				return nil
			}
			starts = append(starts, time.Now())
			if len(starts) == 2 {
				return ua.ErrTimeout
			}
			return nil
		}, func(context.Context, int) inboundResult { return inboundResult{attempted: true, reachedAt: time.Now()} })
		if !r.complete() || len(starts) != 3 || len(r.Retries) != 1 || r.Refresh.Timeouts != 1 || r.Recovery.Extra != 1 || r.Recovery.Completed != 2 {
			t.Fatalf("unexpected accounting after successful retry %+v", r)
		}
		if gap := starts[2].Sub(starts[1]); gap < 250*time.Millisecond || gap >= 500*time.Millisecond {
			t.Fatalf("retry gap %v", gap)
		}
		r.Inbound.ReleaseFailures++
		if r.complete() {
			t.Fatal("missing release passed")
		}
	})
}

func TestInboundThresholdsAndFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		order := make([]int, 100)
		for i := range order {
			order[i] = i
		}
		start := time.Now()
		time.Sleep(3 * time.Second) // prior refresh waves
		r := measureInbound(t.Context(), start, order, func(ctx context.Context, id int) inboundResult {
			time.Sleep(time.Millisecond)
			switch id {
			case 0:
				return inboundResult{aliasMissing: true}
			case 1:
				return inboundResult{attempted: true, wrongTarget: true}
			}
			return inboundResult{attempted: true, reachedAt: time.Now(), releaseFailed: id == 2}
		})
		if r.Eligible != 100 || r.Attempted != 99 || r.Reachable != 98 || r.Missing != 2 || r.AliasMissing != 1 || r.WrongTarget != 1 || r.ReleaseFailures != 1 {
			t.Fatalf("wrong denominator %+v", r)
		}
		if r.T50 == nil || *r.T50 != 3052 || r.T95 == nil || *r.T95 != 3097 || r.T99 != nil || r.T100 != nil {
			t.Fatalf("wrong coverage thresholds %+v", r)
		}
		r = measureInbound(t.Context(), time.Now(), order, func(ctx context.Context, id int) inboundResult {
			<-ctx.Done()
			return inboundResult{attempted: true}
		})
		if r.Attempted != 40 || r.Missing != 100 || r.T50 != nil {
			t.Fatalf("sweep exceeded limit or dropped incomplete devices %+v", r)
		}
	})
}

func TestInboundIdentityAndACK(t *testing.T) {
	aliases := []string{"<tel:+447700900003>", "<sip:alias@lab.example>", "tel:+447700900005;extra"}
	if inboundTarget(aliases, 2) != "tel:+447700900003" || inboundTarget(aliases, 1) != "" || inboundTarget(aliases, 4) != "" || inboundTarget(aliases, 999) != "" {
		t.Fatal("did not restrict calls to the expected disposable alias")
	}
	synctest.Test(t, func(t *testing.T) {
		d := &ua.Dialog{CallID: "fixture", LocalTag: "alice", RemoteTag: "bob"}
		ack := func(id, from, to string) *sip.Message {
			m := &sip.Message{Method: sip.MethodAck}
			m.Set(sip.HdrCallID, id)
			m.Set(sip.HdrFrom, "<sip:a@lab.example>;tag="+from)
			m.Set(sip.HdrTo, "<sip:b@lab.example>;tag="+to)
			return m
		}
		acks := make(chan *sip.Message, 4)
		acks <- ack("other", "alice", "bob")
		acks <- ack("fixture", "other", "bob")
		acks <- ack("fixture", "alice", "other")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if !awaitInboundACK(ctx, d, acks).IsZero() {
			t.Fatal("accepted unrelated ACK")
		}
		acks <- ack("fixture", "alice", "bob")
		if awaitInboundACK(t.Context(), d, acks).IsZero() {
			t.Fatal("no matching ACK")
		}
	})
}
