package tas

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func awaitRating(t *testing.T, as *TAS, condition func(RatingStatus) bool) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for {
		s := as.RatingStatus()
		if condition(s) {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("rating condition timed out: %+v", s)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRatingLostAcknowledgement(t *testing.T) {
	// The mock ledger commits on first completion, then the helper dies
	// before acknowledging. Subsequent attempts must be exact replays.
	sh := `case "$1" in
    authorize) printf 'ALLOW\tfixture\t0\n';;
    complete)
        echo "$2 $3" >> "$0/attempts"
        if ! test -f "$0/ledger"; then
            echo "$2 $3" >> "$0/ledger"
            exit 1
        fi
        test "$2 $3" = "$(cat "$0/ledger")";;
    esac`
	for _, kind := range []string{"legacy", "retry", "restart"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.Rating{Command: []string{"/bin/sh", "-c", sh, dir}, DurableCompletion: kind != "legacy", MaxOutstanding: 1}
			as := fixtureTAS(t, dir, cfg)
			r := grantFixture(t, as, "first")
			v, _ := as.rating.m.Load("first")
			id := v.(*ratedCall).id
			r.OnDone(nil)
			r.OnDone(nil)
			awaitRating(t, as, func(s RatingStatus) bool { return s.CompletionFailures == 1 })
			s := as.RatingStatus()
			if !s.Degraded || s.Active != 0 || s.Completed != 0 {
				t.Fatal(s)
			}
			if kind == "legacy" {
				if s.Pending != 0 || s.Retrying != 0 {
					t.Fatal("automatically retrying non-idempotent helper")
				}
				as.Close()
			} else {
				if s.Pending != 1 || s.Retrying != 1 || as.rating.queue.admit(cfg) {
					t.Fatal("pending grant did not protect its slot")
				}
				entries, err := os.ReadDir(as.rating.queue.dir)
				if err != nil || len(entries) != 1 {
					t.Fatal("missing durable completion")
				}
				if kind == "restart" {
					as.Close()
					as = fixtureTAS(t, dir, cfg)
					if as.RatingStatus().Recovered != 1 {
						t.Fatal("completion missing after restart")
					}
				}
				awaitRating(t, as, func(s RatingStatus) bool { return s.Completed == 1 })
				s = as.RatingStatus()
				if s.Degraded || s.Pending != 0 || s.Retrying != 0 || s.Active != 0 {
					t.Fatal(s)
				}
				entries, err = os.ReadDir(as.rating.queue.dir)
				if err != nil || len(entries) != 0 {
					t.Fatal("acknowledged completion left on disk")
				}
			}
			one := id + " 0\n"
			want := one + one
			if kind == "legacy" {
				want = one
			}
			for name, expected := range map[string]string{"ledger": one, "attempts": want} {
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || string(b) != expected {
					t.Fatalf("unexpected %s or duplicate financial effect: %q %v", name, b, err)
				}
			}
		})
	}
}

func TestRatingSpoolSafety(t *testing.T) {
	for _, kind := range []string{"changed", "downgrade", "corrupt", "duplicate", "symlink", "too_many", "lost_disk"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.Rating{Command: []string{"/bin/sh", "-c", `test "$1" = authorize && printf 'ALLOW\tfixture\t0\n'; exit 0`, "helper"}, DurableCompletion: true, MaxOutstanding: 1}
			if kind == "lost_disk" {
				as := fixtureTAS(t, dir, cfg)
				r := grantFixture(t, as, "lost")
				if err := os.Remove(as.rating.queue.dir); err != nil {
					t.Fatal(err)
				}
				r.OnDone(nil)
				awaitRating(t, as, func(s RatingStatus) bool { return s.Completed == 1 })
				if !as.RatingStatus().Blocked || as.rating.queue.admit(cfg) {
					t.Fatal("admission open with failed spool")
				}
				return
			}
			q := ratingQueue{dir: filepath.Join(dir, "tas", "rating-completions")}
			if err := os.MkdirAll(q.dir, 0700); err != nil {
				t.Fatal(err)
			}
			j := &settlement{id: uuid(), seconds: 37, command: cfg.Command}
			if err := q.publish(j); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(q.dir, j.marker())
			switch kind {
			case "changed":
				cfg.Command = []string{"/bin/false"}
			case "downgrade":
				cfg.DurableCompletion = false
			case "corrupt":
				if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			case "duplicate", "too_many":
				j.seconds++
				if kind == "too_many" {
					j.id = uuid()
				} else {
					cfg.MaxOutstanding = 2
				}
				if err := q.publish(j); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/dev/null", path); err != nil {
					t.Fatal(err)
				}
			}
			as := fixtureTAS(t, dir, cfg)
			s := as.RatingStatus()
			if !s.Blocked || !s.Degraded || s.Recovered != 0 || s.StorageErrors != 1 || as.rating.queue.admit(cfg) {
				t.Fatal(s)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("untrusted record removed")
			}
		})
	}
}

func TestRatingDialogIdentityAndCutoff(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Rating{Command: []string{"/bin/sh", "-c", `case "$1" in authorize) printf 'ALLOW\tfixture\t30\n';; complete) echo "$2 $3" >> "$0/result";; esac`, dir}, DurableCompletion: true}
	as := fixtureTAS(t, dir, cfg)
	r := grantFixture(t, as, "reused")
	resp := &sip.Message{StatusCode: 200}
	resp.Add(sip.HdrTo, "<sip:end@example.invalid>;tag=answer")
	r.OnReply(nil, resp)
	r.OnDone(resp)
	dialog := func(from, to string) *ratedCall {
		m := &sip.Message{Method: sip.MethodBye}
		m.Add(sip.HdrCallID, "reused")
		m.Add(sip.HdrFrom, "<sip:test@example.invalid>;tag="+from)
		m.Add(sip.HdrTo, "<sip:end@example.invalid>;tag="+to)
		return as.ratedDialog(&proxy.Request{In: m, Out: m})
	}
	if dialog("desk", "earlier") != nil || dialog("earlier", "answer") != nil {
		t.Fatal("unrelated dialog matched")
	}
	rc := dialog("desk", "answer")
	if rc == nil || dialog("answer", "desk") != rc {
		t.Fatal("reverse direction failed")
	}
	rc.mu.Lock()
	rc.answered = time.Now().Add(-40 * time.Second)
	rc.mu.Unlock()
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() { as.finishRatedCall(rc) })
	}
	wg.Wait()
	awaitRating(t, as, func(s RatingStatus) bool { return s.Completed == 1 })
	again := grantFixture(t, as, "reused")
	as.finishRatedCall(rc)
	if as.RatingStatus().Active != 1 {
		t.Fatal("stale cutoff settled reused call-ID")
	}
	again.OnDone(nil)
	awaitRating(t, as, func(s RatingStatus) bool { return s.Completed == 2 })
	text, err := os.ReadFile(filepath.Join(dir, "result"))
	lines := strings.Fields(string(text))
	if err != nil || len(lines) != 4 || lines[0] != rc.id || lines[1] != "30" || lines[2] == rc.id || lines[3] != "0" {
		t.Fatalf("wrong completion: %q %v", text, err)
	}
}

func TestRatingBoundedCommand(t *testing.T) {
	for _, tc := range []struct {
		script string
		ok     bool
	}{
		{`printf '%0256d' 0`, true},
		{`printf '%0257d' 0`, false},
		{`printf 'ALLOW\tfixture\t1\n'; exit 1`, false},
		{`sleep 30`, false},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		started := time.Now()
		_, err := runRating(ctx, []string{"/bin/sh", "-c", tc.script})
		cancel()
		if tc.ok != (err == nil) || time.Since(started) > 2*time.Second {
			t.Fatalf("helper bounds: %s: %v", tc.script, err)
		}
	}
}

// Exercise only accounting state at the network target, not real calls,
// media or helper throughput. Workers are deliberately paused throughout.
func TestRatingFiftyThousandOutstanding(t *testing.T) {
	if testing.Short() {
		t.Skip("large in-memory fixture")
	}
	const n = 50000
	cfg := config.Rating{Command: []string{"/bin/false"}, MaxAuthorizing: 16, MaxOutstanding: n, CompletionWorkers: 8}
	as := new(TAS)
	as.initRating(cfg)
	q := &as.rating.queue
	q.ready = true
	start := time.Now()
	for i := range n {
		if !q.admit(cfg) {
			t.Fatalf("early rejection at %d", i)
		}
		q.authorized(true, false)
		rc := &ratedCall{id: uuid(), callID: fmt.Sprint(i), answered: start, max: 10}
		as.rating.m.Store(rc.callID, rc)
		as.rating.grants.Store(rc.id, rc)
	}
	if q.admit(cfg) || q.state.Active != n {
		t.Fatal("active admission limit")
	}
	loaded := time.Now()
	var wg sync.WaitGroup
	for k := range 16 {
		wg.Go(func() {
			for i := k; i < n; i += 16 {
				v, _ := as.rating.m.Load(fmt.Sprint(i))
				as.finishRatedCall(v.(*ratedCall))
			}
		})
	}
	wg.Wait()
	if q.admit(cfg) || q.state.Active != 0 || q.state.Pending != n || len(q.jobs) != n {
		t.Fatalf("settlement admission limit: %+v", q.state)
	}
	t.Logf("synthetic bookkeeping only, %d grants in %v, transferred to paused completion queue in %v; overflow rejected at both limits", n, loaded.Sub(start), time.Since(loaded))
}
