package tas

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// This ledger is a separate helper process. A grant can be committed before
// its receipt reaches the server. A repeated completion must match exactly.
const grantLedger = `
set -eu
case "$1" in
authorize)
  if test -f "$0/deny"; then printf 'DENY\tblocked\n'; exit 0; fi
  mkdir "$0/grants/$4"
  if test -f "$0/drop"; then exit 7; fi
  printf 'ALLOW\tfixture\t0\n';;
complete)
  test -d "$0/grants/$2"
  printf '%s %s\n' "$2" "$3" >>"$0/attempts"
  if test -f "$0/offline"; then exit 8; fi
  if test ! -e "$0/grants/$2/effect"; then
    echo "$3" >"$0/grants/$2/effect"
    echo "$2" >>"$0/effects"
    if test -f "$0/lost"; then exit 9; fi
  fi
  test "$(cat "$0/grants/$2/effect")" = "$3";;
*) exit 4;;
esac`

func trackedConfig(dir string) config.Rating {
	return config.Rating{Command: []string{"/bin/sh", "-c", grantLedger, dir}, DurableCompletion: true, TrackGrants: true, MaxOutstanding: 2, CompletionWorkers: 1}
}

func trackedDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "grants"), 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func denyOrFail(t *testing.T, as *TAS, key string) {
	t.Helper()
	m := &sip.Message{Method: sip.MethodInvite}
	m.Add(sip.HdrCallID, key)
	r := &proxy.Request{In: m, Ctx: t.Context()}
	if as.authorize(r, served{key: "lab"}, "1234") == nil {
		t.Fatal("unexpected grant")
	}
}

func TestTrackedGrantProcessLoss(t *testing.T) {
	// Stop the child without shutdown handlers after the ledger has
	// accepted a reservation. The parent supplies no release evidence.
	if dir := os.Getenv("HYPERION_TEST_GRANT_CHILD"); dir != "" {
		as := fixtureTAS(t, dir, trackedConfig(dir))
		grantFixture(t, as, "interrupted")
		os.Exit(71)
	}
	dir := trackedDir(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTrackedGrantProcessLoss$")
	cmd.Env = append(os.Environ(), "HYPERION_TEST_GRANT_CHILD="+dir)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 71 {
		t.Fatalf("child did not reach grant: %v %s", err, output)
	}
	cfg := trackedConfig(dir)
	as := fixtureTAS(t, dir, cfg)
	s := as.RatingStatus()
	if !s.TrackGrants || !s.Degraded || s.Blocked || s.Unresolved != 1 || s.Active != 0 || s.Pending != 0 || s.Recovered != 0 {
		t.Fatal(s)
	}
	grants, err := os.ReadDir(filepath.Join(dir, "grants"))
	if err != nil || len(grants) != 1 {
		t.Fatal("missing external reservation")
	}
	entries, err := os.ReadDir(as.rating.queue.dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != as.rating.queue.openMarker(grants[0].Name()) {
		t.Fatal("no corresponding private intent")
	}
	r := grantFixture(t, as, "other")
	if as.rating.queue.admit(cfg) {
		t.Fatal("unresolved grant did not retain a slot")
	}
	r.OnDone(nil)
	awaitRating(t, as, func(s RatingStatus) bool { return s.Completed == 1 })
	as.Close()
	effects, err := os.ReadFile(filepath.Join(dir, "effects"))
	if err != nil || len(strings.Fields(string(effects))) != 1 || strings.Contains(string(effects), grants[0].Name()) {
		t.Fatal("invented a completion or lost independent release")
	}
	cfg.TrackGrants = false
	down := fixtureTAS(t, dir, cfg)
	if !down.RatingStatus().Blocked {
		t.Fatal("tracking silently downgraded with an open grant")
	}
}

func TestTrackedGrantLostReceipts(t *testing.T) {
	for _, stage := range []string{"drop", "deny", "offline", "lost"} {
		t.Run(stage, func(t *testing.T) {
			dir := trackedDir(t)
			cfg := trackedConfig(dir)
			path := filepath.Join(dir, stage)
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			as := fixtureTAS(t, dir, cfg)
			if stage == "deny" || stage == "drop" {
				denyOrFail(t, as, "a")
				expected := 0
				if stage == "drop" {
					expected = 1
				}
				if as.RatingStatus().Unresolved != expected {
					t.Fatal(as.RatingStatus())
				}
				as.Close()
				after := fixtureTAS(t, dir, cfg)
				if s := after.RatingStatus(); s.Blocked || s.Unresolved != expected || s.Recovered != 0 || s.Pending != 0 {
					t.Fatal(s)
				}
				if _, err := os.Stat(filepath.Join(dir, "attempts")); !os.IsNotExist(err) {
					t.Fatal("unknown or denied grant completed")
				}
				return
			}
			r := grantFixture(t, as, "answered")
			v, _ := as.rating.m.Load("answered")
			rc := v.(*ratedCall)
			rc.mu.Lock()
			rc.answered = time.Now().Add(-20 * time.Second)
			rc.max = 12
			rc.mu.Unlock()
			as.finishRatedCall(rc)
			r.OnDone(nil)
			awaitRating(t, as, func(s RatingStatus) bool { return s.Retrying == 1 })
			as.Close()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			after := fixtureTAS(t, dir, cfg)
			awaitRating(t, after, func(s RatingStatus) bool { return s.Completed == 1 })
			if s := after.RatingStatus(); s.Recovered != 1 || s.Pending != 0 || s.Unresolved != 0 || s.Degraded {
				t.Fatal(s)
			}
			after.Close()
			attempts, err := os.ReadFile(filepath.Join(dir, "attempts"))
			one := rc.id + " 12\n"
			if err != nil || strings.Count(string(attempts), one) < 2 || strings.ReplaceAll(string(attempts), one, "") != "" {
				t.Fatal("completion did not replay original ID and allowance")
			}
			effects, err := os.ReadFile(filepath.Join(dir, "effects"))
			if err != nil || string(effects) != rc.id+"\n" {
				t.Fatal("missing or duplicated financial effect")
			}
			if files, err := os.ReadDir(as.rating.queue.dir); err != nil || len(files) != 0 {
				t.Fatal("acknowledged job left on disk")
			}
		})
	}
}

func TestTrackedGrantStorageAndConflicts(t *testing.T) {
	for _, kind := range []string{"missing", "conflict", "changed"} {
		t.Run(kind, func(t *testing.T) {
			dir := trackedDir(t)
			cfg := trackedConfig(dir)
			as := fixtureTAS(t, dir, cfg)
			q := &as.rating.queue
			if kind == "missing" {
				if err := os.Remove(q.dir); err != nil {
					t.Fatal(err)
				}
				denyOrFail(t, as, "absent")
				if s := as.RatingStatus(); !s.Blocked || s.StorageErrors != 1 {
					t.Fatal(s)
				}
				if grants, err := os.ReadDir(filepath.Join(dir, "grants")); err != nil || len(grants) != 0 {
					t.Fatal("provider called without a journal")
				}
				return
			}
			id := uuid()
			if err := q.writeMarker(q.openMarker(id)); err != nil {
				t.Fatal(err)
			}
			as.Close()
			if kind == "conflict" {
				j := &settlement{id: id, command: cfg.Command, seconds: 10}
				if err := q.writeMarker(j.marker()); err != nil {
					t.Fatal(err)
				}
			} else {
				cfg.Command = []string{"/bin/false"}
			}
			next := fixtureTAS(t, dir, cfg)
			if s := next.RatingStatus(); !s.Blocked || s.Recovered != 0 || s.Pending != 0 {
				t.Fatal(s)
			}
		})
	}
}
