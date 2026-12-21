package tas

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func fixtureTAS(t testing.TB, dir string, rating config.Rating) *TAS {
	t.Helper()
	cfg := config.Default()
	cfg.TAS.Rating = rating
	cfg.TAS.BuiltinVoice = new(bool)
	cfg.Data.Dir = dir
	cfg.ApplyDefaults()
	as, err := New(core.NewEnv(cfg, slog.New(slog.DiscardHandler), nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(as.Close)
	return as
}

func grantFixture(t testing.TB, as *TAS, id string) *proxy.Request {
	t.Helper()
	m := &sip.Message{Method: sip.MethodInvite}
	m.Add(sip.HdrCallID, id)
	m.Add(sip.HdrFrom, "<sip:test@example.invalid>;tag=desk")
	r := &proxy.Request{Ctx: context.Background(), In: m}
	if !as.authorizeCall(r, served{key: "441632960001"}, "442079460000") {
		t.Fatal("grant refused")
	}
	return r
}

// A closed downstream gate lets us observe how many helper processes were
// allowed to enter before any could finish. No carrier, database or SIP I/O.
func BenchmarkRatingBurst(b *testing.B) {
	const calls = 48
	dir := b.TempDir()
	sh := `case "$1" in
    authorize) printf 'ALLOW\tfixture\t1\n';;
    complete) touch "$0/entered/$2"; while ! test -f "$0/go"; do sleep 0.03; done
              touch "$0/done/$2";;
    esac`
	as := fixtureTAS(b, dir, config.Rating{Command: []string{"/bin/sh", "-c", sh, dir}})
	count := func(name string) int {
		entries, _ := os.ReadDir(filepath.Join(dir, name))
		return len(entries)
	}
	for b.Loop() {
		b.StopTimer()
		for _, sub := range []string{"entered", "done"} {
			d := filepath.Join(dir, sub)
			if err := os.RemoveAll(d); err != nil {
				b.Fatal(err)
			}
			if err := os.Mkdir(d, 0700); err != nil {
				b.Fatal(err)
			}
		}
		os.Remove(filepath.Join(dir, "go"))
		rr := make([]*proxy.Request, calls)
		for i := range rr {
			rr[i] = grantFixture(b, as, fmt.Sprint(i))
		}
		b.StartTimer()
		for _, r := range rr {
			r.OnDone(nil)
		}
		b.StopTimer()
		time.Sleep(500 * time.Millisecond)
		peak := count("entered")
		if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0600); err != nil {
			b.Fatal(err)
		}
		until := time.Now().Add(5 * time.Second)
		for count("done") < calls {
			if time.Now().After(until) {
				b.Fatalf("only %d/%d completed", count("done"), calls)
			}
			time.Sleep(5 * time.Millisecond)
		}
		b.ReportMetric(float64(peak), "helpers_entered")
		b.ReportMetric(calls, "completions")
		b.StartTimer()
	}
}

func BenchmarkRatingOversize(b *testing.B) {
	as := fixtureTAS(b, b.TempDir(), config.Rating{Command: []string{"/usr/bin/head", "-c", "524288", "/dev/zero"}})
	b.ReportAllocs()
	for b.Loop() {
		if _, err := runRating(context.Background(), as.Cfg().TAS.Rating.Command); err == nil {
			b.Fatal("oversized reply accepted")
		}
	}
}
