package app

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/callset"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// manySubs gives a fake HSS subscribers for n calls at a time, beside its first
// three.
func manySubs(n int) map[string]string {
	subs := map[string]string{}
	for i := range 2 * n {
		subs[manyIMSI(i)] = manyNumber(i)
	}
	return subs
}

func manyIMSI(i int) string   { return fmt.Sprintf("00101000001%04d", i) }
func manyNumber(i int) string { return fmt.Sprintf("447700900%03d", 200+i) }

// manyPhones registers the phones of n calls, each on a socket of its own.
func manyPhones(t *testing.T, ctx context.Context, n int, phone func(i int) *ua.UA) []callset.Pair {
	t.Helper()
	all := make([]*callset.Phone, 2*n)
	for i := range all {
		p, err := callset.NewPhone(phone(i), "tel:+"+manyNumber(i))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Audio.Close() })
		all[i] = p
	}
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, p := range all {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if err := p.Register(ctx, 3600); err != nil {
				t.Errorf("%s: %v", p.Number, err)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	pairs := make([]callset.Pair, n)
	for i := range pairs {
		pairs[i] = callset.Pair{From: all[2*i], To: all[2*i+1]}
	}
	return pairs
}

func logReport(t *testing.T, r callset.Report) {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("CALLS %s: %s", t.Name(), b)
}

// Twenty calls at once through one server's relay: all last, and every packet
// arrives, once and unchanged.
func TestManyCallsAtOnce(t *testing.T) {
	const calls = 20
	hss := &fakeHSS{subs: manySubs(calls)}
	hss.start(t)
	a, _ := startIMS(t, hss, func(c *config.Config) {
		c.PCSCF.Media, c.Media.Builtin.Address = "builtin", "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 36000, 36399
	})
	pcscf := a.P.Node.DefaultListener().LocalAddr()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	pairs := manyPhones(t, ctx, calls, func(i int) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: manyIMSI(i), Domain: testDomain, K: testK, OPc: testOPc, PCSCF: pcscf})
		if err != nil {
			t.Fatal(err)
		}
		return u
	})
	var run *callset.Run
	run = callset.Start(ctx, pairs, callset.Options{Rate: 100, Hold: 2 * time.Second, Up: func(int) { run.Mark("all up") }})
	r := run.Wait(ctx)
	logReport(t, r)
	if r.Kept != calls || r.Whole.Lost+r.Whole.Twice+r.Whole.Wrong > 0 || r.Whole.Heard == 0 {
		t.Errorf("%d of %d calls kept, %d packets lost, %d twice, %d wrong: %v", r.Kept, calls, r.Whole.Lost, r.Whole.Twice, r.Whole.Wrong, r.Why)
	}
	eventuallyApp(t, "no call left", func() bool { return a.Calls.LiveCount() == 0 && len(a.relay.Load().Sessions()) == 0 })
}
