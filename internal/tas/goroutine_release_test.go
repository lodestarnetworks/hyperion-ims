package tas

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// The tests here follow those of goroutine_panic_test.go: a panic in the
// TAS's background work also gives back what that work held (a media
// endpoint, a call, a place, a count), is not tried again at once, and
// ends the work for one entry only, logged and counted.

// releaseAddr is the loopback address of the tests' media servers.
const releaseAddr = "127.0.0.236"

// releaseMedia is a media server on releaseAddr with ports [min, max].
func releaseMedia(t *testing.T, min, max int) *mrf.Server {
	t.Helper()
	srv, err := mrf.NewServer(releaseAddr, "", min, max)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// noNodeSCSCF names an S-CSCF for a TAS with no SIP node: a call the TAS
// places then fails on a panic, when it would be sent.
const noNodeSCSCF = "sip:scscf.ims.example.test"

// ccTAS is a TAS for call completion with an empty table.
func ccTAS(t *testing.T, cfg *config.Config, log *slog.Logger) *TAS {
	cfg.TAS.CallCompletion.Enabled = true
	cfg.ApplyDefaults()
	as := &TAS{Env: core.NewEnv(cfg, log, nil, nil, nil), dir: t.TempDir(), stop: make(chan struct{})}
	as.ccInit()
	return as
}

// ccQueued is a request whose callee is free: the next pass recalls it.
func ccQueued(id string) *CCRequest {
	now := time.Now()
	return &CCRequest{ID: id, Kind: "busy", Caller: "441632960001", CallerURI: "tel:+441632960001", Callee: "441632960002",
		CalleeURI: "tel:+441632960002", Created: now, Expires: now.Add(time.Hour), State: "queued"}
}

// TestCallCompletionRecallPanicReleases (VB14-1): a recall that fails on
// a panic once its media endpoint is open (here, sharing the request's new
// state with the cluster, or placing the call to the caller) closes the
// endpoint and ends its call, and the request ends: it is not recalled
// again. Before, the next pass recalled it at once, and again after each
// panic, each recall keeping its endpoint open: every media port of the
// TAS was taken within a second.
func TestCallCompletionRecallPanicReleases(t *testing.T) {
	for _, tc := range []struct {
		name   string
		update bool // the update panics; else placing the call does
	}{{"update", true}, {"call", false}} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &goLog{}
			cfg := config.Default()
			cfg.TAS.SCSCF = noNodeSCSCF
			as := ccTAS(t, cfg, logs.logger())
			srv := releaseMedia(t, 47640, 47659)
			as.media.Store(srv)
			var recalls atomic.Int32
			as.OnCC = func(id string, r *CCRequest) {
				if r != nil && r.State == "recalling" {
					recalls.Add(1)
					if tc.update {
						panic("a cluster bug")
					}
				}
			}
			as.ApplyCC("cc-1", ccQueued("cc-1"))
			gone := func() bool {
				_, ok := as.CCRequest("cc-1")
				return !ok
			}
			before := safe.Panics()
			loopUntilStopped(t, as, as.ccLoop)
			for deadline := time.Now().Add(2 * time.Second); !gone() || safe.Panics()-before != 1 || !logs.reported("tas call completion recall"); time.Sleep(5 * time.Millisecond) {
				if n := recalls.Load(); n > 1 {
					t.Fatalf("recalled %d times, %d media endpoints open", n, srv.Active())
				}
				if time.Now().After(deadline) {
					t.Fatalf("request ended %v, %d panics counted: %s", gone(), safe.Panics()-before, logs.String())
				}
			}
			time.Sleep(200 * time.Millisecond) // no pass recalls it again
			if n := recalls.Load(); n != 1 || srv.Active() != 0 {
				t.Fatalf("recalled %d times, %d media endpoints open", n, srv.Active())
			}
		})
	}
}

// TestCallCompletionNoMediaWaits (VB14-5): a recall that cannot start for
// want of a media endpoint (no media server, or every port in use) holds
// its request for a while, which is otherwise left as it was. Before, the
// next pass tried it again at once, and the loop spun while no endpoint
// was free.
func TestCallCompletionNoMediaWaits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		media bool
	}{{"no media server", false}, {"every port in use", true}} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &goLog{}
			as := ccTAS(t, config.Default(), logs.logger())
			if tc.media {
				srv := releaseMedia(t, 47660, 47661)
				for {
					ep, err := srv.NewEndpoint()
					if err != nil {
						break
					}
					t.Cleanup(ep.Close)
				}
				as.media.Store(srv)
			}
			var passes atomic.Int32 // over the request
			as.CCOwner = func(string, string) bool {
				passes.Add(1)
				return true
			}
			start := time.Now()
			as.ApplyCC("cc-1", ccQueued("cc-1"))
			held := func() bool {
				r, ok := as.CCRequest("cc-1")
				return ok && r.NotBefore.After(start.Add(10*time.Second))
			}
			loopUntilStopped(t, as, as.ccLoop)
			for deadline := time.Now().Add(2 * time.Second); !held(); time.Sleep(5 * time.Millisecond) {
				if n := passes.Load(); n > 10 {
					t.Fatalf("%d passes over the request: the loop spins", n)
				}
				if time.Now().After(deadline) {
					r, _ := as.CCRequest("cc-1")
					t.Fatalf("the request was not held: %+v", r)
				}
			}
			time.Sleep(300 * time.Millisecond)
			r, _ := as.CCRequest("cc-1")
			if n := passes.Load(); n > 3 || r.State != "queued" || r.Recalls != 0 {
				t.Fatalf("%d passes over the request; state %q, %d recalls", n, r.State, r.Recalls)
			}
		})
	}
}

// TestFaxSendPanicReleases (VB14-1): a fax send that fails on a panic once
// its media endpoint is open (here, placing the call) closes the endpoint
// and ends its call; the fax is no longer marked as being sent. Before,
// the endpoint stayed open.
func TestFaxSendPanicReleases(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.TAS.SCSCF = noNodeSCSCF
	cfg.ApplyDefaults()
	faxes, err := OpenFaxes(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), nil, nil, nil), Faxes: faxes, faxSending: map[string]bool{}}
	srv := releaseMedia(t, 47662, 47669)
	as.media.Store(srv)
	box, now := "441632960001", time.Now()
	r := FaxRecord{ID: "fx-1", Direction: "sent", Remote: "442079460001", Pages: 1, Status: "queued", At: now, NextTry: now}
	if err := faxes.Put(box, r); err != nil {
		t.Fatal(err)
	}
	sending := func() int {
		as.faxMu.Lock()
		defer as.faxMu.Unlock()
		return len(as.faxSending)
	}
	before := safe.Panics()
	as.faxQueued(box, r, now)
	if !goEventually(func() bool {
		return sending() == 0 && srv.Active() == 0 && safe.Panics()-before == 1 && logs.reported("tas fax send")
	}) {
		t.Fatalf("%d faxes being sent, %d media endpoints open, %d panics counted: %s", sending(), srv.Active(), safe.Panics()-before, logs.String())
	}
}

// TestConferenceInvitePanicReleases (VB14-1): adding a party to a
// conference that fails on a panic once its media endpoint is open (here,
// placing the call) closes the endpoint, ends the call and gives the
// party's place back. Before, the endpoint stayed open.
func TestConferenceInvitePanicReleases(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.TAS.SCSCF = noNodeSCSCF
	cfg.ApplyDefaults()
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), nil, nil, nil)}
	srv := releaseMedia(t, 47670, 47679)
	as.media.Store(srv)
	c := &conference{t: as, id: "conf-test", uri: "sip:conf-test@ims.example.test", owner: served{uri: "tel:+441632960001", key: "441632960001"}}
	before := safe.Panics()
	safe.Run(as.Log, "tas conference invite", func() { c.invite("442079460001", "", nil) }) // as its goroutine does
	c.mu.Lock()
	joining := c.joining
	c.mu.Unlock()
	if srv.Active() != 0 || joining != 0 {
		t.Fatalf("%d media endpoints open, %d parties joining", srv.Active(), joining)
	}
	if n := safe.Panics() - before; n != 1 || !logs.reported("tas conference invite") {
		t.Fatalf("%d panics counted: %s", n, logs.String())
	}
}

// TestCallOutPanicReleases (VB14-1, the same for the other calls the TAS
// places): a call the TAS places for an application (the event socket's
// originate) that fails on a panic before the application takes it over
// (here, naming the call) ends, and its media endpoint is closed, on the
// panic's way out to the recovery of the job that placed it, which counts
// it once. Before, the endpoint stayed open.
func TestCallOutPanicReleases(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.ApplyDefaults()
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), nil, nil, nil)} // no SIP node: naming the call fails
	srv := releaseMedia(t, 47680, 47689)
	as.media.Store(srv)
	before := safe.Panics()
	safe.Run(as.Log, "tas event socket job", func() { // as its goroutine does
		as.CallOut(context.Background(), callOut{Number: "442079460001", App: "test"})
	})
	if srv.Active() != 0 {
		t.Fatalf("%d media endpoints open", srv.Active())
	}
	if n := safe.Panics() - before; n != 1 || !logs.reported("tas event socket job") {
		t.Fatalf("%d panics counted: %s", n, logs.String())
	}
}

// TestDialPanicReleases (VB14-1, likewise): a call an application dials
// for its caller that fails on a panic (here, placing it) ends, and its
// media endpoint is closed, on the panic's way out to the application's
// recovery, which counts it once and sees to the caller's own call.
// Before, the endpoint stayed open (and an answered call stayed up).
func TestDialPanicReleases(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.TAS.SCSCF = noNodeSCSCF
	cfg.ApplyDefaults()
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), nil, nil, nil)}
	srv := releaseMedia(t, 47690, 47699)
	as.media.Store(srv)
	own, err := srv.NewEndpoint() // the caller's call's
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(own.Close)
	c := &Call{t: as, d: as.newDialog("call"), ep: own, Served: served{uri: "tel:+441632960001", key: "441632960001"}}
	c.Ctx, c.cancel = context.WithCancel(context.Background())
	defer c.cancel()
	before := safe.Panics()
	safe.Run(as.Log, "TAS application test", func() { c.Dial("442079460001", "", time.Second) }) // as its goroutine does
	if srv.Active() != 1 {
		t.Fatalf("%d media endpoints open, want the caller's only", srv.Active())
	}
	if n := safe.Panics() - before; n != 1 || !logs.reported("TAS application test") {
		t.Fatalf("%d panics counted: %s", n, logs.String())
	}
}

// sweepTAS is a TAS whose sweeps a test runs (housekeeping), with a SIP
// node that has nowhere to send: a subscription's last NOTIFY fails at
// once.
func sweepTAS(t *testing.T, log *slog.Logger) *TAS {
	t.Helper()
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.TAS.BuiltinVoice = new(bool)
	cfg.ApplyDefaults()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), slog.New(slog.DiscardHandler))
	as, err := New(core.NewEnv(cfg, log, eng, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	as.Node = eng.NewNode(as, NodeConfig(cfg))
	t.Cleanup(as.Close)
	return as
}

// allDone says whether every dialog has ended, waiting up to two seconds.
func allDone(ds []*dialog) bool {
	return goEventually(func() bool {
		for _, d := range ds {
			if !d.done() {
				return false
			}
		}
		return true
	})
}

// TestHousekeepingPerItem (VB14-4): in the sweeps whose work for an entry
// calls other code or reads a record a fault could spoil, a panic over
// one entry ends the work for that entry only, logged and counted: the
// others are still swept in the same round. An entry whose check fails
// (with no proper record) is dropped, as it would fail every round. A
// sweep's lock is released, and a conference's list of subscriptions is
// put in place whole. Before, the panic ended that sweep for the round,
// leaving the entries after it (or, for message waiting, diversion
// notification and a conference's subscriptions, all those it found
// expired) unswept, round after round.
func TestHousekeepingPerItem(t *testing.T) {
	t.Run("busy", func(t *testing.T) {
		logs := &goLog{}
		as := sweepTAS(t, logs.logger())
		for i := range 4 {
			as.busy.start(fmt.Sprintf("busy-%d@ims.example.test", i), fmt.Sprintf("44163296010%d", i))
		}
		var local, changed atomic.Int32
		as.busy.mu.Lock()
		as.busy.onLocal = func(string, string, bool) { local.Add(1) }
		as.busy.onChange = func(string, bool) {
			changed.Add(1)
			panic("a call completion bug")
		}
		as.busy.mu.Unlock()
		before := safe.Panics()
		as.housekeeping(time.Now().Add(7 * time.Hour)) // past the six hours a call is kept
		if local.Load() != 4 || changed.Load() != 4 || as.busy.users() != 0 {
			t.Fatalf("cluster told of %d calls, call completion of %d, %d users busy", local.Load(), changed.Load(), as.busy.users())
		}
		if n := safe.Panics() - before; n != 4 || !logs.reported("tas busy sweep") {
			t.Fatalf("%d panics counted: %s", n, logs.String())
		}
	})
	t.Run("message waiting", func(t *testing.T) {
		logs := &goLog{}
		as := sweepTAS(t, logs.logger())
		now := time.Now()
		sub := func(key string, expires time.Time) *mwiSub {
			s := &mwiSub{d: as.newDialog("mwi"), key: key, expires: expires}
			as.mwi.add(s)
			return s
		}
		expired, live := sub("441632960201", now.Add(-time.Second)), sub("441632960202", now.Add(time.Hour))
		as.mwi.mu.Lock()
		for i := range 10 {
			as.mwi.subs[fmt.Sprintf("4416329603%02d", i)] = map[string]*mwiSub{"broken": nil}
		}
		as.mwi.mu.Unlock()
		before := safe.Panics()
		as.housekeeping(now)
		if !expired.d.done() || live.d.done() || as.mwi.count() != 1 || len(as.mwi.of("441632960202")) != 1 {
			t.Fatalf("expired ended %v, live ended %v, %d left: %s", expired.d.done(), live.d.done(), as.mwi.count(), logs.String())
		}
		if !unlocked(&as.mwi.mu) {
			t.Fatal("the table was left locked")
		}
		if n := safe.Panics() - before; n != 10 || !logs.reported("tas message waiting sweep") {
			t.Fatalf("%d panics counted: %s", n, logs.String())
		}
	})
	t.Run("message waiting end", func(t *testing.T) {
		logs := &goLog{}
		as := sweepTAS(t, logs.logger())
		now := time.Now()
		var ds []*dialog
		for i := range 3 {
			s := &mwiSub{d: as.newDialog("mwi"), key: fmt.Sprintf("44163296020%d", i), expires: now.Add(-time.Second)}
			s.d.whenEnded(func(string) { panic("an end hook's bug") })
			as.mwi.add(s)
			ds = append(ds, s.d)
		}
		before := safe.Panics()
		as.housekeeping(now)
		if !allDone(ds) || as.mwi.count() != 0 {
			t.Fatalf("%d subscriptions left: %s", as.mwi.count(), logs.String())
		}
		if n := safe.Panics() - before; n != 3 || !logs.reported("tas message waiting sweep") {
			t.Fatalf("%d panics counted: %s", n, logs.String())
		}
	})
	t.Run("diversion notification", func(t *testing.T) {
		logs := &goLog{}
		as := sweepTAS(t, logs.logger())
		now := time.Now()
		sub := func(key string, expires time.Time) *cdivSub {
			s := &cdivSub{d: as.newDialog("cdivn"), key: key, created: now, expires: expires}
			as.cdiv.add(s)
			return s
		}
		expired := []*dialog{sub("441632960401", now.Add(-time.Second)).d, sub("441632960402", now.Add(-time.Second)).d}
		live := sub("441632960403", now.Add(time.Hour))
		as.cdiv.mu.Lock()
		for i := range 10 {
			as.cdiv.subs[fmt.Sprintf("4416329605%02d", i)] = map[string]*cdivSub{"broken": nil}
		}
		as.cdiv.mu.Unlock()
		before := safe.Panics()
		as.housekeeping(now)
		if !allDone(expired) || live.d.done() {
			t.Fatalf("expired ended %v and %v, live ended %v: %s", expired[0].done(), expired[1].done(), live.d.done(), logs.String())
		}
		as.cdiv.mu.Lock()
		left := len(as.cdiv.subs)
		as.cdiv.mu.Unlock()
		if left != 1 || len(as.cdiv.of("441632960403")) != 1 {
			t.Fatalf("%d subscribers left in the table, want 1", left)
		}
		if n := safe.Panics() - before; n != 10 || !logs.reported("tas diversion notification sweep") {
			t.Fatalf("%d panics counted: %s", n, logs.String())
		}
	})
	t.Run("conferences", func(t *testing.T) {
		logs := &goLog{}
		as := sweepTAS(t, logs.logger())
		now := time.Now()
		var expired []*dialog
		for i := range 10 {
			as.confs.Store(fmt.Sprintf("conf-broken-%d", i), (*conference)(nil))
			c := &conference{t: as, id: fmt.Sprintf("conf-%d", i), uri: "sip:conf@ims.example.test"}
			d := as.newDialog("confsub")
			c.subs = []*confSub{{d: d, key: "441632960601", expires: now.Add(-time.Second)}}
			as.confs.Store(c.id, c)
			expired = append(expired, d)
		}
		t.Cleanup(func() {
			for i := range 10 {
				as.confs.Delete(fmt.Sprintf("conf-broken-%d", i))
			}
		})
		before := safe.Panics()
		as.housekeeping(now)
		if !allDone(expired) {
			t.Fatalf("conferences after one that failed were not swept: %s", logs.String())
		}
		if n := safe.Panics() - before; n != 10 || !logs.reported("tas conference sweep") {
			t.Fatalf("%d panics counted: %s", n, logs.String())
		}
	})
	t.Run("conference subscriptions", func(t *testing.T) {
		logs := &goLog{}
		as := sweepTAS(t, logs.logger())
		now := time.Now()
		c := &conference{t: as, id: "conf-test", uri: "sip:conf-test@ims.example.test"}
		expired, live := as.newDialog("confsub"), as.newDialog("confsub")
		c.subs = []*confSub{nil, {d: expired, key: "441632960701", expires: now.Add(-time.Second)},
			{d: live, key: "441632960702", expires: now.Add(time.Hour)}, nil}
		as.confs.Store(c.id, c)
		before := safe.Panics()
		as.housekeeping(now)
		if !allDone([]*dialog{expired}) {
			t.Fatalf("the expired subscription was not ended: %s", logs.String())
		}
		c.mu.Lock()
		subs := c.subs
		c.mu.Unlock()
		if len(subs) != 1 || subs[0] == nil || subs[0].d != live || live.done() {
			t.Fatalf("subscriptions left: %v", subs)
		}
		if n := safe.Panics() - before; n != 2 || !logs.reported("tas conference sweep") {
			t.Fatalf("%d panics counted: %s", n, logs.String())
		}
	})
}

// ratedTAS is a TAS with the rating helper sh (run as sh -c, with $0 the
// test's directory, which is also the data directory), its completion
// running.
func ratedTAS(t *testing.T, log *slog.Logger, sh string, rating config.Rating) *TAS {
	t.Helper()
	dir := t.TempDir()
	rating.Command = []string{"/bin/sh", "-c", sh, dir}
	cfg := config.Default()
	cfg.TAS.Rating = rating
	cfg.TAS.BuiltinVoice = new(bool)
	cfg.Data.Dir = dir
	cfg.ApplyDefaults()
	as, err := New(core.NewEnv(cfg, log, nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(as.Close)
	as.startRating()
	return as
}

// ratedGrant has the rating helper allow a call, and returns its INVITE.
func ratedGrant(t *testing.T, as *TAS) *proxy.Request {
	t.Helper()
	m := &sip.Message{Method: sip.MethodInvite}
	m.Add(sip.HdrCallID, "rated-"+sip.NewTag()+"@ims.example.test")
	m.Add(sip.HdrFrom, "<sip:test@example.invalid>;tag=desk")
	r := &proxy.Request{Ctx: context.Background(), In: m}
	if !as.authorizeCall(r, served{key: "441632960001"}, "442079460000") {
		t.Fatal("grant refused")
	}
	return r
}

// ratingEventually waits up to five seconds for the rating status to
// satisfy ok, and returns it.
func ratingEventually(as *TAS, ok func(RatingStatus) bool) (RatingStatus, bool) {
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s := as.RatingStatus()
		if ok(s) || time.Now().After(deadline) {
			return s, ok(s)
		}
	}
}

// TestRatingCutOffPanicContained (VB14-2): a panic cutting off a rated
// call whose time allowance is used (here, in the log line of its
// settlement, the TAS having shut down) ends the cut-off only, logged and
// counted. Before, the timer's goroutine had no recovery, and the panic
// ended the process.
func TestRatingCutOffPanicContained(t *testing.T) {
	logs := &goLog{}
	log := slog.New(panicOnMessage{slog.NewTextHandler(logs, nil), "late rating completion during shutdown; settle by hand"})
	as := ratedTAS(t, log, `case "$1" in authorize) printf 'ALLOW\tfixture\t1\n';; esac`, config.Rating{})
	r := ratedGrant(t, as)
	ok := &sip.Message{StatusCode: 200}
	ok.Add(sip.HdrTo, "<sip:442079460000@example.invalid>;tag=far")
	before := safe.Panics()
	r.OnReply(nil, ok) // answered: cut off after a second
	as.Close()
	for deadline := time.Now().Add(4 * time.Second); safe.Panics()-before != 1 || !logs.reported("tas rating cut-off"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d panics counted: %s", safe.Panics()-before, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "late rating completion during shutdown") {
		t.Fatalf("the call was not settled: %s", logs.String())
	}
}

// TestRatingCompletionPanicContained (VB14-3): a panic completing a rated
// call's settlement ends that job only, logged and counted: the worker
// goes on with the next job, and the job is counted once, by the rating
// helper's answer. Here the panic comes in the log line of the job's
// failure, once the job is counted, or in that of a storage fault (the
// job's durable record gone), before. Before, the worker's goroutine had
// no recovery, and the panic ended the process.
func TestRatingCompletionPanicContained(t *testing.T) {
	for _, tc := range []struct {
		name    string
		durable bool
		msg     string // the log line that panics
		fault   string // what the helper does on the first completion
		want    func(RatingStatus) bool
	}{
		{"after counting", false, "rating completion failed: settle by hand", `exit 1`,
			func(s RatingStatus) bool { return s.Completed == 1 && s.CompletionFailures == 1 && s.Pending == 0 }},
		{"before counting", true, "rating completion storage fault; new rated calls blocked until restart", `rm -f "$0"/tas/rating-completions/v1."$2".*`,
			func(s RatingStatus) bool {
				return s.Completed == 2 && s.CompletionFailures == 0 && s.StorageErrors == 1 && s.Pending == 0 && s.Retrying == 0
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &goLog{}
			log := slog.New(panicOnMessage{slog.NewTextHandler(logs, nil), tc.msg})
			sh := `case "$1" in
    authorize) printf 'ALLOW\tfixture\t0\n';;
    complete) if ! test -f "$0/first"; then touch "$0/first"; ` + tc.fault + `; fi;;
    esac`
			as := ratedTAS(t, log, sh, config.Rating{DurableCompletion: tc.durable, CompletionWorkers: 1, MaxOutstanding: 2})
			first, second := ratedGrant(t, as), ratedGrant(t, as)
			before := safe.Panics()
			first.OnDone(nil)
			second.OnDone(nil) // the same worker completes it after the first
			s, ok := ratingEventually(as, func(s RatingStatus) bool { return tc.want(s) && s.Completing == 0 && s.Active == 0 })
			if !ok {
				t.Fatalf("rating status %+v: %s", s, logs.String())
			}
			if n := safe.Panics() - before; n != 1 || !logs.reported("tas rating completion") {
				t.Fatalf("%d panics counted: %s", n, logs.String())
			}
		})
	}
}

// TestUSSDSessionPanicCounted (VB14-6): a panic in the service a USSI
// session runs (here, reading the subscriber's settings) is logged with
// its stack and counted, and logged as before; the session ends, its
// dialog hung up. Before, a bare recover logged one line only, with no
// stack, and the panic was not counted.
func TestUSSDSessionPanicCounted(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.ApplyDefaults()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), slog.New(slog.DiscardHandler))
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), eng, nil, nil)} // no settings store: reading one fails
	as.Node = eng.NewNode(as, NodeConfig(cfg))
	d := as.newDialog("ussd")
	d.callID = "ussd-" + sip.NewTag() + "@ims.example.test"
	close(d.acked) // the handset confirmed the session
	sess := &ussdSession{d: d, s: served{uri: "tel:+441632960001", key: "441632960001", reg: true}, in: make(chan string, 1)}
	sess.ctx, sess.cancel = context.WithCancel(context.Background())
	d.ussi = sess
	d.whenEnded(func(string) { sess.cancel() })
	as.track(d)
	before := safe.Panics()
	safe.Go(as.Log, "tas USSD session", func() { as.serveUSSD(sess, "*#21#") }) // as ussdCall does
	if !goEventually(func() bool {
		return d.done() && sess.ctx.Err() != nil && safe.Panics()-before == 1 && logs.reported("tas USSD session")
	}) {
		t.Fatalf("ended %v, %d panics counted: %s", d.done(), safe.Panics()-before, logs.String())
	}
	if !strings.Contains(logs.String(), `msg="USSD service panic"`) {
		t.Fatalf("the service's failure was not logged as before: %s", logs.String())
	}
}
