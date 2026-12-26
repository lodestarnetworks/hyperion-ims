package tas

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The tests here (B1, B3) give one piece of the TAS's background work a
// panic and check that it is contained: logged with its stack and counted
// (safe.Panics), ending that piece only, with a loop going on with the
// next item and one-shot work leaving nothing behind (a dialog that was
// ending ends, a lock or mark is released). Before, each ran on a bare
// goroutine (or a loop with no recovery), and the panic ended the process.
// Each test waits for its own panics to be counted before it returns, as
// other tests count theirs.

// goLog captures a logger's output.
type goLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *goLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *goLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// logger logs to l.
func (l *goLog) logger() *slog.Logger { return slog.New(slog.NewTextHandler(l, nil)) }

// reported says whether l has a recovered panic logged with its stack
// from where.
func (l *goLog) reported(where string) bool {
	for _, line := range strings.Split(l.String(), "\n") {
		if strings.Contains(line, `msg="recovered from panic"`) && strings.Contains(line, `where="`+where+`"`) &&
			strings.Contains(line, `stack="goroutine`) {
			return true
		}
	}
	return false
}

// goEventually waits up to two seconds for ok, and says whether it came.
func goEventually(ok func() bool) bool {
	for deadline := time.Now().Add(2 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			return ok()
		}
	}
	return true
}

// TestSessionTimerPanicContained: a panic in the session timer's hang-up
// (here, in one of the call's end hooks) ends that timer only; the call
// has ended.
func TestSessionTimerPanicContained(t *testing.T) {
	logs := &goLog{}
	as := &TAS{Env: core.NewEnv(config.Default(), logs.logger(), nil, nil, nil)}
	d := as.newDialog("call")
	d.callID = "timer-" + sip.NewTag() + "@ims.example.test"
	d.whenEnded(func(string) { panic("an end hook's bug") })
	before := safe.Panics()
	unit := TimerUnit
	TimerUnit = time.Millisecond
	d.timerArm(minSE, false) // no refresh comes: the call ends after 90 ms
	TimerUnit = unit
	if !goEventually(func() bool {
		return d.done() && safe.Panics()-before == 1 && logs.reported("tas session timer")
	}) {
		t.Fatalf("ended %v, %d panics counted: %s", d.done(), safe.Panics()-before, logs.String())
	}
	if !strings.Contains(logs.String(), `msg="session timer expired without a refresh; ending the call"`) {
		t.Fatalf("the timer did not expire: %s", logs.String())
	}
}

// scriptInput collects what the TAS writes to a script.
type scriptInput struct{ goLog }

func (*scriptInput) Close() error { return nil }

// TestScriptTimeLimitPanicContained: a panic hanging up a script's call
// when the time limit the script set passes (here, in one of the call's
// end hooks) ends that callback only; the call has ended, and its
// application sees it end.
func TestScriptTimeLimitPanicContained(t *testing.T) {
	logs := &goLog{}
	as := &TAS{Env: core.NewEnv(config.Default(), logs.logger(), nil, nil, nil)}
	d := as.newDialog("call")
	d.callID = "limit-" + sip.NewTag() + "@ims.example.test"
	d.whenEnded(func(string) { panic("an end hook's bug") })
	c := &Call{t: as, d: d}
	c.Ctx, c.cancel = context.WithCancel(context.Background())
	defer c.cancel()
	in := &scriptInput{}
	sc := &scriptRun{t: as, name: "test", stdin: in, lines: make(chan []string), done: make(chan struct{})}
	before := safe.Panics()
	sc.handle(c, []string{"limit", "1"})
	if got := in.String(); got != "ok\n" {
		t.Fatalf("limit: %q", got)
	}
	ended := func() bool {
		return d.done() && !c.Alive() && safe.Panics()-before == 1 && logs.reported("tas script time limit")
	}
	for deadline := time.Now().Add(4 * time.Second); !ended() && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	if !ended() {
		t.Fatalf("ended %v, application told %v, %d panics counted: %s", d.done(), !c.Alive(), safe.Panics()-before, logs.String())
	}
}

// esConn is a client of the event socket stand-in.
type esConn struct {
	conn net.Conn
	rd   *bufio.Reader
}

// eventSocketDial connects to the stand-in at addr and authenticates.
func eventSocketDial(t *testing.T, addr, password string) *esConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	c := &esConn{conn: conn, rd: bufio.NewReader(conn)}
	if h, _, err := c.read(); err != nil || h["Content-Type"] != "auth/request" {
		t.Fatalf("greeting: %v %v", h, err)
	}
	fmt.Fprintf(conn, "auth %s\n\n", password)
	if h, _, err := c.read(); err != nil || h["Reply-Text"] != "+OK accepted" {
		t.Fatalf("auth: %v %v", h, err)
	}
	return c
}

// read reads one message: its headers, and its body if it has one.
func (c *esConn) read() (map[string]string, string, error) {
	h := map[string]string{}
	for {
		line, err := c.rd.ReadString('\n')
		if err != nil {
			return nil, "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(h) == 0 {
				continue
			}
			break
		}
		k, v, _ := strings.Cut(line, ": ")
		h[k] = v
	}
	n, _ := strconv.Atoi(h["Content-Length"])
	body := make([]byte, n)
	if _, err := io.ReadFull(c.rd, body); err != nil {
		return nil, "", err
	}
	return h, string(body), nil
}

// api runs an API command and returns its response.
func (c *esConn) api(cmd string) (string, error) {
	if _, err := fmt.Fprintf(c.conn, "api %s\n\n", cmd); err != nil {
		return "", err
	}
	_, body, err := c.read()
	return body, err
}

// TestEventSocketPanicContained: a panic serving one event socket
// connection ends that connection only; the stand-in goes on taking and
// serving connections.
func TestEventSocketPanicContained(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	pw := filepath.Join(t.TempDir(), "event-socket.pw")
	if err := os.WriteFile(pw, []byte("test-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.TAS.Scripts.EventSocket.Listen = "127.0.0.1:0"
	cfg.TAS.Scripts.EventSocket.PasswordFile = pw
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), nil, nil, nil)}
	as.startEventSocket()
	if as.eventLn == nil {
		t.Fatalf("the stand-in is not listening: %s", logs.String())
	}
	t.Cleanup(func() { as.eventLn.Close() })
	addr := as.eventLn.Addr().String()
	// A call the TAS has no proper record of breaks "show calls" (a
	// stand-in for any fault in a command).
	as.dialogs.Store("broken", (*dialog)(nil))
	before := safe.Panics()
	if _, err := eventSocketDial(t, addr, "test-secret").api("show calls"); err == nil {
		t.Fatal("the connection whose command failed was left open")
	}
	if !goEventually(func() bool {
		return safe.Panics()-before == 1 && logs.reported("tas event socket connection")
	}) {
		t.Fatalf("%d panics counted: %s", safe.Panics()-before, logs.String())
	}
	as.dialogs.Delete("broken")
	got, err := eventSocketDial(t, addr, "test-secret").api("show calls")
	if err != nil || got != "\n0 total.\n" {
		t.Fatalf("the next connection: %q, %v", got, err)
	}
}

// loopUntilStopped runs loop until the test ends (or stop is called),
// closing as.stop then.
func loopUntilStopped(t *testing.T, as *TAS, loop func()) (stop func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		loop()
	}()
	var once sync.Once
	stop = func() { once.Do(func() { close(as.stop); <-done }) }
	t.Cleanup(stop)
	return stop
}

// TestCallCompletionLoopPanicContained: a panic checking one call
// completion request (here, in the cluster's answer to which node acts on
// it) ends that request's check only: the other requests are still
// checked, in that pass and the next, and the table is not left locked.
func TestCallCompletionLoopPanicContained(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.TAS.CallCompletion.Enabled = true
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), nil, nil, nil), dir: t.TempDir(), stop: make(chan struct{})}
	as.ccInit()
	as.CCOwner = func(id, node string) bool {
		if id == "cc-bad" {
			panic("a cluster bug")
		}
		return true
	}
	now := time.Now()
	request := func(id, caller, callee string, created, expires time.Time) *CCRequest {
		return &CCRequest{ID: id, Kind: "busy", Caller: caller, CallerURI: "tel:+" + caller, Callee: callee, CalleeURI: "tel:+" + callee,
			Created: created, Expires: expires, State: "queued"}
	}
	// cc-bad is checked first in every pass (the oldest); cc-gone has
	// expired, to be removed.
	as.ApplyCC("cc-bad", request("cc-bad", "441632960001", "441632960002", now.Add(-2*time.Minute), now.Add(time.Hour)))
	as.ApplyCC("cc-gone", request("cc-gone", "441632960003", "441632960004", now.Add(-time.Minute), now.Add(-time.Second)))
	gone := func(id string) bool {
		_, ok := as.CCRequest(id)
		return !ok
	}
	before := safe.Panics()
	stop := loopUntilStopped(t, as, as.ccLoop)
	if !goEventually(func() bool {
		return gone("cc-gone") && safe.Panics() > before && logs.reported("tas call completion request")
	}) {
		t.Fatalf("expired request removed %v, %d panics counted: %s", gone("cc-gone"), safe.Panics()-before, logs.String())
	}
	// A later pass (woken by the change) still checks the others.
	as.ApplyCC("cc-gone-2", request("cc-gone-2", "441632960005", "441632960006", now, now.Add(-time.Second)))
	if !goEventually(func() bool { return gone("cc-gone-2") }) {
		t.Fatalf("the loop stopped after the panic: %s", logs.String())
	}
	stop()
	if gone("cc-bad") {
		t.Fatal("the request whose check failed was removed")
	}
}

// TestFaxLoopPanicContained: a panic over one queued fax (here, in the
// cluster's answer to which node sends it) ends that fax's turn only: the
// next fax is still sent in that pass, and a fax queued later in the next.
func TestFaxLoopPanicContained(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.TAS.Fax.Enabled = true
	cfg.TAS.Fax.Retries = 3
	cfg.TAS.Fax.RetryDelay = config.Duration{Duration: time.Hour}
	faxes, err := OpenFaxes(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	as := &TAS{Env: core.NewEnv(cfg, logs.logger(), nil, nil, nil), Faxes: faxes,
		stop: make(chan struct{}), faxWake: make(chan struct{}, 1), faxSending: map[string]bool{}}
	as.FaxOwner = func(id, node string) bool {
		if id == "fx-bad" {
			panic("a cluster bug")
		}
		return true
	}
	box, now := "441632960001", time.Now()
	queue := func(id, to string, at time.Time) {
		t.Helper()
		if err := faxes.Put(box, FaxRecord{ID: id, Direction: "sent", Remote: to, Pages: 1, Status: "queued", At: at, NextTry: at}); err != nil {
			t.Fatal(err)
		}
		select {
		case as.faxWake <- struct{}{}:
		default:
		}
	}
	// fx-bad comes first in every pass (the oldest).
	queue("fx-bad", "442079460001", now.Add(-2*time.Minute))
	queue("fx-ok", "442079460002", now.Add(-time.Minute))
	// With no media resources here, a fax that is sent fails at once,
	// to be tried again later.
	tried := func(id string) bool {
		r, ok := faxes.Get(box, id)
		return ok && r.Attempts == 1 && r.Status == "queued" && r.Error == "no media resources"
	}
	before := safe.Panics()
	stop := loopUntilStopped(t, as, as.faxLoop)
	if !goEventually(func() bool {
		return tried("fx-ok") && safe.Panics() > before && logs.reported("tas fax queued")
	}) {
		t.Fatalf("the next fax was not sent, %d panics counted: %s", safe.Panics()-before, logs.String())
	}
	queue("fx-later", "442079460003", time.Now())
	if !goEventually(func() bool { return tried("fx-later") }) {
		t.Fatalf("the loop stopped after the panic: %s", logs.String())
	}
	stop()
	if !goEventually(func() bool {
		as.faxMu.Lock()
		defer as.faxMu.Unlock()
		return len(as.faxSending) == 0
	}) {
		t.Fatal("a fax was left marked as being sent")
	}
}

// TestConferenceTerminatePanicContained: a panic sending a conference
// subscription's last NOTIFY (here, building its body) ends that work
// only, and the subscription's dialog still ends.
func TestConferenceTerminatePanicContained(t *testing.T) {
	logs := &goLog{}
	as := &TAS{Env: core.NewEnv(config.Default(), logs.logger(), nil, nil, nil)}
	c := &conference{t: as, id: "conf-test", uri: "sip:conf-test@ims.example.test"}
	// A party the conference has no proper record of breaks its state
	// document.
	c.parts = []*participant{nil}
	d := as.newDialog("confsub")
	c.subs = []*confSub{{d: d, key: "441632960001", expires: time.Now().Add(-time.Second)}}
	before := safe.Panics()
	c.sweepSubs(time.Now())
	if !goEventually(func() bool {
		return d.done() && safe.Panics()-before == 1 && logs.reported("tas conference terminate")
	}) {
		t.Fatalf("subscription ended %v, %d panics counted: %s", d.done(), safe.Panics()-before, logs.String())
	}
}

// TestShutdownHangupPanicContained: at shutdown, a panic hanging up one
// dialog (here, in one of its end hooks) ends that hang-up only; the
// others are hung up, and Close does not wait out its time limit for the
// one that failed (its wg.Done still runs).
func TestShutdownHangupPanicContained(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.TAS.BuiltinVoice = new(bool)
	cfg.ApplyDefaults()
	as, err := New(core.NewEnv(cfg, logs.logger(), nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	bad, good := as.newDialog("mwi"), as.newDialog("mwi")
	bad.whenEnded(func(string) { panic("an end hook's bug") })
	as.track(bad)
	as.track(good)
	before := safe.Panics()
	start := time.Now()
	as.Close()
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Close took %v: it waited for the hang-up that failed", took)
	}
	if !bad.done() || !good.done() {
		t.Fatalf("dialogs ended: %v and %v", bad.done(), good.done())
	}
	if !goEventually(func() bool {
		return safe.Panics()-before == 1 && logs.reported("tas shutdown hang-up")
	}) {
		t.Fatalf("%d panics counted: %s", safe.Panics()-before, logs.String())
	}
}

// unlocked says whether mu can be taken within two seconds.
func unlocked(mu *sync.Mutex) bool {
	got := make(chan struct{})
	go func() {
		mu.Lock()
		mu.Unlock()
		close(got)
	}()
	select {
	case <-got:
		return true
	case <-time.After(2 * time.Second):
		return false
	}
}

// TestHousekeepingPanicContained: a panic in the TAS's sweeps (here, over
// a message waiting subscription and a conference subscription the TAS
// has no proper record of) is contained: the tables' locks are released,
// and the sweeps after still run (fax retention, the last). Each of these
// two sweeps goes on with its next entry too (TestHousekeepingPerItem).
func TestHousekeepingPanicContained(t *testing.T) {
	logs := &goLog{}
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.TAS.BuiltinVoice = new(bool)
	cfg.TAS.Fax.RetentionDays = 1
	cfg.ApplyDefaults()
	as, err := New(core.NewEnv(cfg, logs.logger(), nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(as.Close)
	box := "441632960001"
	if err := as.Faxes.Put(box, FaxRecord{ID: "fx-old", Direction: "received", Status: "received", At: time.Now().AddDate(0, 0, -10)}); err != nil {
		t.Fatal(err)
	}
	as.mwi.mu.Lock()
	as.mwi.subs["441632960002"] = map[string]*mwiSub{"broken": nil}
	as.mwi.mu.Unlock()
	c := &conference{t: as, id: "conf-test"}
	c.subs = []*confSub{nil}
	as.confs.Store(c.id, c)
	before := safe.Panics()
	as.housekeeping(time.Date(2026, 12, 25, 10, 0, 5, 0, time.Local)) // on the hour: retention too
	if n := safe.Panics() - before; n != 2 || !logs.reported("tas message waiting sweep") || !logs.reported("tas conference sweep") {
		t.Fatalf("%d panics counted, want 2: %s", n, logs.String())
	}
	if !unlocked(&as.mwi.mu) {
		t.Fatal("the message waiting table was left locked")
	}
	if !unlocked(&c.mu) {
		t.Fatal("the conference was left locked")
	}
	if _, ok := as.Faxes.Get(box, "fx-old"); ok {
		t.Fatalf("fax retention did not run after the sweeps that failed: %s", logs.String())
	}
}

// panicOnMessage is a log handler that panics on one message: a fault in
// the code that logs it.
type panicOnMessage struct {
	slog.Handler
	msg string
}

func (h panicOnMessage) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		panic("a fault after: " + h.msg)
	}
	return h.Handler.Handle(ctx, r)
}

func (h panicOnMessage) WithAttrs(attrs []slog.Attr) slog.Handler {
	return panicOnMessage{h.Handler.WithAttrs(attrs), h.msg}
}

func (h panicOnMessage) WithGroup(name string) slog.Handler {
	return panicOnMessage{h.Handler.WithGroup(name), h.msg}
}

// TestRatingRevocationPanicContained: a panic releasing a call the rating
// helper revoked (here, in the release's log line) ends that release
// only, and the call is not left marked as being released: the helper's
// next uuid_kill releases it again.
func TestRatingRevocationPanicContained(t *testing.T) {
	logs := &goLog{}
	log := slog.New(panicOnMessage{slog.NewTextHandler(logs, nil), "rating revocation not confirmed by both call legs"})
	as := &TAS{Env: core.NewEnv(config.Default(), log, nil, nil, nil)}
	callID := "rated-" + sip.NewTag() + "@ims.example.test"
	// No leg of the call can be reached, so the release is not confirmed.
	rc := &ratedCall{id: "rated-test", callID: callID, dialog: &proxy.Dialog{CallID: callID}}
	grant := "11111111-2222-4333-8444-555555555555"
	as.rating.grants.Store(grant, rc)
	releasing := func() bool {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		return rc.releasing
	}
	before := safe.Panics()
	for round := uint64(1); round <= 2; round++ {
		if got := as.ratingControl("uuid_kill", grant+" NORMAL_CLEARING"); got != "+OK\n" {
			t.Fatalf("uuid_kill %d: %q", round, got)
		}
		if !goEventually(func() bool { return safe.Panics()-before == round && !releasing() }) {
			t.Fatalf("release %d: %d panics counted, releasing %v: %s", round, safe.Panics()-before, releasing(), logs.String())
		}
	}
	if !logs.reported("tas rating revocation") {
		t.Fatalf("the panic was not reported: %s", logs.String())
	}
}

// panicReader is decoder output whose reading fails.
type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("a decoder output bug") }

// TestRadioDecoderPanicContained: a panic reading a radio stream's decoder
// output ends that stream only, as a decoder that fails does: the decoder
// is stopped and reaped, and the player sees the stream end.
func TestRadioDecoderPanicContained(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &radioSource{frames: make(chan []int16, 10), stopped: make(chan struct{}), cancel: cancel, rate: 8000}
	reaped := make(chan struct{})
	before := safe.Panics()
	go s.decode(ctx, panicReader{}, func() error { close(reaped); return nil })
	select {
	case <-s.stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the stream did not end")
	}
	if _, ok := <-s.frames; ok {
		t.Fatal("a frame came from the stream that failed")
	}
	select {
	case <-reaped:
	default:
		t.Fatal("the decoder was not reaped")
	}
	if ctx.Err() == nil {
		t.Fatal("the decoder was not stopped")
	}
	if n := safe.Panics() - before; n != 1 {
		t.Fatalf("%d panics counted, want 1", n)
	}
}
