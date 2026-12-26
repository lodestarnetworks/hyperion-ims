package accounts

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// The registrar's own goroutines (round 13, VB13-3): the sweep (expiry,
// subscription expiry, NAT keepalives), the binding snapshots, the account
// table's sync, and the callbacks that hand bindings and accounts on to a
// cluster. A panic in one round or callback is logged and counted, ends
// that round or callback only, and leaves every lock free. Before, they
// were bare goroutines: such a panic ended the process.

// waitPanics waits until want panics more than before have been counted,
// and fails the test unless exactly that many have.
func waitPanics(t *testing.T, before uint64, want uint64, what string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); safe.Panics()-before < want && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if n := safe.Panics() - before; n != want {
		t.Fatalf("%d panics counted %s, want %d", n, what, want)
	}
}

// receive waits for a value on c for up to 5s.
func receive(t *testing.T, c chan string, what string) string {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: nothing within 5s", what)
		return ""
	}
}

// panicLog is a logger's handler that panics at the first record with the
// message msg (while armed), and drops every record.
type panicLog struct {
	msg   string
	armed *atomic.Bool
}

func (h panicLog) Enabled(context.Context, slog.Level) bool { return true }
func (h panicLog) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h panicLog) WithGroup(string) slog.Handler            { return h }
func (h panicLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg && h.armed.CompareAndSwap(true, false) {
		panic("the test's logger failed at " + h.msg)
	}
	return nil
}

// TestBindingsCallbackPanicRecovered: OnBindings (a cluster member
// publishing an account's bindings) runs on a goroutine of its own after
// each registration; a panic in it is logged and counted, and the
// registrar goes on.
func TestBindingsCallbackPanicRecovered(t *testing.T) {
	called := make(chan string, 4)
	a, contact, register := registrarPhone(t, func(a *Accounts) {
		a.OnBindings = func(user string) {
			called <- user
			panic("the test's bindings callback failed")
		}
	})
	before := safe.Panics()
	for i, cseq := range []int{1, 3} {
		if code := register(t, cseq); code != 200 {
			t.Fatalf("REGISTER %d got %d, want 200", cseq+1, code)
		}
		if user := receive(t, called, "the bindings callback"); user != "desk" {
			t.Fatalf("the bindings callback ran for %q, want desk", user)
		}
		waitPanics(t, before, uint64(i+1), "in the bindings callback")
	}
	registrarLockFree(t, a, "in the bindings callback")
	if bs := a.Bindings("desk"); len(bs) != 1 || bs[0].Contact != contact {
		t.Fatalf("the account's bindings: %+v", bs)
	}
}

// TestAccountChangeCallbackPanicRecovered: OnChange (a cluster member
// replicating its accounts) runs on a goroutine of its own when an account
// is added here, and for each account of an import in turn; a panic in it
// is logged and counted, and an import's later accounts are still handed
// on.
func TestAccountChangeCallbackPanicRecovered(t *testing.T) {
	u, err := OpenUsers(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	called := make(chan string, 8)
	u.OnChange = func(name string) {
		called <- name
		panic("the test's change callback failed for " + name)
	}
	before := safe.Panics()
	if err := u.Put(User{Username: "desk", Number: "442079460102", HA1: HA1("desk", "voice.example", "change-callback"), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if name := receive(t, called, "the change callback"); name != "desk" {
		t.Fatalf("the change callback ran for %q, want desk", name)
	}
	waitPanics(t, before, 1, "in the change callback")
	n, err := u.ImportCSV(strings.NewReader("username,number,password\nhall,442079460103,change-callback\nloft,442079460104,change-callback\n"), "voice.example")
	if err != nil || n != 2 {
		t.Fatalf("imported %d accounts (%v), want 2", n, err)
	}
	for _, want := range []string{"hall", "loft"} {
		if name := receive(t, called, "the change callback for "+want); name != want {
			t.Fatalf("the change callback ran for %q, want %s", name, want)
		}
	}
	waitPanics(t, before, 3, "in the change callbacks")
}

// TestSweepPanicRecovered: one round of the sweep expires bindings and
// subscriptions and sends the NAT keepalives, each on its own: a panic in
// one is logged and counted, the others still run, every lock is free
// after, and the next round works. A nil binding at the head of the
// expiry queue and a nil subscription record make all three panic, as a
// fault in a binding or record would.
func TestSweepPanicRecovered(t *testing.T) {
	cfg := config.Default()
	cfg.Accounts.Keepalive = config.D(25 * time.Second)
	a := registrarPanicAccounts(t, core.NewEnv(cfg, slog.New(slog.DiscardHandler), nil, nil, nil))
	now := time.Now()
	a.mu.Lock()
	a.expiry.items = append(a.expiry.items, nil)
	a.mu.Unlock()
	a.subs.mu.Lock()
	a.subs.m = map[string]*dialogSet{"broken": nil}
	a.subs.mu.Unlock()
	var lastKeepalive time.Time
	before := safe.Panics()
	a.sweep(now, &lastKeepalive)
	if n := safe.Panics() - before; n != 3 {
		t.Fatalf("%d panics counted in the sweep's round, want 3 (expiry, subscription expiry, keepalives)", n)
	}
	registrarLockFree(t, a, "in the sweep's expiry")
	if !a.subs.mu.TryLock() {
		t.Fatal("the subscriptions' lock is held after the panic in their expiry")
	}
	a.subs.mu.Unlock()
	if !lastKeepalive.Equal(now) {
		t.Fatal("the keepalives that panicked are not taken as sent: they would be tried again every round")
	}

	// The next round, the queue and the records whole again.
	gone := &Binding{User: "desk", Contact: "sip:desk@192.0.2.7", Proto: "UDP", Expires: now.Add(-time.Second)}
	a.mu.Lock()
	a.expiry.items = nil
	a.binds["desk"] = []*Binding{gone}
	a.indexBindingLocked(gone)
	a.mu.Unlock()
	a.subs.mu.Lock()
	a.subs.m = map[string]*dialogSet{"gone": {user: "desk", leg: "o", expires: now.Add(-time.Second)}}
	a.subs.mu.Unlock()
	before = safe.Panics()
	a.sweep(now.Add(time.Minute), &lastKeepalive)
	if n := safe.Panics() - before; n != 0 {
		t.Fatalf("%d panics counted in the next round, want none", n)
	}
	a.mu.RLock()
	_, kept := a.binds["desk"]
	queued := a.expiry.Len()
	a.mu.RUnlock()
	if kept || queued != 0 {
		t.Fatalf("the expired binding kept after the next round (bindings kept %v, queued %d)", kept, queued)
	}
	if n := a.subs.len(); n != 0 {
		t.Fatalf("%d expired subscriptions kept after the next round", n)
	}
}

// TestSyncPanicRecovered: a panic in one sync of the account table (its
// rows are input from the network) is logged and counted, and the loop
// syncs again at its next interval. The test's logger panics at the first
// sync's warning (the DSN is refused before any connection), as a fault
// in reading the rows would.
func TestSyncPanicRecovered(t *testing.T) {
	cfg := config.Default()
	cfg.Accounts.Sync.DSN = "port=0"
	cfg.Accounts.Sync.Interval = config.D(20 * time.Millisecond)
	var armed atomic.Bool
	armed.Store(true)
	a := registrarPanicAccounts(t, core.NewEnv(cfg, slog.New(panicLog{msg: "account sync failed", armed: &armed}), nil, nil, nil))
	before := safe.Panics()
	a.Start()
	t.Cleanup(a.Close)
	waitPanics(t, before, 1, "in the first sync")
	first := a.LastSync()
	if first == nil || first.OK || first.Error == "" {
		t.Fatalf("the first sync's status: %+v", first)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if last := a.LastSync(); last != nil && last.At.After(first.At) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no sync after the one that panicked")
		}
	}
}

// TestSnapshotPanicRecovered: a panic in one publication of the binding
// snapshot is logged and counted, the next change is published, and Close
// still waits for the last publication. A nil binding among an account's
// bindings makes the publication panic as it filters them, as a fault in
// a binding would.
func TestSnapshotPanicRecovered(t *testing.T) {
	cfg := config.Default()
	cfg.Accounts.BindingSnapshotInterval = config.D(time.Millisecond)
	a := registrarPanicAccounts(t, core.NewEnv(cfg, slog.New(slog.DiscardHandler), nil, nil, nil))
	a.Start()
	t.Cleanup(a.Close)
	a.mu.Lock()
	a.binds["desk"] = []*Binding{nil}
	a.mu.Unlock()
	before := safe.Panics()
	a.changed()
	waitPanics(t, before, 1, "in the snapshot's publication")

	const contact = "sip:desk@192.0.2.8"
	b := &Binding{User: "desk", Contact: contact, Proto: "UDP", Expires: time.Now().Add(time.Hour)}
	a.mu.Lock()
	a.binds["desk"] = []*Binding{b}
	a.indexBindingLocked(b)
	a.mu.Unlock()
	a.changed()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if data, err := os.ReadFile(a.snapPath); err == nil && strings.Contains(string(data), contact) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the change after the publication that panicked was not published")
		}
	}
	done := make(chan struct{})
	go func() { a.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return: the snapshot loop is gone")
	}
}

// TestBindingsPanicFreesLock: listing an account's bindings panics as they
// are walked (a cluster member lists them on its bindings callback); the
// registrar's lock is free after.
func TestBindingsPanicFreesLock(t *testing.T) {
	a := registrarPanicAccounts(t, nil)
	a.mu.Lock()
	a.binds["desk"] = []*Binding{nil}
	a.mu.Unlock()
	before := safe.Panics()
	if safe.Run(slog.New(slog.DiscardHandler), "listing bindings", func() { a.Bindings("desk") }) {
		t.Fatal("listing the bindings did not panic: the test's broken binding was not reached")
	}
	registrarPanicked(t, before, "for the listing")
	registrarLockFree(t, a, "while an account's bindings were listed")
}
