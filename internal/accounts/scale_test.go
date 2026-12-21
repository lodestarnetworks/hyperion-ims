package accounts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func loadBindings(t *testing.T, rows []Binding) *Accounts {
	t.Helper()
	dir := t.TempDir()
	data, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "accounts-bindings.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.ApplyDefaults()
	env := core.NewEnv(cfg, nil, nil, nil, nil)
	a, err := New(env, dir)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestContactIndexFlowAndExpiry(t *testing.T) {
	now := time.Now()
	const uri = "sip:desk@192.0.2.5"
	a := loadBindings(t, []Binding{
		{User: "one", Contact: uri + ";transport=udp", Proto: "UDP", Expires: now.Add(time.Minute)},
		{User: "two", Contact: uri + ":5060", Proto: "UDP", Expires: now.Add(time.Hour)},
		{User: "expired", Contact: "sip:expired@example.invalid", Proto: "UDP", Expires: now},
		{User: "dead", Contact: "sip:dead@example.invalid", Proto: "TLS", Expires: now.Add(time.Hour)},
	})
	if len(a.byContact) != 1 || len(a.byContact[contactKey(uri)]) != 2 {
		t.Fatal("restore lost a colliding contact or kept a dead one")
	}
	a.expire(now.Add(time.Minute))
	if b := a.bindingFor(uri); b == nil || b.User != "two" {
		t.Fatal("collision survivor lost")
	}
	previous := a.liveBindings(true)
	a.noteSRTP("<" + uri + ">")
	if previous[0].SRTP || !a.bindingFor(uri).SRTP {
		t.Fatal("mutated snapshot or failed to update SRTP index")
	}
	flow := &transport.Conn{}
	b := &Binding{User: "three", Contact: uri, Proto: "TLS", Expires: now.Add(time.Hour), flow: flow}
	a.mu.Lock()
	a.flowUsers = map[*transport.Conn]map[string]bool{flow: {"three": true}}
	a.binds[b.User] = []*Binding{b}
	a.indexBindingLocked(b)
	a.mu.Unlock()
	a.flowClosed(flow)
	if len(a.Bindings("three")) != 0 || len(a.byContact[contactKey(uri)]) != 1 {
		t.Fatal("closed flow left in index")
	}
	a.expire(now.Add(2 * time.Hour))
	if len(a.byContact) != 0 || a.bindingFor(uri) != nil {
		t.Fatal("stale private contact")
	}
}

func TestSnapshotRetryAndSynchronousClose(t *testing.T) {
	a := loadBindings(t, []Binding{{User: "desk", Contact: "sip:desk@192.0.2.5", Proto: "UDP", Expires: time.Now().Add(time.Hour)}})
	path := a.snapPath
	if err := os.Rename(path, path+".last"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	a.save()
	select {
	case <-a.dirty:
	default:
		t.Fatal("no retry scheduled")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.noteSRTP("<sip:desk@192.0.2.5>")
	a.Start()
	a.Close()
	a.Close()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("snapshot missing or wrong permissions after Close")
	}
	restored, err := New(nil, filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	b := restored.bindingFor("sip:desk@192.0.2.5")
	if b == nil || !b.SRTP {
		t.Fatal("last change not flushed before Close")
	}
}

func TestUserPublicationFailureAndRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	u, err := OpenUsers(path)
	if err != nil {
		t.Fatal(err)
	}
	first := User{Username: "first", Number: "442079460101", HA1: HA1("first", "test", "fixture"), Enabled: true}
	second := User{Username: "second", Number: "442079460102", HA1: HA1("second", "test", "fixture"), Enabled: true, Source: SourceSync}
	if err := u.Put(first); err != nil {
		t.Fatal(err)
	}
	if err := u.Sync([]User{second}, &SyncStatus{}); err != nil {
		t.Fatal(err)
	}
	clash := first
	clash.Number = second.Number
	if u.PutReplicated(clash) == nil {
		t.Fatal("synced number was stolen")
	}
	assertOld := func() {
		if got, ok := u.ByNumber(first.Number); !ok || got != first {
			t.Fatal("first route lost")
		}
		if got, ok := u.ByNumber(second.Number); !ok || got != second {
			t.Fatal("second route lost")
		}
	}
	assertOld()
	if err := os.Rename(path, path+".last"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	update := second
	update.Number = "442079460103"
	for _, f := range []func() error{
		func() error { return u.Sync([]User{update}, &SyncStatus{}) },
		func() error { return u.Delete(first.Username) },
		func() error { return u.DeleteReplicated(first.Username) },
		func() error { x := first; x.Enabled = false; return u.Put(x) },
		func() error { x := first; x.Enabled = false; return u.PutReplicated(x) },
	} {
		if f() == nil {
			t.Fatal("accepted failed publication")
		}
		assertOld()
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var st SyncStatus
	if err := u.Sync([]User{update}, &st); err != nil || st.Updated != 1 {
		t.Fatal("retry failed")
	}
	restored, err := OpenUsers(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := restored.ByNumber(update.Number); !ok || got != update {
		t.Fatal("retry not persisted")
	}
	if _, ok := restored.ByNumber(second.Number); ok {
		t.Fatal("old route retained")
	}
}

func TestImportCommitsOnlyValidPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	u, err := OpenUsers(path)
	if err != nil {
		t.Fatal(err)
	}
	n, err := u.ImportCSV(strings.NewReader("username,number,password\na,442079460100,a\nb,442079460101,b\nc,442079460100,c\nd,442079460102,d\n"), "test")
	if n != 2 || err == nil || !strings.Contains(err.Error(), "line 4") {
		t.Fatalf("n=%d err=%v", n, err)
	}
	restored, err := OpenUsers(path)
	if err != nil || restored.Len() != 2 {
		t.Fatal("partial import")
	}
	if x, ok := restored.ByNumber("442079460100"); !ok || x.Username != "a" {
		t.Fatal("duplicate overwrote owner")
	}
}

func TestConcurrentFixedDirectoryAndBindings(t *testing.T) {
	a := loadBindings(t, []Binding{{User: "desk", Contact: "sip:desk@example.invalid", Proto: "UDP", Expires: time.Now().Add(time.Hour)}})
	var wg sync.WaitGroup
	for worker := 0; worker < 3; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				name := fmt.Sprintf("w%d-%d", worker, i)
				u := User{Username: name, Number: fmt.Sprintf("44207946%04d", worker*100+i), HA1: HA1(name, "test", "fixture")}
				if err := a.Users.Put(u); err != nil {
					t.Error(err)
					return
				}
				if got, ok := a.Users.ByNumber(u.Number); !ok || got != u {
					t.Error("lost concurrent write")
					return
				}
				a.noteSRTP("<sip:desk@example.invalid>")
				a.SetRemote(name, "desk", a.Bindings("desk"))
				a.RemoteNodes("desk", func(string) bool { a.Bindings("desk"); return true })
				a.Users.List()
				a.save()
			}
		}()
	}
	wg.Wait()
	restored, err := OpenUsers(a.Users.path)
	if err != nil || restored.Len() != 24 {
		t.Fatal("directory lost concurrent updates")
	}
}

func TestBatchReplayPreservesSyncedRoutesAndTombstones(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	u, err := OpenUsers(path)
	if err != nil {
		t.Fatal(err)
	}
	row := func(name, number string) User {
		return User{Username: name, Number: number, Enabled: true, HA1: HA1(name, "test", "fixture")}
	}
	synced := row("source", "442079460101")
	synced.Source = SourceSync
	if err := u.Sync([]User{synced}, &SyncStatus{}); err != nil {
		t.Fatal(err)
	}
	one, two, old := row("one", "442079460102"), row("two", "442079460103"), row("old", "442079460104")
	if n, err := u.ApplyReplicated([]User{one, two, old}, nil); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	conflict := row("one", synced.Number)
	valid := row("new", two.Number)
	if n, err := u.ApplyReplicated([]User{conflict, valid, {}, row("source", "442079460105")}, []string{"old", "source"}); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	restored, err := OpenUsers(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []User{synced, one, valid} {
		if got, ok := restored.ByNumber(want.Number); !ok || got != want {
			t.Fatal("incorrect route after replay")
		}
	}
	if _, ok := restored.Get("old"); ok {
		t.Fatal("tombstone ignored")
	}
	if got, ok := restored.Get("two"); !ok || got.Number != "" {
		t.Fatal("previous owner kept number")
	}
	if err := os.Rename(path, path+".last"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := u.ApplyReplicated([]User{one, valid}, []string{"old"}); err != nil {
		t.Fatal("unchanged snapshot was rewritten")
	}
	if _, err := u.ApplyReplicated([]User{old}, []string{"new"}); err == nil {
		t.Fatal("failed replay accepted")
	}
	if _, ok := u.Get("new"); !ok {
		t.Fatal("failed replay removed a user")
	}
}

// Isolated fixed-line publication measurements, with no live endpoints.
func TestAccountScaleLifecycle(t *testing.T) {
	if os.Getenv("HYPERION_REGISTRAR_LOAD") != "1" {
		t.Skip("set HYPERION_REGISTRAR_LOAD=1 for the large local store test")
	}
	sizes := []int{20000, 100000}
	if os.Getenv("HX_SCALE_MILLION") == "1" {
		sizes = []int{1000000}
	}
	for _, n := range sizes {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			now := time.Now()
			users := make([]User, n)
			bindings := make([]Binding, n)
			for i := range users {
				name := fmt.Sprintf("desk%d", i)
				users[i] = User{Username: name, Number: fmt.Sprintf("447700%06d", i), HA1: HA1(name, "test", "fixture"), Enabled: true}
				bindings[i] = Binding{User: name, Contact: "sip:" + name + "@example.invalid", Received: "192.0.2.3:5060", Proto: "UDP", Listener: "fixture", Expires: now.Add(time.Hour), CallID: "call-" + name, CSeq: 2}
			}
			a := loadBindings(t, bindings)
			start := time.Now()
			if skipped, err := a.Users.ApplyReplicated(users, nil); skipped != 0 || err != nil {
				t.Fatal(skipped, err)
			}
			created := time.Now()
			if skipped, err := a.Users.ApplyReplicated(users, nil); skipped != 0 || err != nil {
				t.Fatal(skipped, err)
			}
			replayed := time.Now()
			a.save()
			saved := time.Now()
			path, upath := a.snapPath, a.Users.path
			if len(a.dirty) != 0 {
				t.Fatal("binding save left retry pending")
			}
			restored, err := New(nil, filepath.Dir(path))
			loaded := time.Now()
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range users {
				if len(restored.Bindings(x.Username)) != 1 || !restored.Registered(x.Number) || restored.bindingFor("sip:"+x.Username+"@example.invalid") == nil {
					t.Fatal("missing registration")
				}
			}
			checked := time.Now()
			fileSize := func(path string) int64 {
				st, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				return st.Size()
			}
			t.Logf("fixed lines=%d batch=%v unchanged=%v bindings_snapshot=%v directory_and_bindings_reload=%v validate=%v users_bytes=%d bindings_bytes=%d", n, created.Sub(start), replayed.Sub(created), saved.Sub(replayed), loaded.Sub(saved), checked.Sub(loaded), fileSize(upath), fileSize(path))
		})
	}
}

func TestFixedCountsTrackDueLeasesWithoutSweep(t *testing.T) {
	a := loadBindings(t, nil)
	a.mu.Lock()
	for i := 0; i < 100; i++ {
		user := fmt.Sprintf("desk-%d", i)
		for j := 0; j < 2; j++ {
			expires := time.Now().Add(time.Hour)
			if i%2 == 0 || j == 0 {
				expires = time.Now().Add(-time.Second)
			}
			b := &Binding{User: user, Contact: fmt.Sprintf("sip:%s-%d@192.0.2.1", user, j), Expires: expires}
			a.binds[user] = append(a.binds[user], b)
			a.indexBindingLocked(b)
		}
	}
	a.mu.Unlock()
	if n, m := a.Counts(); n != 50 || m != 50 {
		t.Fatalf("counts=%d/%d", n, m)
	}
	if len(a.expiry.slots) != 50 || len(a.byContact) != 50 || len(a.Bindings("")) != 50 {
		t.Fatal("stale expiry or contact index")
	}
	for i, b := range a.expiry.items {
		if a.expiry.slots[b] != i {
			t.Fatal("stale heap slot")
		}
	}
	a.expire(time.Now().Add(2 * time.Hour))
	if n, m := a.Counts(); n != 0 || m != 0 || len(a.expiry.slots) != 0 || len(a.byContact) != 0 {
		t.Fatal("expiry leaked a binding")
	}
}
