package accounts

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
)

func s(v string) *string { return &v }

func TestRowsToUsers(t *testing.T) {
	cols := []string{"id", "username", "domain", "password", "ha1", "enabled", "pstn", "display_name"}
	rows := [][]*string{
		{s("1"), s("441632960747"), s("lodestar"), s(""), s("0123456789abcdef0123456789ABCDEF"), s("1"), s("t"), s("Kitchen")},
		{s("2"), s("441632960701"), nil, s("secret"), nil, s("0"), s("f"), nil},
		{s("3"), s("bad user!"), nil, nil, s("0123456789abcdef0123456789abcdef"), s("1"), s("1"), nil},
		{s("4"), s("441632960702"), nil, nil, nil, s("1"), nil, nil},
	}
	var st SyncStatus
	list := RowsToUsers(cols, rows, "lodestar", &st)
	if len(list) != 2 || st.Skipped != 2 || len(st.Problems) != 2 {
		t.Fatalf("%+v %+v", list, st)
	}
	a, b := list[0], list[1]
	if a.Number != "441632960747" || a.HA1 != "0123456789abcdef0123456789abcdef" || !a.Enabled || !a.PSTN || a.Name != "Kitchen" || a.Source != SourceSync {
		t.Fatalf("%+v", a)
	}
	if b.HA1 != HA1("441632960701", "lodestar", "secret") || b.Enabled || b.PSTN {
		t.Fatalf("%+v", b)
	}
}

func TestUsersSync(t *testing.T) {
	u, _ := OpenUsers(filepath.Join(t.TempDir(), "accounts.json"))
	ha := HA1("x", "r", "p")
	_ = u.Put(User{Username: "manual", Number: "442000000009", HA1: ha, Enabled: true})
	sync := func(list ...User) SyncStatus {
		var st SyncStatus
		for i := range list {
			list[i].Source, list[i].HA1, list[i].Enabled = SourceSync, ha, true
		}
		if err := u.Sync(list, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := sync(User{Username: "442000000001"}, User{Username: "442000000002"}); st.Added != 2 || u.Len() != 3 {
		t.Fatalf("%+v", st)
	}
	if st := sync(User{Username: "442000000001"}, User{Username: "442000000002"}); st.Added+st.Updated+st.Removed != 0 {
		t.Fatalf("an unchanged table changed accounts: %+v", st)
	}
	st := sync(User{Username: "442000000001", Name: "Hall"}, User{Username: "442000000003"})
	if st.Added != 1 || st.Updated != 1 || st.Removed != 1 {
		t.Fatalf("%+v", st)
	}
	if _, ok := u.Get("manual"); !ok {
		t.Fatal("an account made by hand was removed")
	}
	if _, ok := u.ByNumber("442000000002"); ok {
		t.Fatal("a removed account's number still routes")
	}
	// A synced account may not take a number a manual account owns.
	st = sync(User{Username: "442000000001"}, User{Username: "442000000003"}, User{Username: "other", Number: "442000000009"})
	if st.Skipped != 1 {
		t.Fatalf("%+v", st)
	}
	if x, _ := u.ByNumber("442000000009"); x.Username != "manual" {
		t.Fatalf("number taken over: %+v", x)
	}
	// Reloads keep the source.
	u2, _ := OpenUsers(u.path)
	if x, _ := u2.Get("442000000003"); x.Source != SourceSync {
		t.Fatalf("%+v", x)
	}
}

// TestLiveSync reads the test PostgreSQL's voice_subscriber.
func TestLiveSync(t *testing.T) {
	dir := os.Getenv("HYPERION_PG_TEST_DIR")
	if dir == "" {
		t.Skip("no test PostgreSQL (HYPERION_PG_TEST_DIR)")
	}
	cfg := &config.Config{}
	cfg.Accounts = config.Accounts{Enabled: true, Domain: "voice.test", Realm: "lodestar",
		Sync: config.AccountSync{DSN: "postgres://hims_scram@localhost:31432/scscf?sslmode=verify-full&sslrootcert=" + filepath.Join(dir, "ca.crt"),
			PasswordFile: filepath.Join(dir, "scram.pw")}}
	cfg.ApplyDefaults()
	env := core.NewEnv(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, events.NewBus(16), calls.NewTable(16, ""))
	a, err := New(env, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := a.SyncNow(context.Background())
	if !st.OK || st.Rows != 3 || st.Added != 3 {
		t.Fatalf("%+v", st)
	}
	x, ok := a.Users.Get("441632960747")
	if !ok || !x.Enabled || !x.PSTN || x.Name != "Kitchen" || len(x.HA1) != 32 {
		t.Fatalf("%+v", x)
	}
	if y, _ := a.Users.Get("441632960701"); y.HA1 != HA1("441632960701", "lodestar", "plain-in-table") {
		t.Fatalf("password column: %+v", y)
	}
	if st := a.SyncNow(context.Background()); !st.OK || st.Added+st.Updated+st.Removed != 0 {
		t.Fatalf("second sync: %+v", st)
	}
	if a.LastSync() == nil || time.Since(a.LastSync().At) > time.Minute {
		t.Fatal("no status")
	}
}
