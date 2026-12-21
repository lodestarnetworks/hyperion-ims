package accounts

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"testing"
	"time"
)

func TestFixedOffnetDirectoryPolicy(t *testing.T) {
	a := loadBindings(t, nil)
	const n = "441632960100"
	user := User{Username: n, Number: n, Enabled: true, PSTN: true, Rated: true, Source: SourceSync, HA1: HA1(n, "lab", "fixture")}
	sync := func(rows ...User) {
		t.Helper()
		var status SyncStatus
		if err := a.Users.Sync(rows, &status); err != nil || status.Skipped != 0 {
			t.Fatal("directory setup", err)
		}
	}
	check := func(want, charge bool) {
		t.Helper()
		if allowed, rated := a.OffnetPolicy(n); allowed != want || rated != charge || a.PSTN(n) != want {
			t.Fatalf("got %t,%t want %t,%t", allowed, rated, want, charge)
		}
	}
	sync(user)
	check(true, true)
	c := *a.Cfg()
	c.Accounts.Sync.MaxAge = config.D(time.Minute)
	a.SetConfig(&c)
	check(false, false)
	for _, last := range []SyncStatus{
		{At: time.Now()},
		{At: time.Now().Add(-2 * time.Minute), OK: true},
		{At: time.Now(), OK: true, Skipped: 1},
		{At: time.Now().Add(time.Minute), OK: true},
	} {
		a.syncStatus.Store(&last)
		check(false, false)
		if !a.Has(n) {
			t.Fatal("temporary outside-call restriction changed identity")
		}
	}
	a.syncStatus.Store(&SyncStatus{At: time.Now(), OK: true})
	check(true, true)
	user.Rated = false
	sync(user)
	check(true, false)
	user.PSTN = false
	sync(user)
	check(false, false)
	user.PSTN, user.Enabled = true, false
	sync(user)
	check(false, false)
	sync()
	check(false, false)
}
