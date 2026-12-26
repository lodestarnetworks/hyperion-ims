package api

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestReloadHistoryAndRestore(t *testing.T) {
	s, ts, path := testServer(t)
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login %d", code)
	}
	base := s.App.Env.Cfg().Clone()
	base.PCSCF.Unprotected = "allow"
	base.Timers.Linger = config.D(5 * time.Second)
	weak, err := s.App.Versions.Save(base, "operator", "previous")
	if err != nil {
		t.Fatal(err)
	}
	write := func(c *config.Config) []byte {
		t.Helper()
		raw, err := c.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	base.PCSCF.Unprotected = "reject"
	base.Timers.Linger = config.D(32 * time.Second)
	base.Security.AdminPassword = "not-active"
	original := write(base)
	for range 2 {
		if _, err := s.ReloadConfig(); err != nil {
			t.Fatal(err)
		}
	}
	if d, err := os.ReadFile(path); err != nil || !bytes.Equal(d, original) {
		t.Fatal("reload changed the source file")
	}
	list := s.App.Versions.List()
	if len(list) != 2 || list[0].User != "SIGHUP" {
		t.Fatal("missing reload or duplicate versions")
	}
	history, raw, err := s.App.Versions.Load(list[0].ID)
	if err != nil || history.PCSCF.Unprotected != "reject" || history.Timers.Linger.Duration != 32*time.Second || bytes.Contains(raw, []byte(adminPassword)) {
		t.Fatal("incorrect reload history")
	}
	restore := func(id int) (int, map[string]any) {
		return admin.do("POST", fmt.Sprintf("/api/v1/config/versions/%d/restore", id), nil)
	}
	if code, response := restore(weak.ID); code != 409 || !strings.Contains(fmt.Sprint(response["error"]), "pcscf.unprotected") {
		t.Fatalf("downgrade not refused clearly, status %d", code)
	}
	if d, err := os.ReadFile(path); err != nil || !bytes.Equal(d, original) || len(s.App.Versions.List()) != 2 || s.App.Env.Cfg().PCSCF.Unprotected != "reject" {
		t.Fatal("rejected restore made changes")
	}
	base.PCSCF.Unprotected = "invalid"
	write(base)
	if _, err := s.ReloadConfig(); err == nil || len(s.App.Versions.List()) != 2 || s.App.Env.Cfg().PCSCF.Unprotected != "reject" {
		t.Fatal("invalid reload changed history or service")
	}
	base.PCSCF.Unprotected = "reject"
	base.Timers.Linger = config.D(34 * time.Second)
	write(base)
	if _, err := s.ReloadConfig(); err != nil {
		t.Fatal(err)
	}
	active := s.App.Env.Cfg().Security
	if code, _ := restore(list[0].ID); code != 200 {
		t.Fatalf("compatible restore failed %d", code)
	}
	// The running configuration holds the console password as its hash
	// only, and the restore keeps it.
	if c := s.App.Env.Cfg(); c.Timers.Linger.Duration != 32*time.Second || c.Security.AdminPassword != "" || c.Security.PasswordHash == "" ||
		c.Security.PasswordHash != active.PasswordHash {
		t.Fatal("compatible restore did not retain active credentials")
	}
	if code, _ := (&client{t: t, base: ts.URL}).do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("sign-in after the restore: %d", code)
	}
}
