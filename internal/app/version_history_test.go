package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestVersionHistorySecrets(t *testing.T) {
	c := config.Default()
	c.Security.AdminPassword = "private-admin"
	c.Security.PasswordHash = "private-hash"
	c.Security.APIKeys = []config.APIKey{{Hash: "private-api"}}
	c.Accounts.Sync.Password = "private-sync"
	c.TAS.Fax.Email.Password = "private-mail"
	c.TURN.Secret = "private-turn"
	c.TURN.Users = []config.TURNUser{{Username: "u", Password: "private-relay"}}
	c.Routing.Hook.Secret = "private-hook"
	c.Routing.Trunks = []config.Trunk{{ID: "a", Address: "a.example", Password: "private-trunk"}}
	c.ApplyDefaults()
	dir := t.TempDir()
	v := NewVersions(dir)
	info, err := v.Save(c, "SIGHUP", "")
	if err != nil {
		t.Fatal(err)
	}
	saved, raw, err := NewVersions(dir).Load(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if info.Hash != hex.EncodeToString(sum[:8]) || info.Size != len(raw) || bytes.Contains(raw, []byte("private-")) {
		t.Fatal("version must hash only the stored redacted content")
	}
	if c.Routing.Trunks[0].Password != "private-trunk" || c.Security.APIKeys[0].Hash != "private-api" {
		t.Fatal("redaction changed the active configuration")
	}
	c.Routing.Trunks[0].Password = "rotated"
	again, err := v.Save(c, "SIGHUP", "")
	if err != nil || again.ID != info.ID {
		t.Fatal("unchanged redacted configuration must be deduplicated")
	}
	for _, edit := range []func(*config.Config){
		func(old *config.Config) { old.Routing.Trunks[0].Address = "other.example" },
		func(old *config.Config) { old.Routing.Trunks[0].Password = "" },
		func(old *config.Config) { old.TURN.Users[0].Username = "other" },
		func(old *config.Config) { old.Accounts.Sync.DSN = "other" },
		func(old *config.Config) { old.TAS.Fax.Email.SMTP = "other" },
		func(old *config.Config) { old.Routing.Hook.URL = "other" },
	} {
		old := saved.Clone()
		edit(old)
		if err := PrepareRestore(old, c); err == nil {
			t.Fatal("credential owner mismatch must require review")
		}
	}
	for _, old := range []*config.Config{saved, saved.Clone()} {
		if old != saved {
			old.Routing.Trunks[0].Password = "historical-password"
		}
		if err := PrepareRestore(old, c); err != nil {
			t.Fatal(err)
		}
		b, _ := old.Marshal()
		want, _ := c.Marshal()
		if !bytes.Equal(b, want) {
			t.Fatal("restore must preserve all live secrets, including on old snapshots")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "000001.yaml"), bytes.Replace(raw, []byte("a.example"), []byte("b.example"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Load(info.ID); err == nil {
		t.Fatal("accepted a same-size edited version")
	}
}

func TestVersionHistoryIndexFailure(t *testing.T) {
	dir := t.TempDir()
	v := NewVersions(dir)
	if err := os.Mkdir(filepath.Join(dir, "index.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Save(config.Default(), "SIGHUP", ""); err == nil || len(v.List()) != 0 {
		t.Fatal("history exposed a version whose index could not be committed")
	}
}

func TestVersionHistoryIPsec(t *testing.T) {
	c := config.Default()
	c.PCSCF.IPsec.Enabled = true
	saved := c.Clone()
	saved.PCSCF.IPsec.Enabled = false
	if err := PrepareRestore(saved, c); err == nil {
		t.Fatal("accepted IPsec disable")
	}
}

func TestVersionHistoryCredentialFiles(t *testing.T) {
	c := config.Default()
	c.Accounts.Sync.PasswordFile = "/private/db"
	c.TURN.SecretFile = "/private/relay"
	c.TAS.Fax.Email.PasswordFile = "/private/fax"
	saved := RedactedVersion(c)
	if saved.Accounts.Sync.Password != "" || saved.TURN.Secret != "" || saved.TAS.Fax.Email.Password != "" {
		t.Fatal("absent inline credentials must stay empty")
	}
	if err := PrepareRestore(saved, c); err != nil {
		t.Fatal(err)
	}
	saved.Accounts.Sync.DSN = "other"
	if err := PrepareRestore(saved, c); err == nil {
		t.Fatal("restore moved a credential file to another endpoint")
	}
}

func TestVersionHistoryUnreadableIndex(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.json"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewVersions(dir).Save(config.Default(), "SIGHUP", ""); err == nil {
		t.Fatal("bad index silently replaced")
	}
}
