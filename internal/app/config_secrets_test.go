package app

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func secretsLive() *config.Config {
	c := config.Default()
	c.Accounts.Sync.DSN, c.Accounts.Sync.Password = "host=db.example user=ims dbname=ims sslmode=verify-full", "db-password"
	c.TAS.Fax.Email.SMTP, c.TAS.Fax.Email.Username, c.TAS.Fax.Email.Password = "smtp.example:587", "fax", "smtp-password"
	c.Routing.Hook.URL, c.Routing.Hook.Secret = "https://hook.example/route", "hook-secret"
	c.TURN.Realm, c.TURN.Secret = "ims.test", "turn-secret"
	c.TURN.Users = []config.TURNUser{{Username: "a", Password: "pa"}, {Username: "b", Password: "pb"}}
	c.Routing.Trunks = []config.Trunk{{ID: "one", Address: "198.51.100.1", Transport: "udp", Username: "u1", Password: "p1"},
		{ID: "two", Address: "198.51.100.2", Transport: "tcp", Username: "u2", Password: "p2"}}
	return c
}

// TestRestoreSecrets: a configuration edited from the masked copy gets
// every credential back while it is for the same thing, keeps the ones
// typed in, and is refused when a masked one would follow a change of
// server or user.
func TestRestoreSecrets(t *testing.T) {
	live := secretsLive()
	edited := RedactedVersion(live)
	for _, f := range versionSecrets(edited) {
		if *f.value != SecretMask {
			t.Fatalf("RedactedVersion left %v unmasked", f.owner)
		}
	}
	// Lists reordered, one credential typed in anew.
	edited.TURN.Users[0], edited.TURN.Users[1] = edited.TURN.Users[1], edited.TURN.Users[0]
	edited.Routing.Trunks[0], edited.Routing.Trunks[1] = edited.Routing.Trunks[1], edited.Routing.Trunks[0]
	edited.Routing.Hook.Secret = "new-hook-secret"
	if err := RestoreSecrets(edited, live); err != nil {
		t.Fatal(err)
	}
	if edited.Accounts.Sync.Password != "db-password" || edited.TAS.Fax.Email.Password != "smtp-password" || edited.TURN.Secret != "turn-secret" ||
		edited.Routing.Hook.Secret != "new-hook-secret" || edited.TURN.Users[0].Password != "pb" || edited.TURN.Users[1].Password != "pa" ||
		edited.Routing.Trunks[0].Password != "p2" || edited.Routing.Trunks[1].Password != "p1" {
		t.Fatalf("restored: %+v %+v %+v %+v", edited.Accounts.Sync, edited.TAS.Fax.Email, edited.TURN, edited.Routing.Trunks)
	}
	for _, c := range []struct {
		field  string
		change func(c *config.Config)
	}{
		{"accounts.sync.password", func(c *config.Config) { c.Accounts.Sync.DSN = "host=evil.example user=ims dbname=ims" }},
		{"tas.fax.email.password", func(c *config.Config) { c.TAS.Fax.Email.SMTP = "evil.example:25" }},
		{"routing.hook.secret", func(c *config.Config) { c.Routing.Hook.URL = "https://evil.example/" }},
		{"turn.secret", func(c *config.Config) { c.TURN.Realm = "evil.example" }},
		{"turn.users[c].password", func(c *config.Config) { c.TURN.Users[0].Username = "c" }},
		{"routing.trunks[one].password", func(c *config.Config) { c.Routing.Trunks[0].Address = "evil.example" }},
		{"routing.trunks[one].password", func(c *config.Config) { c.Routing.Trunks[0].Username = "someone-else" }},
		{"routing.trunks[three].password", func(c *config.Config) {
			c.Routing.Trunks = append(c.Routing.Trunks, config.Trunk{ID: "three", Address: "198.51.100.1", Transport: "udp", Username: "u1", Password: SecretMask})
		}},
	} {
		edited := RedactedVersion(live)
		c.change(edited)
		err := RestoreSecrets(edited, live)
		if err == nil || !strings.Contains(err.Error(), c.field) {
			t.Errorf("%s: %v", c.field, err)
		}
		if _, ok := err.(config.Problems); !ok {
			t.Errorf("%s: not reported as a configuration problem: %T", c.field, err)
		}
	}
	// What was not masked is not touched.
	plain := RedactedVersion(live)
	plain.Routing.Trunks[0].Address, plain.Routing.Trunks[0].Password = "203.0.113.9", "typed"
	if err := RestoreSecrets(plain, live); err != nil || plain.Routing.Trunks[0].Password != "typed" {
		t.Fatalf("typed password: %v %q", err, plain.Routing.Trunks[0].Password)
	}
}
