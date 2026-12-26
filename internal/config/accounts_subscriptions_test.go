package config

import (
	"strings"
	"testing"
)

// TestAccountSubscriptionLimits (R9-ACC-SUBS): the bounds of the SIP
// accounts' subscription table load and are checked; a configuration
// without them keeps today's (16384 in all, 64 per account and leg) and is
// written back without them.
func TestAccountSubscriptionLimits(t *testing.T) {
	const base = "ims:\n  domain: ims.example.org\nscscf:\n  enabled: true\naccounts:\n  enabled: true\n  domain: voice.example.org\n"
	parse := func(t *testing.T, extra string) (*Config, string) {
		t.Helper()
		c, err := Parse([]byte(base + extra))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err != nil {
			return c, err.Error()
		}
		return c, ""
	}
	c, problems := parse(t, "")
	if strings.Contains(problems, "accounts.subscriptions") {
		t.Errorf("a configuration without the bounds refused: %s", problems)
	}
	if total, per := c.Accounts.Subscriptions.Limits(); total != 16384 || per != 64 {
		t.Errorf("default bounds %d, %d; want 16384, 64", total, per)
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "subscriptions:") || strings.Contains(string(out), "per_account:") {
		t.Errorf("the bounds written back for a configuration without them:\n%s", out)
	}
	c, problems = parse(t, "  subscriptions:\n    max: 2000\n    per_account: 8\n")
	if strings.Contains(problems, "accounts.subscriptions") {
		t.Errorf("good bounds refused: %s", problems)
	}
	if total, per := c.Accounts.Subscriptions.Limits(); total != 2000 || per != 8 {
		t.Errorf("bounds %d, %d; want 2000, 8", total, per)
	}
	if out, err := c.Marshal(); err != nil || !strings.Contains(string(out), "per_account: 8") {
		t.Errorf("bounds set not written back: %v\n%s", err, out)
	}
	for _, bad := range []string{"    max: -1\n", "    per_account: -64\n"} {
		if _, problems := parse(t, "  subscriptions:\n"+bad); !strings.Contains(problems, "accounts.subscriptions") {
			t.Errorf("%q not refused: %s", bad, problems)
		}
	}
	if _, err := Parse([]byte(base + "  subscriptions:\n    per_acount: 8\n")); err == nil {
		t.Error("a misspelt bound was taken")
	}
}
