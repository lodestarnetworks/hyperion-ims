package config

import (
	"strings"
	"testing"
)

// TestTASLimitSettings (UT-1, LIVE-10): the Ut trusted proxies and the
// script places load and are checked, and a configuration without them
// keeps loading and is written back without them.
func TestTASLimitSettings(t *testing.T) {
	const base = "ims:\n  domain: ims.example.org\ntas:\n  enabled: true\n"
	problems := func(t *testing.T, extra string) string {
		t.Helper()
		c, err := Parse([]byte(base + extra))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err != nil {
			return err.Error()
		}
		return ""
	}
	c, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"trusted_proxies", "reserve", "max_running"} {
		if strings.Contains(string(out), key+":") {
			t.Errorf("%s written back for a configuration without it", key)
		}
	}
	if p := problems(t, "  ut:\n    trusted_proxies: [127.0.0.1, \"::1\", 192.0.2.0/24, \"2001:db8::/32\"]\n"); strings.Contains(p, "trusted_proxies") {
		t.Errorf("good trusted proxies refused: %s", p)
	}
	for _, bad := range []string{"[proxy.example.org]", "[0.0.0.0/0]", "[\"::/0\"]", "[192.0.2.0/33]"} {
		if p := problems(t, "  ut:\n    trusted_proxies: "+bad+"\n"); !strings.Contains(p, "tas.ut.trusted_proxies") {
			t.Errorf("trusted_proxies %s not refused: %s", bad, p)
		}
	}
	script := "  numbers:\n    - { number: \"2027\", app: script, command: [/bin/true], max_running: %s }\n"
	if p := problems(t, strings.Replace(script, "%s", "10", 1)+"  scripts:\n    reserve: 4\n"); strings.Contains(p, "max_running") || strings.Contains(p, "reserve") {
		t.Errorf("good script limits refused: %s", p)
	}
	for _, bad := range []string{
		strings.Replace(script, "%s", "-1", 1),
		"  numbers:\n    - { number: \"1471\", app: last-caller, max_running: 2 }\n",
		"  scripts:\n    reserve: -2\n",
		"  scripts:\n    reserve: 64\n",
		"  scripts:\n    max_running: 4\n    reserve: 4\n",
	} {
		if p := problems(t, bad); !strings.Contains(p, "max_running") && !strings.Contains(p, "reserve") {
			t.Errorf("%q not refused: %s", bad, p)
		}
	}
	if p := problems(t, "  scripts:\n    reserve: -1\n"); strings.Contains(p, "reserve") {
		t.Errorf("reserve -1 refused: %s", p)
	}
}
