package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAdmissionRetryAfterSettings(t *testing.T) {
	c, err := Parse([]byte("ims:\n  domain: ims.example\nadmission:\n  retry_after_max_seconds: 300\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n := c.Admission.RetryAfterMaxSeconds; n != 300 {
		t.Fatalf("retry_after_max_seconds: %d", n)
	}
	for _, n := range []int{-1, 0, 1, 300, 301} {
		c.Admission.RetryAfterMaxSeconds = n
		err := c.Validate()
		if refused := err != nil && strings.Contains(err.Error(), "admission.retry_after_max_seconds"); refused != (n < 0 || n > 300) {
			t.Errorf("window %d: %v", n, err)
		}
	}
}

// TestSenderLimitSettings: sip_guard.ipv6_prefix and the per-sender
// admission shares load, are checked whether or not the guard is on, and
// are left out of a written file when not set (so that an earlier version
// still loads it).
func TestSenderLimitSettings(t *testing.T) {
	c, err := Parse([]byte("ims:\n  domain: ims.example\nsip_guard:\n  enabled: false\n  ipv6_prefix: 56\n" +
		"admission:\n  per_source_handlers: -1\n  per_source_server_transactions: 4096\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.SIPGuard.IPv6Prefix != 56 || c.Admission.PerSourceHandlers != -1 || c.Admission.PerSourceServer != 4096 {
		t.Fatalf("settings read as %+v %+v", c.SIPGuard, c.Admission)
	}
	if err := c.Validate(); err != nil && (strings.Contains(err.Error(), "ipv6_prefix") || strings.Contains(err.Error(), "per_source")) {
		t.Fatalf("valid settings refused: %v", err)
	}
	for _, bad := range []func(c *Config){
		func(c *Config) { c.SIPGuard.IPv6Prefix = 32 },
		func(c *Config) { c.SIPGuard.IPv6Prefix = 129 },
		func(c *Config) { c.Admission.PerSourceHandlers = -2 },
		func(c *Config) { c.Admission.PerSourceServer = 100000001 },
	} {
		c := Default()
		c.IMS.Domain = "ims.example"
		bad(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ipv6_prefix") && !strings.Contains(err.Error(), "per_source") {
			t.Errorf("%+v %+v not refused: %v", c.SIPGuard, c.Admission, err)
		}
	}
	d := Default()
	d.ApplyDefaults()
	out, err := yaml.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(out); strings.Contains(s, "ipv6_prefix") || strings.Contains(s, "per_source") || strings.Contains(s, "retry_after_max_seconds") {
		t.Fatalf("unset settings written out:\n%s", s)
	}
}
