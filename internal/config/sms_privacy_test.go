package config

import (
	"strings"
	"testing"
)

func TestSMSPrivacyEnvironment(t *testing.T) {
	c := Default()
	for _, value := range []string{"", "0", "1", "invalid"} {
		t.Setenv("HYPERION_REQUIRE_SMS_PRIVACY", value)
		c.Trace.SMSBodies = true
		err := c.Validate()
		rejected := err != nil && strings.Contains(err.Error(), "process SMS privacy policy")
		if rejected != (value != "" && value != "0") {
			t.Fatalf("unexpected privacy validation for %q", value)
		}
	}
	c.Trace.SMSBodies = false
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "process SMS privacy policy") {
		t.Fatal(err)
	}
}
