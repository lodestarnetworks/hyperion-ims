package config

import (
	"strings"
	"testing"
)

// TestIMPUCheckSetting: scscf.impu_check loads, takes only enforce or log,
// enforces when unset, and is left out of a written file when not set (so
// that an earlier version still loads it) (REG-1).
func TestIMPUCheckSetting(t *testing.T) {
	c, err := Parse([]byte("ims:\n  domain: ims.example\nscscf:\n  impu_check: log\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SCSCF.IMPUCheckLogOnly() {
		t.Fatalf("impu_check read as %q", c.SCSCF.IMPUCheck)
	}
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "impu_check") {
		t.Fatalf("valid setting refused: %v", err)
	}
	for v, ok := range map[string]bool{"": true, "enforce": true, "log": true, "warn": false, "LOG": false} {
		c := Default()
		c.IMS.Domain = "ims.example"
		c.SCSCF.IMPUCheck = v
		if err := c.Validate(); (err == nil || !strings.Contains(err.Error(), "impu_check")) != ok {
			t.Errorf("impu_check %q: %v", v, err)
		}
		if c.SCSCF.IMPUCheckLogOnly() != (v == "log") {
			t.Errorf("impu_check %q is log-only: %v", v, c.SCSCF.IMPUCheckLogOnly())
		}
	}
	d := Default()
	d.ApplyDefaults()
	out, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "impu_check") {
		t.Fatalf("unset setting written out:\n%s", out)
	}
}
