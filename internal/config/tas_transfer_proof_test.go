package config

import (
	"strings"
	"testing"
)

// TestTASTransferProofSetting (R11-PROOF-MOBILE): tas.transfer_proof is
// all, its default (also when empty), or accounts, the opt-out for a
// cluster whose other P-CSCFs give no proof yet; anything else is
// refused. A configuration without it keeps loading, means all, and is
// written back without it; one that sets it keeps it.
func TestTASTransferProofSetting(t *testing.T) {
	const base = "ims:\n  domain: ims.example.org\ntas:\n  enabled: true\n"
	load := func(t *testing.T, extra string) (*Config, string) {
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
	c, p := load(t, "")
	if strings.Contains(p, "transfer_proof") {
		t.Fatalf("a configuration without tas.transfer_proof refused: %s", p)
	}
	if c.TAS.TransferProof != "" {
		t.Fatalf("tas.transfer_proof defaulted to %q, want empty (all)", c.TAS.TransferProof)
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "transfer_proof") {
		t.Errorf("tas.transfer_proof written back for a configuration without it:\n%s", out)
	}
	for _, v := range []string{TransferProofAll, TransferProofAccounts} {
		c, p := load(t, "  transfer_proof: "+v+"\n")
		if strings.Contains(p, "transfer_proof") {
			t.Errorf("tas.transfer_proof %s refused: %s", v, p)
		}
		if c.TAS.TransferProof != v {
			t.Errorf("tas.transfer_proof %s loaded as %q", v, c.TAS.TransferProof)
		}
		out, err := c.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), "transfer_proof: "+v) {
			t.Errorf("tas.transfer_proof %s not written back:\n%s", v, out)
		}
	}
	for _, bad := range []string{"none", "subscribers", "Accounts", "off"} {
		if _, p := load(t, "  transfer_proof: "+bad+"\n"); !strings.Contains(p, "tas.transfer_proof") {
			t.Errorf("tas.transfer_proof %s not refused: %s", bad, p)
		}
	}
}
