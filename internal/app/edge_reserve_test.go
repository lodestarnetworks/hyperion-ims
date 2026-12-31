package app

import (
	"log/slog"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
)

func TestEdgeReserveReload(t *testing.T) {
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.Security.AdminPassword = "test"
	cfg.ApplyDefaults()
	a, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	// No listeners or peers. Only the presence of the function and the
	// switch should change which classes the transaction layer exposes.
	if cfg.Admission.ProtectEdgeSessions {
		t.Fatal("edge reserves enabled by default")
	}
	c := *cfg
	c.Admission.Handlers, c.Admission.Server = 64, 512
	check := func(enabled bool) {
		t.Helper()
		a.applyGuard(&c)
		var out strings.Builder
		a.pressureMetrics(&out)
		for _, label := range []string{
			`{resource="handlers",class="renewal"} 4`,
			`{resource="handlers",class="teardown"} 2`,
			`{resource="server",class="renewal"} 32`,
			`{resource="server",class="teardown"} 16`,
		} {
			if strings.Contains(out.String(), "ims_admission_capacity"+label+"\n") != enabled {
				t.Fatalf("wrong capacity for %s enabled=%t", label, enabled)
			}
		}
		if strings.Contains(out.String(), `resource="client",class="renewal"`) || strings.Contains(out.String(), `resource="client",class="teardown"`) {
			t.Fatal("edge setting changed client budgets")
		}
	}
	c.Admission.ProtectEdgeSessions = true
	check(false)
	a.P = &pcscf.PCSCF{Env: a.Env}
	defer func() { a.P = nil }()
	check(true)
	c.Admission.ProtectEdgeSessions = false
	check(false)
}
