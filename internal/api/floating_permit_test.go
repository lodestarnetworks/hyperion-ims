package api

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestFloatingPermitRestore(t *testing.T) {
	s, _, _ := testServer(t)
	live := s.App.Env.Cfg()
	next := live.Clone()
	next.Node.Name, next.Node.Site = "node-a", "a"
	next.Cluster.Enabled = true
	next.Cluster.Listen = "192.0.2.1:7946"
	next.Cluster.Floating = []config.FloatingAddress{{Address: "192.0.2.40/24", Interface: "eth0", Priority: 200}}
	next.Cluster.FloatingPermit = "/run/ims/permit"
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	if preview := s.previewRestore(1, next, live); preview.Allowed || preview.Expected != "" || !strings.Contains(preview.Reason, "restart") {
		t.Fatalf("unsafe restore preview: %+v", preview)
	}
	if _, err := s.App.Apply(next); err == nil || !strings.Contains(err.Error(), "floating_permit") || live != s.App.Env.Cfg() {
		t.Fatalf("unexpected live change: %v", err)
	}
}
