package app

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
)

func TestClusterShadowConfig(t *testing.T) {
	cfg := config.Default()
	if cfg.Cluster.ShadowReplicas != 0 {
		t.Fatal("placement comparison must be opt-in")
	}
	for _, n := range []int{-1, 0, 1, 2, 3, 4} {
		cfg.Cluster.ShadowReplicas = n
		err := cfg.Validate()
		invalid := err != nil && strings.Contains(err.Error(), "cluster.shadow_replicas")
		if invalid != (n < 0 || n > 3) {
			t.Fatalf("replicas=%d: %v", n, err)
		}
	}
}

// The third core must still receive and withdraw the contact even though
// the shadow directory has room for only two copies.
func TestClusterShadowRegistration(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	create := func(name string, replicas int, join *App) *App {
		return clusterNode(t, hss, name, name, "core", 0, join, func(cfg *config.Config) {
			cfg.Listeners[0].Address = "127.0.0.1:0"
			cfg.Listeners[1].Address = "127.0.0.2:0"
			cfg.Cluster.ShadowReplicas = replicas
		})
	}
	a := create("north", 1, nil)
	b, c := create("west", 0, a), create("south", 0, a)
	eventuallyApp(t, "full mesh", func() bool {
		return a.Cluster.Alive("west") && a.Cluster.Alive("south") && b.Cluster.Alive("south")
	})
	const id = "sip:example@ims.example.test"
	record, _ := a.S.Reg.Save(registrar.Registration{IMPU: id, IMPI: "private@example.test", Contacts: []*registrar.Contact{{URI: "sip:phone@192.0.2.1", Expires: time.Now().Add(time.Hour)}}})
	for _, peer := range []*App{b, c} {
		eventuallyApp(t, "replicated binding", func() bool { r, ok := peer.S.Reg.Get(id); return ok && len(r.Contacts) == 1 })
		if peer.Cluster.Status().ShadowPlacement != nil || peer.S.ActsFor(record) {
			t.Fatal("changed recipient configuration or expiry ownership")
		}
	}
	if !a.S.ActsFor(record) {
		t.Fatal("writer lost expiry ownership")
	}
	if _, ok := a.S.Reg.Remove(id); !ok {
		t.Fatal("missing binding at writer")
	}
	eventuallyApp(t, "withdrawal everywhere", func() bool {
		_, onB := b.S.Reg.Get(id)
		_, onC := c.S.Reg.Get(id)
		return !onB && !onC && a.Cluster.Status().ShadowPlacement.Withdrawals == 1
	})
	s := a.Cluster.Status().ShadowPlacement
	if s.Publications != 2 || s.Sites != 3 || s.MeshRecipients != 4 || s.ProjectedRecipients < 2 || s.ProjectedRecipients > 4 || s.Shortfall != 0 {
		t.Fatalf("placement: %+v", s)
	}
	raw, err := json.Marshal(s)
	if err != nil || strings.Contains(string(raw), "example") || strings.Contains(string(raw), "192.0.2.1") {
		t.Fatalf("unexpected placement details: %s (%v)", raw, err)
	}
}
