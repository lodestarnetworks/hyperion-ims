package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func clusterServer(t *testing.T, name, site string, port int, join *Server) (*Server, *httptest.Server) {
	t.Helper()
	cfg := config.Default()
	old := cfg.IMS.Domain
	cfg.IMS.Domain = "ims.test"
	cfg.RederiveDomain(old)
	cfg.Node.Name, cfg.Node.Site = name, site
	cfg.Listeners = []config.Listener{{Name: "s", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port)},
		{Name: "acc", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port+1)}}
	cfg.PCSCF.Enabled, cfg.ICSCF.Enabled = false, false
	cfg.SCSCF.Listeners = []string{"s"}
	cfg.SCSCF.Name = "sip:scscf.ims.test:5060"
	cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: "voice.test", Realm: "lodestar"}
	dir := t.TempDir()
	cfg.Data.Dir = dir
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Security.AdminPassword = adminPassword
	cfg.Cluster = config.Cluster{Enabled: true, Listen: "127.0.0.1:0", Share: []string{"routing", "security.api_keys"},
		Pools: config.ClusterPools{SCSCF: "scscf.ims.test"}, Heartbeat: config.D(100 * time.Millisecond), DeadAfter: config.D(800 * time.Millisecond)}
	cdir := filepath.Join(dir, "cluster")
	if join == nil {
		if err := cluster.Init(cdir, "test", name); err != nil {
			t.Fatal(err)
		}
	} else {
		cl := join.App.Cluster
		tok, err := cluster.NewToken(cl.Dir(), cl.Addr(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.Join(cdir, name, tok, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		cfg.Cluster.Peers = []string{cl.Addr()}
	}
	cfg.ApplyDefaults()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); cancel() })
	path := filepath.Join(dir, "hyperion-ims.yaml")
	s := New(a, path, log)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestClusterConsole: one console sees every node, makes join tokens, runs
// requests on another node, and shares routing changes and API keys.
func TestClusterConsole(t *testing.T) {
	sa, tsa := clusterServer(t, "hull-1", "hull", 35970, nil)
	sb, _ := clusterServer(t, "cork-1", "cork", 35980, sa)
	waitFor(t, "the nodes linked", func() bool { return sa.App.Cluster.Alive("cork-1") && sb.App.Cluster.Alive("hull-1") })
	admin := &client{t: t, base: tsa.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, out := admin.do("GET", "/api/v1/cluster", nil)
	st, _ := out["status"].(map[string]any)
	if code != 200 || out["enabled"] != true || st["node"] != "hull-1" || len(st["members"].([]any)) != 2 {
		t.Fatalf("cluster status: %d %v", code, out)
	}
	code, out = admin.do("POST", "/api/v1/cluster/tokens", map[string]any{"hours": 2})
	if tok, _ := out["token"].(string); code != 200 || !strings.HasPrefix(tok, "HIMS1.") {
		t.Fatalf("token: %d %v", code, out)
	}
	// The same console, another node.
	code, out = admin.do("GET", "/api/v1/cluster?node=cork-1", nil)
	st, _ = out["status"].(map[string]any)
	if code != 200 || st["node"] != "cork-1" {
		t.Fatalf("status from cork-1: %d %v", code, out)
	}
	req, _ := http.NewRequest("POST", tsa.URL+"/api/v1/accounts", strings.NewReader(`{"number":"01632960701","name":"Hall"}`))
	req.Header.Set("Cookie", admin.cookie)
	req.Header.Set("X-Hyperion-CSRF", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hdrNode, "cork-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 || resp.Header.Get("X-Hyperion-Served-By") != "cork-1" {
		t.Fatalf("account made on cork-1 through hull-1's console: %d %v", resp.StatusCode, resp.Header)
	}
	if _, ok := sb.App.A.Users.Get("441632960701"); !ok {
		t.Fatal("the account is not on cork-1")
	}
	waitFor(t, "the account back at hull-1", func() bool { _, ok := sa.App.A.Users.Get("441632960701"); return ok })
	if code, _ := admin.do("GET", "/api/v1/cluster?node=nowhere", nil); code != 502 {
		t.Fatalf("unknown node: %d", code)
	}
	// A routing rule added at hull-1 is applied at cork-1.
	code, out = admin.do("GET", "/api/v1/config", nil)
	if code != 200 {
		t.Fatalf("get config: %d", code)
	}
	cfgMap, _ := out["config"].(map[string]any)
	if cfgMap == nil {
		cfgMap = out
	}
	routing, _ := cfgMap["routing"].(map[string]any)
	routing["rules"] = []any{map[string]any{"id": "premium", "name": "Premium", "enabled": true, "priority": 10,
		"match": map[string]any{"prefix": "09"}, "action": "reject", "code": 403}}
	if code, out := admin.do("PUT", "/api/v1/config", map[string]any{"config": cfgMap, "comment": "premium barred"}); code != 200 {
		t.Fatalf("put config: %d %v", code, out)
	}
	waitFor(t, "the rule at cork-1", func() bool {
		rs := sb.App.Env.Cfg().Routing.Rules
		return len(rs) == 1 && rs[0].ID == "premium"
	})
	waitFor(t, "the shared change in cork-1's history", func() bool {
		for _, v := range sb.App.Versions.List() {
			if strings.HasPrefix(v.User, "cluster:hull-1") {
				return true
			}
		}
		return false
	})
	// An API key made at hull-1 works at cork-1.
	code, out = admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "provisioning", "scopes": []string{"accounts"}})
	key, _ := out["key"].(string)
	if code != 200 || key == "" {
		t.Fatalf("api key: %d %v", code, out)
	}
	waitFor(t, "the key at cork-1", func() bool { _, ok := sb.apiKey(key); return ok })
}
