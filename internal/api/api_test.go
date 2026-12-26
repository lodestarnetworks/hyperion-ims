package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

const adminPassword = "console-test-password"

// testServer runs a node with SIP accounts and its API.
func testServer(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	return testServerWith(t, nil)
}

// testServerWith is testServer with changes to its configuration.
func testServerWith(t *testing.T, tweak func(*config.Config)) (*Server, *httptest.Server, string) {
	t.Helper()
	cfg := config.Default()
	old := cfg.IMS.Domain
	cfg.IMS.Domain = "ims.test"
	cfg.RederiveDomain(old)
	cfg.Listeners = []config.Listener{{Name: "s", Proto: "udp", Address: "127.0.0.1:35962"}, {Name: "acc", Proto: "udp", Address: "127.0.0.1:35963"}}
	cfg.PCSCF.Enabled, cfg.ICSCF.Enabled = false, false
	cfg.SCSCF.Listeners = []string{"s"}
	cfg.SCSCF.Name = "sip:127.0.0.1:35962"
	cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: "voice.test", Realm: "lodestar"}
	dir := t.TempDir()
	cfg.Data.Dir = dir
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Security.AdminPassword = adminPassword
	if tweak != nil {
		tweak(cfg)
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
	return s, ts, path
}

type client struct {
	t      *testing.T
	base   string
	cookie string
	bearer string
}

func (c *client) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
		req.Header.Set("X-Hyperion-CSRF", "1")
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	if sc := resp.Header.Get("Set-Cookie"); sc != "" {
		c.cookie = strings.SplitN(sc, ";", 2)[0]
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestAPIKeysAndAccountCreation: an administrator makes a key for the
// provisioning system, which creates a Home Voice account with a
// generated password and nothing else.
func TestAPIKeysAndAccountCreation(t *testing.T) {
	s, ts, path := testServer(t)
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, out := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "provisioning", "scopes": []string{"accounts"}})
	key, _ := out["key"].(string)
	if code != 200 || !strings.HasPrefix(key, "hims_") {
		t.Fatalf("create key: %d %v", code, out)
	}
	file, _ := os.ReadFile(path)
	if !strings.Contains(string(file), hashKey(key)) || strings.Contains(string(file), key) {
		t.Fatal("the configuration file must hold the key's hash, never the key")
	}
	prov := &client{t: t, base: ts.URL, bearer: key}
	code, out = prov.do("POST", "/api/v1/accounts", map[string]any{"number": "01632960799", "name": "Kitchen", "pstn": true})
	if code != 201 {
		t.Fatalf("create account: %d %v", code, out)
	}
	pw, _ := out["password"].(string)
	acct, _ := out["account"].(map[string]any)
	settings, _ := out["settings"].(map[string]any)
	if len(pw) != 20 || acct["number"] != "+441632960799" || acct["username"] != "441632960799" || settings["domain"] != "voice.test" {
		t.Fatalf("account answer: %v", out)
	}
	if servers, _ := settings["servers"].([]any); len(servers) != 1 {
		t.Fatalf("settings: %v", settings)
	}
	u, ok := s.App.A.Users.Get("441632960799")
	if !ok || u.HA1 != accounts.HA1("441632960799", "lodestar", pw) || !u.PSTN || !u.Enabled {
		t.Fatalf("stored account: %+v", u)
	}
	if code, _ := prov.do("POST", "/api/v1/accounts", map[string]any{"number": "+441632960799"}); code != 409 {
		t.Fatalf("duplicate account: %d", code)
	}
	if code, _ := prov.do("GET", "/api/v1/accounts", nil); code != 200 {
		t.Fatalf("list accounts with the key: %d", code)
	}
	// The key does what its scope allows, nothing more.
	for _, c := range []struct{ method, path string }{{"GET", "/api/v1/config"}, {"POST", "/api/v1/apikeys"}, {"PUT", "/api/v1/tas/subscribers/x"}} {
		if code, _ := prov.do(c.method, c.path, map[string]any{}); code != 403 {
			t.Fatalf("%s %s with an accounts key: %d", c.method, c.path, code)
		}
	}
	if code, _ := (&client{t: t, base: ts.URL, bearer: "hims_wrong"}).do("GET", "/api/v1/accounts", nil); code != 401 {
		t.Fatalf("wrong key: %d", code)
	}
	if code, _ := admin.do("DELETE", "/api/v1/apikeys/provisioning", nil); code != 200 {
		t.Fatalf("delete key: %d", code)
	}
	if code, _ := prov.do("GET", "/api/v1/accounts", nil); code != 401 {
		t.Fatalf("deleted key still works: %d", code)
	}
}

// TestSignInLockout: ten failures lock an address out, even with the
// right password afterwards.
func TestSignInLockout(t *testing.T) {
	_, ts, _ := testServer(t)
	c := &client{t: t, base: ts.URL}
	for i := 0; i < 10; i++ {
		if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "guess"}); code != 401 {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 429 {
		t.Fatalf("after ten failures: %d", code)
	}
}
