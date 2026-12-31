package api

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestRestoreReviewGuard(t *testing.T) {
	s, ts, path := testServer(t)
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatal(code)
	}
	live := s.App.Env.Cfg()
	cfg := live.Clone()
	cfg.Timers.Linger = config.D(35 * time.Second)
	old, err := s.App.Versions.Save(cfg, "operator", "review")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := fmt.Sprintf("/api/v1/config/versions/%d", old.ID)
	initial, _ := os.ReadFile(path)
	review := func() string {
		code, body := admin.do("GET", endpoint, nil)
		p, ok := body["preview"].(map[string]any)
		if code != 200 || !ok || p["allowed"] != true || !strings.Contains(fmt.Sprint(p["changes"]), "timers") || strings.Contains(fmt.Sprint(body), adminPassword) {
			t.Fatalf("missing safe preview: %d allowed=%v", code, p["allowed"])
		}
		token, _ := p["expected"].(string)
		if len(token) != 64 {
			t.Fatal("no version guard")
		}
		return token
	}
	token := review()
	if _, err := s.App.Versions.Save(live, "other", "intervening review"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"", token, token + "&expected=" + token} {
		if code, _ := admin.do("POST", endpoint+"/restore?expected="+q, nil); code != 409 {
			t.Fatal(code)
		}
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, initial) || s.App.Env.Cfg() != live {
		t.Fatal("review or stale rollback modified service")
	}
	updated := review()
	if updated == token {
		t.Fatal("guard did not advance")
	}
	if code, _ := admin.do("POST", endpoint+"/restore?expected="+updated, nil); code != 200 {
		t.Fatalf("restore %d", code)
	}
	if s.App.Env.Cfg().Timers.Linger != cfg.Timers.Linger {
		t.Fatal("settings missing")
	}
	if code, _ := admin.do("POST", endpoint+"/restore?expected="+updated, nil); code != 409 {
		t.Fatal("double restore")
	}
}
