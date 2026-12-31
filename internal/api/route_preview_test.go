package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

const previewPath = "/api/v1/routing/preview"

func previewAdmin(t *testing.T, base string) *client {
	t.Helper()
	c := &client{t: t, base: base}
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("admin login %d", code)
	}
	return c
}

func TestRoutePreviewOffline(t *testing.T) {
	var hooks atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hooks.Add(1); w.WriteHeader(503) }))
	defer hook.Close()
	base := config.Rule{ID: "base", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"first"}, Headers: []config.HeaderOp{{Op: "set", Name: "X-Test", Value: "secret-header"}}}
	server, ts, path := testServerWith(t, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{
			{ID: "first", Address: "127.0.0.1:31901", Enabled: true, Password: "secret-trunk", DialFormat: "plus", NumberPortability: "parameters"},
			{ID: "second", Address: "127.0.0.1:31902", Enabled: true, DialFormat: "national", NumberPortability: "replace"},
		}
		c.Routing.OnNet = []string{"4477009"}
		c.Routing.Hook = config.RouteHook{URL: hook.URL, Secret: "secret-hook", OnError: "reject"}
		c.Routing.Rules = []config.Rule{base}
	})
	admin := previewAdmin(t, ts.URL)
	engine := server.App.Env.Routing()
	current := server.App.Env.Cfg()
	before, _ := json.Marshal(current)
	draft := routeDraft{Rules: []config.Rule{base,
		{ID: "work", Enabled: true, Priority: 10, Action: "route", Trunks: []string{"second", "first"},
			Match:   config.Match{Direction: "originating", Hours: "09:00-17:00", Days: []string{"mon"}, RoutingNumber: "^44", Source: []string{"192.0.2.0/24"}},
			Rewrite: &config.Rewrite{Pattern: "^4420", Replacement: "4416"}},
		{ID: "barred", Enabled: true, Priority: 2, Action: "reject", Code: 486, Reason: "secret-reason", Match: config.Match{Direction: "inbound", Trunk: "first", From: "^4420"}},
	}, When: time.Date(2026, 3, 2, 12, 0, 0, 0, time.Local), Calls: []routeSample{
		{Number: "020 7946 0123", From: "sip:secret-caller@example.test", Source: "192.0.2.4", RoutingNumber: "01632 960100"},
		{Number: "07700 900123"},
		{Number: "+447700900123", From: "02079460123", Direction: "inbound", Trunk: "first"},
		{Number: "02079460123", Source: "198.51.100.4", RoutingNumber: "01632960100"},
	}}
	draft.InheritHeaders = true
	draft.Rules[0].Headers = nil
	code, result := admin.do("POST", previewPath, draft)
	if code != 200 {
		t.Fatalf("preview %d %v", code, result["error"])
	}
	data, _ := json.Marshal(result)
	if bytes.Contains(data, []byte("secret-")) || bytes.Contains(data, []byte(hook.URL)) || bytes.Contains(data, []byte("127.0.0.1")) {
		t.Fatal("preview revealed credentials, endpoints or caller data")
	}
	var out routeReplay
	if err := json.Unmarshal(data, &out); err != nil || len(out.Results) != 4 || out.Changed != 2 || !out.When.Equal(draft.When) {
		t.Fatalf("unexpected replay %+v, err %v", out, err)
	}
	if !strings.Contains(strings.Join(out.Warnings, " "), "routing hook") {
		t.Fatal("missing warning for skipped hook")
	}
	first := out.Results[0]
	if first.Normalised != "442079460123" || first.Active.Rule != "base" || first.Candidate.Rule != "work" || first.Candidate.Number != "441679460123" ||
		!slices.Equal(first.Candidate.Trail, []string{"barred: no match", "work: matched"}) || len(first.Candidate.Trunks) != 2 ||
		first.Candidate.Trunks[0].Dialled != "01632960100" || first.Candidate.Trunks[1].Dialled != "+441679460123;npdi;rn=+441632960100" {
		t.Fatalf("priority, rewrite or portability mismatch %+v", first)
	}
	if out.Results[1].Candidate.Action != "local_prefix" || out.Results[2].Candidate.Code != 486 || len(out.Results[3].Changes) != 0 {
		t.Fatalf("on-net, inbound or no-change mismatch %+v", out.Results)
	}
	// The existing single-number tester must not invoke the hook either.
	if code, _ := admin.do("POST", "/api/v1/routing/test", map[string]string{"number": "02079460123"}); code != 200 {
		t.Fatalf("route test status %d", code)
	}
	draft.InheritHeaders = false
	code, result = admin.do("POST", previewPath, draft)
	data, _ = json.Marshal(result)
	var changed routeReplay
	if code != 200 || json.Unmarshal(data, &changed) != nil || len(changed.Results) != 4 ||
		!slices.Equal(changed.Results[3].Changes, []string{"headers"}) || bytes.Contains(data, []byte("secret-")) {
		t.Fatal("expected a redacted header-only change when headers are explicitly removed")
	}
	after, _ := json.Marshal(server.App.Env.Cfg())
	if hooks.Load() != 0 || engine != server.App.Env.Routing() || !bytes.Equal(before, after) || engine.Trunk("first").Total.Load() != 0 {
		t.Fatal("preview called hook or changed live routing, counters or configuration")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("preview wrote configuration")
	}
	c := current.Clone()
	c.Routing.IMSDirectory, c.Routing.ENUM.Enabled = true, true
	warnings := strings.Join(previewWarnings(c), " ")
	if !strings.Contains(warnings, "IMS directory") || !strings.Contains(warnings, "ENUM") {
		t.Fatal("missing external lookup warnings")
	}
}

func TestRoutePreviewLimits(t *testing.T) {
	_, ts, _ := testServer(t)
	admin := previewAdmin(t, ts.URL)
	valid := routeDraft{Rules: []config.Rule{}, Calls: []routeSample{{Number: "02079460123"}}}
	if code, _ := admin.do("POST", previewPath, valid); code != 200 {
		t.Fatalf("empty rules rejected %d", code)
	}
	for _, tc := range []struct {
		body   any
		status int
	}{
		{map[string]string{"password": "secret-not-accepted"}, 400},
		{routeDraft{Calls: valid.Calls}, 422},
		{routeDraft{Rules: valid.Rules, Calls: make([]routeSample, 33)}, 422},
		{routeDraft{Rules: make([]config.Rule, 257), Calls: valid.Calls}, 422},
		{routeDraft{Rules: valid.Rules, Calls: []routeSample{{Number: "not a number"}}}, 422},
		{routeDraft{Rules: valid.Rules, Calls: []routeSample{{Number: "123", Source: "not an IP"}}}, 422},
		{routeDraft{Rules: []config.Rule{{ID: "bad", Enabled: true, Action: "route", Trunks: []string{"missing"}}}, Calls: valid.Calls}, 422},
		{routeDraft{Rules: []config.Rule{{ID: "bad", Action: "onnet", Match: config.Match{Number: "[secret-pattern"}}}, Calls: valid.Calls}, 422},
		{map[string]string{"payload": strings.Repeat("x", routeDraftBytes)}, 413},
	} {
		code, out := admin.do("POST", previewPath, tc.body)
		data, _ := json.Marshal(out)
		if code != tc.status || bytes.Contains(data, []byte("secret-")) {
			t.Fatalf("unexpected validation response, status %d expected %d", code, tc.status)
		}
	}
	req, _ := http.NewRequest("POST", ts.URL+previewPath, strings.NewReader("{\"rules\":[],\"calls\":[{\"number\":\"123\"}]} {}"))
	req.Header.Set("Cookie", admin.cookie)
	req.Header.Set("X-Hyperion-CSRF", "1")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("trailing JSON status %d, caching %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
}
