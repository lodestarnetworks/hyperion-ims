package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
)

// wantScopes is who may call each API route besides administrators. A
// route added without an entry here fails TestScopeTable, so each one
// gets a decision; a route with none is for administrators only.
var wantScopes = map[string][]string{
	"GET /api/v1/auth/me":                                 {"read", "accounts", "services", "content", "trace"},
	"GET /api/v1/system":                                  {"read"},
	"GET /api/v1/overview":                                {"read"},
	"GET /api/v1/checks":                                  {"read"},
	"POST /api/v1/operations/lookup":                      {"read"},
	"GET /api/v1/maintenance":                             {"read"},
	"POST /api/v1/maintenance":                            nil,
	"GET /api/v1/config":                                  nil,
	"PUT /api/v1/config":                                  nil,
	"POST /api/v1/config/validate":                        nil,
	"GET /api/v1/config/yaml":                             nil,
	"PUT /api/v1/config/yaml":                             nil,
	"GET /api/v1/config/versions":                         nil,
	"GET /api/v1/config/versions/{id}":                    nil,
	"POST /api/v1/config/versions/{id}/restore":           nil,
	"GET /api/v1/registrations":                           {"read"},
	"GET /api/v1/registrations/{impu}":                    {"read"},
	"DELETE /api/v1/registrations/{impu}":                 nil,
	"GET /api/v1/pcscf/ues":                               {"read"},
	"POST /api/v1/pcscf/ues/check":                        nil,
	"POST /api/v1/pcscf/ues/bearer":                       nil,
	"GET /api/v1/calls":                                   {"read"},
	"POST /api/v1/calls/end":                              nil,
	"POST /api/v1/calls/record":                           nil,
	"GET /api/v1/recordings":                              {"content"},
	"GET /api/v1/cdrs":                                    {"read"},
	"GET /api/v1/trunks":                                  {"read"},
	"POST /api/v1/routing/preview":                        nil,
	"POST /api/v1/routing/test":                           nil,
	"GET /api/v1/diameter/peers":                          {"read"},
	"GET /api/v1/transport":                               {"read"},
	"GET /api/v1/media":                                   {"read"},
	"GET /api/v1/codecs":                                  {"read"},
	"GET /api/v1/trace":                                   {"trace"},
	"GET /api/v1/trace/stream":                            {"trace"},
	"GET /api/v1/events":                                  {"read"},
	"GET /api/v1/events/stream":                           {"read"},
	"GET /api/v1/accounts":                                {"read", "accounts"},
	"PUT /api/v1/accounts/{user}":                         {"accounts"},
	"DELETE /api/v1/accounts/{user}":                      {"accounts"},
	"POST /api/v1/accounts/import":                        {"accounts"},
	"GET /api/v1/accounts/sync":                           {"read", "accounts"},
	"POST /api/v1/accounts":                               {"accounts"},
	"GET /api/v1/accounts/settings":                       {"read", "accounts"},
	"GET /api/v1/security/bans":                           {"read"},
	"DELETE /api/v1/security/bans/{ip}":                   nil,
	"GET /api/v1/apikeys":                                 nil,
	"POST /api/v1/apikeys":                                nil,
	"PATCH /api/v1/apikeys/{name}":                        nil,
	"DELETE /api/v1/apikeys/{name}":                       nil,
	"POST /api/v1/accounts/sync":                          {"accounts"},
	"GET /api/v1/tas":                                     {"read", "services"},
	"GET /api/v1/tas/subscribers":                         {"read", "services"},
	"GET /api/v1/tas/subscribers/{id}":                    {"read", "services"},
	"PUT /api/v1/tas/subscribers/{id}":                    {"services"},
	"DELETE /api/v1/tas/subscribers/{id}":                 {"services"},
	"GET /api/v1/tas/subscribers/{id}/voicemail/{msg}":    {"services", "content"},
	"DELETE /api/v1/tas/subscribers/{id}/voicemail/{msg}": {"services"},
	"POST /api/v1/tas/voicemail/import":                   {"services"},
	"GET /api/v1/tas/call-completion":                     {"read", "services"},
	"GET /api/v1/tas/mcid":                                nil,
	"GET /api/v1/tas/subscribers/{id}/faxes/{fax}":        {"services", "content"},
	"POST /api/v1/tas/subscribers/{id}/faxes/{fax}/read":  {"services"},
	"DELETE /api/v1/tas/subscribers/{id}/faxes/{fax}":     {"services"},
	"POST /api/v1/tas/subscribers/{id}/faxes":             {"services"},
	"DELETE /api/v1/tas/call-completion/{id}":             {"services"},
	"GET /api/v1/sms":                                     {"read"},
	"GET /api/v1/turn":                                    {"read"},
	"POST /api/v1/turn/credentials":                       nil,
	"GET /api/v1/cluster":                                 {"read"},
	"POST /api/v1/cluster/tokens":                         nil,
	"DELETE /api/v1/cluster/members/{name}":               nil,
	"POST /api/v1/cluster/members/{name}/revoke":          nil,
	"POST /api/v1/cluster/renew":                          nil,
	"POST /api/v1/cluster/authority/{step}":               nil,
}

// checkScopeTable: every route the API serves has the scopes decided for
// it, and only those.
func checkScopeTable(t *testing.T, s *Server) {
	t.Helper()
	if len(s.routes) == 0 {
		t.Fatal("no routes recorded")
	}
	seen := map[string]bool{}
	for _, rt := range s.routes {
		seen[rt.pattern] = true
		want, ok := wantScopes[rt.pattern]
		if !ok {
			t.Errorf("%s: no scope decision in wantScopes", rt.pattern)
			continue
		}
		if !slices.Equal(slices.Sorted(slices.Values(rt.scopes)), slices.Sorted(slices.Values(want))) {
			t.Errorf("%s: scopes %v, want %v", rt.pattern, rt.scopes, want)
		}
	}
	for p := range wantScopes {
		if !seen[p] {
			t.Errorf("%s: in wantScopes but not served", p)
		}
	}
}

// samplePath fills a route pattern's wildcards.
func samplePath(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	r := strings.NewReplacer("{id}", "1", "{impu}", "sip:nobody@ims.test", "{ip}", "192.0.2.1", "{name}", "nobody", "{user}", "nobody",
		"{msg}", "nothing", "{fax}", "nothing", "{step}", "nothing")
	return method, r.Replace(path)
}

// TestScopeMatrix: the routes have the scopes decided for them; each scope
// reaches the routes that name it and gets 403 from every other one; the
// admin scope reaches them all.
func TestScopeMatrix(t *testing.T) {
	s, ts, _ := testServer(t)
	checkScopeTable(t, s)
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	keys := map[string]string{}
	for _, sc := range config.APIScopes {
		code, out := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "k-" + sc, "scopes": []string{sc}})
		key, _ := out["key"].(string)
		if code != 200 || key == "" {
			t.Fatalf("key with scope %s: %d %v", sc, code, out)
		}
		keys[sc] = key
	}
	for _, rt := range s.routes {
		method, path := samplePath(rt.pattern)
		for sc, key := range keys {
			allowed := sc == "admin" || slices.Contains(rt.scopes, sc)
			// Requests that are let through run, so only safe ones are sent:
			// refusals, and reads that do not stream.
			if allowed && (method != "GET" || strings.HasSuffix(path, "/stream")) {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+key)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				cancel()
				t.Fatalf("%s with %s: %v", rt.pattern, sc, err)
			}
			body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
			res.Body.Close()
			cancel()
			switch {
			case !allowed && res.StatusCode != 403:
				t.Errorf("%s with a %s key: %d, want 403", rt.pattern, sc, res.StatusCode)
			case allowed && (res.StatusCode == 401 || res.StatusCode == 403):
				t.Errorf("%s with a %s key: %d %s", rt.pattern, sc, res.StatusCode, body)
			}
		}
	}
}

// TestContentAndPIN: a read key gets no voicemail PIN and no fax; a
// content key gets the fax without marking it read, and the fetch is in
// the event log under the key's name; a services key marks it read.
func TestContentAndPIN(t *testing.T) {
	s, ts, _ := testServerWith(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:35964"})
		c.TAS.Enabled, c.TAS.Listeners = true, []string{"t"}
		c.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 47500, PortMax: 47599, Codecs: []string{"PCMA"}}
	})
	tt := s.App.T
	if tt == nil {
		t.Fatal("no application server")
	}
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	newKey := func(sc string) *client {
		_, out := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "k-" + sc, "scopes": []string{sc}})
		key, _ := out["key"].(string)
		return &client{t: t, base: ts.URL, bearer: key}
	}
	reader, content, services := newKey("read"), newKey("content"), newKey("services")
	const sub = "+441632960001"
	if code, out := services.do("PUT", "/api/v1/tas/subscribers/"+sub, map[string]any{"oir": "off", "oip": true, "voicemail": map[string]any{"pin": "4921"}}); code != 200 {
		t.Fatalf("set services: %d %v", code, out)
	}
	pin := func(c *client) any {
		code, out := c.do("GET", "/api/v1/tas/subscribers/"+sub, nil)
		if code != 200 {
			t.Fatalf("GET subscriber: %d", code)
		}
		svc, _ := out["services"].(map[string]any)
		vm, _ := svc["voicemail"].(map[string]any)
		return vm["pin"]
	}
	if p := pin(reader); p != nil {
		t.Errorf("a read key sees the voicemail PIN %v", p)
	}
	if p := pin(services); p != "4921" {
		t.Errorf("a services key sees PIN %v", p)
	}
	if p := pin(admin); p != "4921" {
		t.Errorf("the console sees PIN %v", p)
	}
	key := tt.Key(sub)
	if err := tt.Faxes.Put(key, tas.FaxRecord{ID: "fx1", Direction: "received", Status: "received", Pages: 1, New: true, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := tt.Faxes.PutRawTIFF(key, "fx1", []byte("II*\x00fake")); err != nil {
		t.Fatal(err)
	}
	faxURL := "/api/v1/tas/subscribers/" + sub + "/faxes/fx1?format=tiff"
	if code, _ := getText(t, reader, faxURL); code != 403 {
		t.Errorf("read key GET fax: %d", code)
	}
	if code, body := getText(t, content, faxURL); code != 200 || body != "II*\x00fake" {
		t.Fatalf("content key GET fax: %d %q", code, body)
	}
	if rec, _ := tt.Faxes.Get(key, "fx1"); !rec.New {
		t.Error("fetching the fax marked it read")
	}
	found := false
	for _, e := range s.App.Events.Recent(50, "", "") {
		found = found || e.Type == "audit.content" && e.Subject == "key:k-content" && strings.Contains(e.Text, "fx1")
	}
	if !found {
		t.Error("the fax fetch is not in the event log")
	}
	if code, _ := content.do("POST", "/api/v1/tas/subscribers/"+sub+"/faxes/fx1/read", nil); code != 403 {
		t.Errorf("content key marks read: %d", code)
	}
	if code, out := services.do("POST", "/api/v1/tas/subscribers/"+sub+"/faxes/fx1/read", nil); code != 200 {
		t.Fatalf("services key marks read: %d %v", code, out)
	}
	if rec, _ := tt.Faxes.Get(key, "fx1"); rec.New {
		t.Error("the fax is still new")
	}
}

// TestForwardedKeyCallsWithoutScopes: a node from before key scopes were
// forwarded (the previous release, during a rolling upgrade) sends an API
// key's call without them, having let a read key make any GET. Such a
// call has the read scope here, and no more: no traces, recordings or
// configuration. The console's administrator is not a key and keeps every
// right, from such a node as from a new one.
func TestForwardedKeyCallsWithoutScopes(t *testing.T) {
	s, _, _ := testServer(t)
	call := func(c apiCall) int {
		t.Helper()
		b, _ := json.Marshal(c)
		out, err := s.serveForwarded(context.Background(), "old-node", b)
		if err != nil {
			t.Fatal(err)
		}
		return out.(apiReply).Status
	}
	for path, want := range map[string]int{"/api/v1/trace": 403, "/api/v1/config": 403, "/api/v1/config/versions": 403, "/api/v1/recordings": 403, "/api/v1/system": 200} {
		if got := call(apiCall{Method: "GET", Path: path, User: "key:reader"}); got != want {
			t.Errorf("GET %s with a key, forwarded without scopes: %d, want %d", path, got, want)
		}
	}
	if got := call(apiCall{Method: "PUT", Path: "/api/v1/tas/subscribers/x", User: "key:admin", Body: []byte("{}")}); got != 403 {
		t.Errorf("PUT with a key, forwarded without scopes: %d", got)
	}
	if got := call(apiCall{Method: "GET", Path: "/api/v1/config", User: "admin"}); got != 200 {
		t.Errorf("GET /api/v1/config for the console, forwarded: %d", got)
	}
	// A node that sends scopes sends them for every key: a key call
	// from one without them may do nothing.
	if got := call(apiCall{Method: "GET", Path: "/api/v1/system", User: "key:reader", Version: apiCallVersion}); got != 403 {
		t.Errorf("GET /api/v1/system with a key, forwarded by a new node without scopes: %d", got)
	}
	if got := call(apiCall{Method: "GET", Path: "/api/v1/trace", User: "key:reader", Version: apiCallVersion, Scopes: []string{"read", "trace"}}); got != 200 {
		t.Errorf("GET /api/v1/trace with a trace key, forwarded: %d", got)
	}
}

// TestOperatorBarringPassword: the barring password the operator issues
// (service codes that change a subscriber's barring take it) is shown to
// administrators only, like the other secrets. Keys that read or manage
// services do not see it, and a services key that saves back what it read
// leaves it as it was.
func TestOperatorBarringPassword(t *testing.T) {
	s, ts, _ := testServerWith(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:0"})
		c.TAS.Enabled, c.TAS.Listeners = true, []string{"t"}
		c.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 47500, PortMax: 47599, Codecs: []string{"PCMA"}}
	})
	tt := s.App.T
	if tt == nil {
		t.Fatal("no application server")
	}
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	newKey := func(sc string) *client {
		_, out := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "k-" + sc, "scopes": []string{sc}})
		key, _ := out["key"].(string)
		return &client{t: t, base: ts.URL, bearer: key}
	}
	reader, services := newKey("read"), newKey("services")
	const sub = "+441632960002"
	path := "/api/v1/tas/subscribers/" + sub
	if code, out := admin.do("PUT", path, map[string]any{"barring": map[string]any{"operator": map[string]any{"premium": true, "password": "7788"}}}); code != 200 {
		t.Fatalf("operator barring: %d %v", code, out)
	}
	operator := func(c *client) map[string]any {
		t.Helper()
		code, out := c.do("GET", path, nil)
		if code != 200 {
			t.Fatalf("GET subscriber: %d", code)
		}
		svc, _ := out["services"].(map[string]any)
		bar, _ := svc["barring"].(map[string]any)
		op, _ := bar["operator"].(map[string]any)
		return op
	}
	for who, c := range map[string]*client{"read": reader, "services": services} {
		if op := operator(c); op == nil || op["premium"] != true || op["password"] != nil {
			t.Errorf("a %s key sees operator barring %v", who, op)
		}
	}
	if op := operator(admin); op["password"] != "7788" {
		t.Errorf("the console sees operator barring %v", op)
	}
	// A services key saves back what it read, without the password.
	code, out := services.do("GET", path, nil)
	if code != 200 {
		t.Fatalf("GET subscriber: %d", code)
	}
	if code, out := services.do("PUT", path, out["services"]); code != 200 {
		t.Fatalf("services key saves: %d %v", code, out)
	}
	if svc, _ := tt.Services(tt.Key(sub)); svc.Barring.Operator == nil || svc.Barring.Operator.Password != "7788" || !svc.Barring.Operator.Premium {
		t.Errorf("after a services key saved what it read, operator barring is %+v", svc.Barring.Operator)
	}
}

// TestRescopeKey: an administrator changes what a key may do without
// issuing a new one (the read scope no longer covers traces, recordings
// or the configuration, and a program that needs them keeps its key), and
// the change holds at once. Only an administrator may change it.
func TestRescopeKey(t *testing.T) {
	_, ts, _ := testServer(t)
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	_, out := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "grafana", "scopes": []string{"read"}})
	key, _ := out["key"].(string)
	grafana := &client{t: t, base: ts.URL, bearer: key}
	if code, _ := grafana.do("GET", "/api/v1/trace", nil); code != 403 {
		t.Fatalf("trace with a read key: %d", code)
	}
	if code, out := grafana.do("PATCH", "/api/v1/apikeys/grafana", map[string]any{"scopes": []string{"admin"}}); code != 403 {
		t.Fatalf("a read key gave itself the admin scope: %d %v", code, out)
	}
	for _, c := range []struct {
		name   string
		scopes []string
		want   int
	}{{"grafana", nil, 400}, {"grafana", []string{"root"}, 400}, {"nobody", []string{"read"}, 404}, {"no key", []string{"read"}, 404}} {
		if code, out := admin.do("PATCH", "/api/v1/apikeys/"+url.PathEscape(c.name), map[string]any{"scopes": c.scopes}); code != c.want {
			t.Errorf("PATCH %s %v: %d %v, want %d", c.name, c.scopes, code, out, c.want)
		}
	}
	if code, out := admin.do("PATCH", "/api/v1/apikeys/grafana", map[string]any{"scopes": []string{"read", "trace"}}); code != 200 {
		t.Fatalf("PATCH: %d %v", code, out)
	}
	if code, _ := grafana.do("GET", "/api/v1/trace", nil); code != 200 {
		t.Fatalf("trace with the key given the trace scope: %d", code)
	}
	if code, _ := grafana.do("GET", "/api/v1/config", nil); code != 403 {
		t.Fatalf("config with a read and trace key: %d", code)
	}
	_, out = admin.do("GET", "/api/v1/apikeys", nil)
	keys, _ := out["keys"].([]any)
	if len(keys) != 1 || fmt.Sprint(keys[0].(map[string]any)["scopes"]) != "[read trace]" {
		t.Fatalf("keys after PATCH: %v", out["keys"])
	}
}
