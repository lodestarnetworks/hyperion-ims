package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
)

const maintenanceURL = "/api/v1/maintenance"

func maintenanceAdmin(t *testing.T, base string) *client {
	t.Helper()
	c := &client{t: t, base: base}
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatal(code)
	}
	return c
}

func TestMaintenanceControl(t *testing.T) {
	s, ts, _ := testServer(t)
	admin := maintenanceAdmin(t, ts.URL)
	code, v := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "observer", "scopes": []string{"read"}})
	if code != 200 {
		t.Fatal(code)
	}
	read := &client{t: t, base: ts.URL, bearer: v["key"].(string)}
	if code, _ := (&client{t: t, base: ts.URL}).do("GET", maintenanceURL, nil); code != 401 {
		t.Fatal(code)
	}
	code, snap := read.do("GET", maintenanceURL, nil)
	if code != 200 || snap["draining"] != false || snap["quiet"] != false || snap["node"] == "" || len(snap["expected"].(string)) != 32 {
		t.Fatal("initial state")
	}
	body := map[string]any{"expected": snap["expected"], "draining": true}
	if code, _ := read.do("POST", maintenanceURL, body); code != 403 {
		t.Fatal("read key changed maintenance", code)
	}
	if code, _ := admin.do("POST", maintenanceURL+"?node=other", body); code != 400 {
		t.Fatal(code)
	}
	if code, _ := admin.do("POST", maintenanceURL, strings.Repeat("x", 1100)); code != 400 {
		t.Fatal(code)
	}
	code, active := admin.do("POST", maintenanceURL, body)
	if code != 200 || active["draining"] != true || active["quiet"] != true || active["expected"] == snap["expected"] || active["since"] == nil {
		t.Fatal("drain", code, active)
	}
	if code, _ := admin.do("POST", maintenanceURL, body); code != 409 {
		t.Fatal("replay", code)
	}
	for path, want := range map[string]int{"/readyz": 503, "/readyz?diameter=1": 503, "/healthz": 200} {
		if code, _ := read.do("GET", path, nil); code != want {
			t.Fatalf("%s %d", path, code)
		}
	}
	if !s.App.TL.CallDraining() {
		t.Fatal("lost drain")
	}
	body["expected"], body["draining"] = active["expected"], false
	code, snap = admin.do("POST", maintenanceURL, body)
	if code != 200 || snap["draining"] != false || snap["since"] != nil || snap["quiet"] != false {
		t.Fatal("resume", code)
	}
	if code, _ := read.do("GET", "/readyz", nil); code != 200 {
		t.Fatal(code)
	}
}

func TestMaintenanceMemberAndRevision(t *testing.T) {
	a, ts := clusterServer(t, "gate-a", "north", lookupPorts(t), nil)
	b, _ := clusterServer(t, "gate-b", "south", lookupPorts(t), a)
	waitFor(t, "cluster link", func() bool { return a.App.Cluster.Alive("gate-b") && b.App.Cluster.Alive("gate-a") })
	c := maintenanceAdmin(t, ts.URL)
	call := func(method, body string, want int) app.Maintenance {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), method, ts.URL+maintenanceURL, strings.NewReader(body))
		req.Header.Set("Cookie", c.cookie)
		req.Header.Set("X-Hyperion-CSRF", "1")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(hdrNode, "gate-b")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
			t.Fatal(resp.StatusCode)
		}
		var r app.Maintenance
		if want == 200 {
			if err := json.NewDecoder(resp.Body).Decode(&r); err != nil || r.Node != "gate-b" {
				t.Fatal("wrong member", err)
			}
		}
		return r
	}
	body := func(s app.Maintenance) string { return fmt.Sprintf(`{"expected":%q,"draining":true}`, s.Expected) }
	call("POST", body(a.App.Maintenance()), 409)
	view := call("GET", "", 200)
	now := call("POST", body(view), 200)
	if !now.Draining || !b.App.TL.CallDraining() || a.App.TL.CallDraining() {
		t.Fatal("wrong target")
	}
	call("POST", body(view), 409)
	var wg sync.WaitGroup
	result := make(chan bool, 12)
	for range cap(result) {
		wg.Go(func() { _, ok := b.App.SetMaintenance(false, now.Expected, "operator"); result <- ok })
	}
	wg.Wait()
	close(result)
	successes := 0
	for applied := range result {
		if applied {
			successes++
		}
	}
	if successes != 1 || b.App.TL.CallDraining() {
		t.Fatal("one revision must have exactly one winner", successes)
	}
}

func FuzzMaintenanceCommand(f *testing.F) {
	prefix := `{"expected":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",`
	for _, tail := range []string{`"draining":false}`, `"draining":true}`, `"draining":null}`, `"draining":false}{}`, `"draining":true,"draining":false}`, `"Draining":true}`, `"draining":1}`, `"draining":[]}`} {
		f.Add(prefix + tail)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1024 {
			return
		}
		on, id, ok := readMaintenance(strings.NewReader(raw))
		if !ok {
			return
		}
		var fields map[string]any
		if json.Unmarshal([]byte(raw), &fields) != nil || len(fields) != 2 || fields["draining"] != on || fields["expected"] != id || len(id) != 32 {
			t.Fatal("accepted ambiguous command")
		}
	})
}
