package api

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRecordingPartAtAnotherNode: a call went to another node, and its first part
// was recorded at the one before. The console of the second fetches it from
// there, for whoever may have recordings. A part that is too large for the link
// between the nodes is refused at once, with a word on where to get it.
func TestRecordingPartAtAnotherNode(t *testing.T) {
	first, _ := clusterServer(t, "core-a", "west", 26430, nil)
	second, ts := clusterServer(t, "core-b", "east", 26440, first)
	waitFor(t, "both nodes", func() bool {
		return first.App.Cluster.Alive("core-b") && second.App.Cluster.Alive("core-a")
	})
	for _, s := range []*Server{first, second} {
		cfg := *s.App.Env.Cfg()
		cfg.Media.Recording.Enabled = true
		s.App.Env.SetConfig(&cfg)
	}
	day := filepath.Join(first.App.Env.Cfg().RecordingDir(), "2026-12-26")
	if err := os.MkdirAll(day, 0o750); err != nil {
		t.Fatal(err)
	}
	part, large := filepath.Join(day, "150405-c1.wav"), filepath.Join(day, "150406-c2.wav")
	for name, size := range map[string]int64{part: 3 << 20, large: maxReply + 1, part + ".part": 100} {
		f, err := os.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("RIFF"); err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	key := func(name, scope string) string {
		_, made := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": name, "scopes": []string{scope}})
		k, _ := made["key"].(string)
		return k
	}
	listener, reader := key("listener", scopeContent), key("reader", scopeRead)
	get := func(bearer, file, node string) (int, string) {
		t.Helper()
		req, err := http.NewRequest("GET", ts.URL+"/api/v1/recordings?file="+url.QueryEscape(file)+"&node="+node, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	if code, b := get(listener, part, "core-a"); code != 200 || len(b) != 3<<20 || !strings.HasPrefix(b, "RIFF") {
		t.Errorf("the first part: %d, %d bytes", code, len(b))
	}
	if n := len(first.App.Events.Recent(10, "audit.content", "")); n != 1 {
		t.Errorf("%d notes at its node that somebody has fetched it", n)
	}
	for _, tc := range []struct {
		bearer, file, node string
		code               int
	}{
		{listener, part, "core-b", 404},           // that is not where it is
		{listener, part + ".part", "core-a", 404}, // the call goes on
		{reader, part, "core-a", 403},
	} {
		if code, b := get(tc.bearer, tc.file, tc.node); code != tc.code {
			t.Errorf("%s at %s: %d %.80s", tc.file, tc.node, code, b)
		}
	}
	off := *first.App.Env.Cfg()
	off.Media.Recording.Enabled = false
	first.App.Env.SetConfig(&off)
	if code, _ := get(listener, part, "core-a"); code != 200 {
		t.Errorf("the first part while recording is off there: %d", code)
	}
	began := time.Now()
	if code, b := get(listener, large, "core-a"); code != 502 || !strings.Contains(b, "from the console of core-a") {
		t.Errorf("too large for the link: %d %.200s", code, b)
	}
	if d := time.Since(began); d > 20*time.Second {
		t.Errorf("that took %v to say", d)
	}
}
