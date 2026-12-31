package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A forwarded refusal must happen before copying the file into the reply.
// Local players can still fetch a range of the same recording.
func TestForwardedRecordingLimit(t *testing.T) {
	s, _, _ := testServer(t)
	dir := s.App.Env.Cfg().RecordingStore()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "large.wav")
	if err := os.WriteFile(path, []byte("RIFF"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxReply+1); err != nil {
		t.Fatal(err)
	}

	handler := s.handler
	s.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
		if rec := w.(*replyRecorder); rec.over && rec.buf.Cap() != 0 {
			t.Errorf("allocated %d bytes for a recording too large to forward", rec.buf.Cap())
		}
	})
	get := func(scope string) apiReply {
		t.Helper()
		body, err := json.Marshal(apiCall{Method: "GET", Path: "/api/v1/recordings", Query: "file=large.wav",
			User: "key:player", Version: apiCallVersion, Scopes: []string{scope}})
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.serveForwarded(t.Context(), "peer", body)
		if err != nil {
			t.Fatal(err)
		}
		return out.(apiReply)
	}
	if got := get(scopeRead); got.Status != 403 {
		t.Fatalf("read-only request returned %d", got.Status)
	}
	if got := get(scopeContent); got.Status != 502 || !strings.Contains(string(got.Body), "from the console of "+s.App.Env.Cfg().Node.Name) {
		t.Fatalf("unexpected refusal: %d %.180s", got.Status, got.Body)
	}
	if events := s.App.Events.Recent(10, "audit.content", ""); len(events) != 1 || events[0].Subject != "key:player@peer" {
		t.Fatal("expected one content audit for the authorised forwarded request")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/recordings?file=large.wav", nil)
	req.Header.Set("Range", "bytes=0-3")
	local := httptest.NewRecorder()
	s.recording(local, req)
	if local.Code != 206 || local.Body.String() != "RIFF" {
		t.Fatalf("local range returned %d with %d bytes", local.Code, local.Body.Len())
	}
}
