package api

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Vary the data across piece boundaries and leave a short final piece.
// The console must see one complete recording and its owner one access.
func TestRecordingReplyPieces(t *testing.T) {
	origin, _ := clusterServer(t, "archive", "west", 26450, nil)
	console, ts := clusterServer(t, "console", "east", 26460, origin)
	waitFor(t, "both nodes", func() bool {
		return origin.App.Cluster.Alive("console") && console.App.Cluster.Alive("archive")
	})
	dir := origin.App.Env.Cfg().RecordingStore()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, (3<<20)+137)
	for i := range want {
		want[i] = byte(i ^ i>>8 ^ i>>16)
	}
	copy(want, "RIFF")
	if err := os.WriteFile(filepath.Join(dir, "pattern.wav"), want, 0o600); err != nil {
		t.Fatal(err)
	}

	admin := maintenanceAdmin(t, ts.URL)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/recordings?file=pattern.wav&node=archive", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", admin.cookie)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-Hyperion-Served-By") != "archive" ||
		resp.Header.Get("Content-Type") != "audio/wav" || resp.Header.Get("Content-Disposition") != `attachment; filename="pattern.wav"` {
		t.Fatalf("unexpected recording response: status %d, node %q, type %q, disposition %q", resp.StatusCode,
			resp.Header.Get("X-Hyperion-Served-By"), resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"))
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("recording differs: got %d bytes, expected %d", len(got), len(want))
	}
	if stats := console.App.Cluster.Status().Replies; stats.Decoded != 1 || stats.Binary != 1 || stats.Discarded != 0 || stats.Lost != 0 {
		t.Fatalf("unexpected transfer counters %+v", stats)
	}
	events := origin.App.Events.Recent(10, "audit.content", "")
	if len(events) != 1 || events[0].Subject != "admin@console" || len(console.App.Events.Recent(10, "audit.content", "")) != 0 {
		t.Fatal("expected exactly one content access by admin@console at the recording's origin")
	}
}
