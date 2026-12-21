package tas

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
)

func testUtDocument(t *testing.T) *TAS {
	t.Helper()
	c := config.Default()
	c.ApplyDefaults()
	store, err := OpenStore(filepath.Join(t.TempDir(), "services.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &TAS{Env: core.NewEnv(c, slog.Default(), nil, events.NewBus(16), nil), Store: store}
}

func requestUtDocument(server *TAS, method, node, value string, headers http.Header) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "/simservs.ngn.etsi.org/users/sip:test@example.org/simservs.xml", nil)
	request.Header = headers
	response := httptest.NewRecorder()
	server.serveSimservs(response, request, "test", node, []byte(value))
	return response
}

func TestXCAPDocumentConditions(t *testing.T) {
	server := testUtDocument(t)
	document := requestUtDocument(server, "GET", "", "", nil)
	current := document.Header().Get("ETag")
	if document.Code != 200 || current == "" {
		t.Fatalf("initial GET status %d, ETag %q", document.Code, current)
	}
	const node = "communication-waiting/@active"
	for _, tc := range []struct {
		name    string
		method  string
		headers http.Header
		want    int
	}{
		{"get sibling", "GET", nil, 200},
		{"weak cache hit", "GET", http.Header{"If-None-Match": {`"other,tag"`, "W/" + current}}, 304},
		{"GET wildcard", "GET", http.Header{"If-None-Match": {"*"}}, 304},
		{"weak write rejected", "PUT", http.Header{"If-Match": {"W/" + current}}, 412},
		{"wildcard rejects write", "PUT", http.Header{"If-None-Match": {"*"}}, 412},
		{"If-Match evaluated first", "GET", http.Header{"If-Match": {`"old"`}, "If-None-Match": {"*"}}, 412},
		{"malformed", "PUT", http.Header{"If-Match": {current + "tail"}}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := requestUtDocument(server, tc.method, node, "false", tc.headers)
			if got.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", got.Code, tc.want, got.Body)
			}
			if tc.want == 200 || tc.want == 304 {
				if got.Header().Get("ETag") != current {
					t.Fatalf("node ETag %q, want %q", got.Header().Get("ETag"), current)
				}
			}
			if tc.want == 304 && got.Body.Len() != 0 {
				t.Fatalf("304 carried a response body %q", got.Body)
			}
		})
	}
	updated := requestUtDocument(server, "PUT", node, "false", http.Header{"If-Match": {`"unrelated"`, current}})
	newTag := updated.Header().Get("ETag")
	if updated.Code != 200 || newTag == "" || current == newTag {
		t.Fatalf("update status %d, ETag %q (previous %q): %s", updated.Code, newTag, current, updated.Body)
	}
	reopened, err := OpenStore(server.Store.path)
	if err != nil {
		t.Fatal(err)
	}
	server.Store = reopened
	for _, node := range []string{"", node, "originating-identity-presentation"} {
		got := requestUtDocument(server, "GET", node, "", nil)
		if got.Code != 200 || got.Header().Get("ETag") != newTag {
			t.Fatalf("reloaded node %q: status %d, ETag %q", node, got.Code, got.Header().Get("ETag"))
		}
	}
	stale := requestUtDocument(server, "PUT", "originating-identity-presentation/@active", "false", http.Header{"If-Match": {current}})
	if stale.Code != 412 {
		t.Fatalf("stale write status %d", stale.Code)
	}
	got, _ := server.Services("test")
	if got.CallWaiting || !got.OIP {
		t.Fatalf("incorrect persisted CW/OIP: %v/%v", got.CallWaiting, got.OIP)
	}
}

func TestXCAPConcurrentNodeUpdates(t *testing.T) {
	for _, conditional := range []bool{true, false} {
		server := testUtDocument(t)
		headers := http.Header{}
		if conditional {
			headers.Set("If-Match", requestUtDocument(server, "GET", "", "", nil).Header().Get("ETag"))
		}
		start := make(chan struct{})
		results := make(chan int, 2)
		for _, node := range []string{"communication-waiting/@active", "originating-identity-presentation/@active"} {
			go func() {
				<-start
				results <- requestUtDocument(server, "PUT", node, "false", headers).Code
			}()
		}
		close(start)
		statuses := map[int]int{}
		for range 2 {
			statuses[<-results]++
		}
		saved, _ := server.Services("test")
		if conditional {
			if statuses[200] != 1 || statuses[412] != 1 || saved.OIP == saved.CallWaiting {
				t.Fatalf("conditional writes: statuses %v, CW/OIP %v/%v", statuses, saved.CallWaiting, saved.OIP)
			}
		} else if statuses[200] != 2 || saved.OIP || saved.CallWaiting {
			t.Fatalf("unconditional writes: statuses %v, CW/OIP %v/%v", statuses, saved.CallWaiting, saved.OIP)
		}
	}
}

func TestXCAPStorageFailureLeavesStateIntact(t *testing.T) {
	server := testUtDocument(t)
	const node = "communication-waiting/@active"
	before := requestUtDocument(server, "GET", node, "", nil)
	// Prevent the atomic rename from replacing the destination.
	if err := os.Mkdir(server.Store.path, 0700); err != nil {
		t.Fatal(err)
	}
	failed := requestUtDocument(server, "PUT", node, "false", nil)
	after := requestUtDocument(server, "GET", node, "", nil)
	if failed.Code != 500 || after.Body.String() != "true" || after.Header().Get("ETag") != before.Header().Get("ETag") {
		t.Fatalf("failed write %d, state after %q, ETag %q", failed.Code, after.Body, after.Header().Get("ETag"))
	}
	if _, exists := server.Store.Export("test"); exists {
		t.Fatal("failed write inserted a profile")
	}
}
