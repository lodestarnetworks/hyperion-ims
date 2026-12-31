package n5

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

func deletionClient(t *testing.T, handle http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handle)
	t.Cleanup(srv.Close)
	c := New(Config{Timeout: time.Second, PCF: srv.URL}, nil)
	c.http = srv.Client()
	c.sessions["one"] = srv.URL + "/one"
	return c
}

func TestDeleteRetainsFailedRelease(t *testing.T) {
	var n atomic.Int32
	c := deletionClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/one/delete" {
			t.Error("wrong resource")
		}
		if n.Add(1) <= 3 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(404)
	})
	ctx := t.Context()
	if err := c.STR(ctx, "one", 1); err == nil || c.PendingDeletes() != 1 || c.Resource("one") == "" || n.Load() != 3 {
		t.Fatalf("lost failed release, attempts=%d, err=%v", n.Load(), err)
	}
	if _, _, err := c.AAR(ctx, &rx.AAR{SessionID: "one", Update: true}); err == nil || c.Active("one") {
		t.Fatal("pending release still accepted an update")
	}
	c.RetryPending(ctx, 1)
	if n.Load() != 3 {
		t.Fatal("ignored retry backoff")
	}
	if err := c.STR(ctx, "one", 1); err != nil || c.Sessions() != 0 || c.PendingDeletes() != 0 || n.Load() != 4 {
		t.Fatalf("404 did not clear release: %v", err)
	}
	if err := c.STR(ctx, "one", 1); err != nil || n.Load() != 4 {
		t.Fatal("duplicate delete")
	}
}

func TestDeleteRetryOldest(t *testing.T) {
	var ready atomic.Bool
	c := deletionClient(t, func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	})
	c.sessions["two"] = c.conf().PCF + "/two"
	for _, sid := range []string{"one", "two"} {
		if err := c.STR(t.Context(), sid, 1); err == nil {
			t.Fatal("refusal ignored")
		}
	}
	c.smu.Lock()
	c.deletes["one"].next = time.Now().Add(-time.Second)
	c.deletes["two"].next = time.Now().Add(-time.Minute)
	c.smu.Unlock()
	ready.Store(true)
	c.RetryPending(t.Context(), 1)
	if c.PendingDeletes() != 1 || c.Resource("two") != "" || c.Resource("one") == "" {
		t.Fatal("wrong retry order or limit")
	}
	c.RetryPending(t.Context(), 1)
	if c.PendingDeletes() != 0 || c.Sessions() != 0 {
		t.Fatal("failed release was starved")
	}
}

func TestDeleteConcurrentTermination(t *testing.T) {
	var n atomic.Int32
	started := make(chan struct{})
	c := deletionClient(t, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			close(started)
		}
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- c.STR(ctx, "one", 1) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("no delete")
	}
	waiter, stop := context.WithCancel(ctx)
	stop()
	if err := c.STR(waiter, "one", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter: %v", err)
	}
	go func() { done <- c.STR(ctx, "one", 1) }()
	rec := httptest.NewRecorder()
	c.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/n5/one/terminate", strings.NewReader("{}")))
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("termination left a caller blocked")
		}
	}
	if rec.Code != 204 || n.Load() != 1 || c.PendingDeletes() != 0 || c.Sessions() != 0 {
		t.Fatalf("termination: status=%d requests=%d pending=%d", rec.Code, n.Load(), c.PendingDeletes())
	}
}

func TestDeleteTimeoutThenSuccess(t *testing.T) {
	var n atomic.Int32
	c := deletionClient(t, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(204)
	})
	c.Configure(Config{Timeout: 200 * time.Millisecond})
	if err := c.STR(t.Context(), "one", 1); err != nil || n.Load() != 2 || c.PendingDeletes() != 0 || c.Sessions() != 0 {
		t.Fatalf("timeout retry: %v, attempts=%d", err, n.Load())
	}
}
