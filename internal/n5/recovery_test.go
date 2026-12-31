package n5

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

const recoveryPath = "/npcf-policyauthorization/v1/app-sessions"

func recoveryServer(t *testing.T, h http.HandlerFunc) Config {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	proto := new(http.Protocols)
	proto.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = proto
	srv.Start()
	t.Cleanup(srv.Close)
	return Config{PCF: srv.URL, RecoveryDir: filepath.Join(t.TempDir(), "private")}
}

func recoveryClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c := New(cfg, nil)
	if err := c.RecoveryError(); err != nil {
		t.Fatal(err)
	}
	return c
}

func recoverableGrant(t *testing.T, c *Client, signalling bool) string {
	t.Helper()
	sid, res, err := c.AAR(t.Context(), &rx.AAR{Signalling: signalling, Subscriber: "tel:+441632960001", ICID: "test-subscriber-token"})
	if err != nil || !res.Success() || !c.Active(sid) {
		t.Fatalf("grant: %v", err)
	}
	return sid
}

// Kill a separate policy process after the peer has accepted the request
// and before the process can read the reply. No graceful checkpoint occurs.
func TestN5RecoveryProcessCrash(t *testing.T) {
	const child = "IMS_N5_CRASH_TEST_DIR"
	if path := os.Getenv(child); path != "" {
		c := recoveryClient(t, Config{PCF: os.Getenv("IMS_N5_CRASH_TEST_PCF"), RecoveryDir: path})
		sid := recoverableGrant(t, c, true)
		_ = c.STR(t.Context(), sid, 1)
		t.Fatal("child reached end of blocked release")
	}
	var attempts atomic.Int32
	accepted := make(chan struct{})
	cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("unexpected policy operation")
		}
		switch r.URL.Path {
		case recoveryPath:
			w.Header().Set("Location", recoveryPath+"/abc")
			w.WriteHeader(201)
		case recoveryPath + "/abc/delete":
			if attempts.Add(1) == 1 {
				close(accepted)
				<-r.Context().Done()
				return
			}
			w.WriteHeader(404)
		default:
			t.Error("unexpected resource")
		}
	})
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, bin, "-test.run=^TestN5RecoveryProcessCrash$")
	cmd.Env = append(os.Environ(), child+"="+cfg.RecoveryDir, "IMS_N5_CRASH_TEST_PCF="+cfg.PCF)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-ctx.Done():
		_ = cmd.Wait()
		t.Fatal("child never released the grant")
	}
	if err := cmd.Process.Kill(); err != nil {
		_ = cmd.Wait()
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected unclean exit")
	}
	fresh := recoveryClient(t, cfg)
	if fresh.PendingDeletes() != 1 || fresh.RecoveryStats().Loaded != 1 {
		t.Fatal("no durable release intent")
	}
	for sid, res := range fresh.sessions {
		if fresh.Restore(sid, res) || fresh.Active(sid) {
			t.Fatal("stale UE checkpoint revived a release")
		}
	}
	fresh.RetryPending(ctx, 8)
	if attempts.Load() != 2 || fresh.PendingDeletes() != 0 || recoveryClient(t, cfg).Sessions() != 0 {
		t.Fatal("missing or repeat release after 404")
	}
}

func TestN5RecoveryClaimAndBound(t *testing.T) {
	var creates, deletes atomic.Int32
	cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == recoveryPath {
			w.Header().Set("Location", fmt.Sprintf("%s/%d", recoveryPath, creates.Add(1)))
			w.WriteHeader(201)
			return
		}
		if r.URL.Path != recoveryPath+"/2/delete" && r.URL.Path != recoveryPath+"/3/delete" {
			t.Error("deleted a claimed registration")
		}
		deletes.Add(1)
		w.WriteHeader(204)
	})
	cfg.RecoveryLimit = 3
	c := recoveryClient(t, cfg)
	sid := recoverableGrant(t, c, true)
	media := recoverableGrant(t, c, false)
	_ = recoverableGrant(t, c, true)
	if _, _, err := c.AAR(t.Context(), &rx.AAR{}); err == nil || creates.Load() != 3 || c.RecoveryStats().Full != 1 {
		t.Fatal("admission exceeded recovery limit")
	}
	b, err := os.ReadFile(filepath.Join(cfg.RecoveryDir, sid+".json"))
	if err != nil || strings.Contains(string(b), "441632960001") || strings.Contains(string(b), "test-subscriber-token") {
		t.Fatal("record missing or contains subscriber information")
	}
	fresh := recoveryClient(t, cfg)
	if fresh.Restore(media, c.Resource(media)) || fresh.Restore(sid, c.Resource(media)) || !fresh.Restore(sid, c.Resource(sid)) || fresh.Restore(sid, c.Resource(sid)) {
		t.Fatal("wrong owner after restart")
	}
	fresh.RetryPending(t.Context(), 1)
	if deletes.Load() != 1 || fresh.PendingDeletes() != 1 || fresh.RecoveryStats().Claimed != 1 {
		t.Fatal("retry or claim bound")
	}
	fresh.RetryPending(t.Context(), 8)
	if deletes.Load() != 2 || fresh.PendingDeletes() != 0 || !fresh.Active(sid) {
		t.Fatal("orphan cleanup")
	}
	rec := httptest.NewRecorder()
	fresh.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/n5/"+sid+"/terminate", strings.NewReader("{}")))
	if rec.Code != 204 || recoveryClient(t, cfg).Sessions() != 0 || deletes.Load() != 2 {
		t.Fatal("termination was not durable")
	}
}

func TestN5RecoveryRejectsUnsafeStore(t *testing.T) {
	const sid = "n5-123456789012345678901234"
	const peer = "https://pcf.test"
	valid := grant{sid, peer + recoveryPath + "/1", true}
	for _, mode := range []string{"corrupt", "foreign", "traversal", "untrusted", "oversize", "duplicate", "symlink", "lower-limit", "permissions"} {
		t.Run(mode, func(t *testing.T) {
			cfg := Config{PCF: peer, RecoveryDir: filepath.Join(t.TempDir(), "private")}
			c := recoveryClient(t, cfg)
			if err := c.journal.save(valid); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(cfg.RecoveryDir, sid+".json")
			var err error
			switch mode {
			case "corrupt":
				err = os.WriteFile(path, []byte("{}"), 0600)
			case "foreign":
				cfg.PCF = "https://different.test"
			case "traversal":
				err = c.journal.save(grant{sid, valid.Resource + "%2Fother", true})
			case "untrusted":
				cfg.PCF = "http://pcf.test"
			case "oversize":
				err = os.WriteFile(path, make([]byte, maxRecord+1), 0600)
			case "duplicate":
				err = c.journal.save(grant{"n5-" + newID(), valid.Resource, true})
			case "symlink":
				err = os.Symlink(path, filepath.Join(cfg.RecoveryDir, "alias"))
			case "lower-limit":
				cfg.RecoveryLimit = 1
				err = c.journal.save(grant{"n5-" + newID(), valid.Resource + "b", true})
			case "permissions":
				err = os.Chmod(path, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			fresh := New(cfg, nil)
			if fresh.RecoveryError() == nil || fresh.Sessions() != 0 || fresh.Restore(sid, valid.Resource) {
				t.Fatal("partial or unsafe recovery")
			}
			if _, _, err := fresh.AAR(t.Context(), &rx.AAR{}); err == nil {
				t.Fatal("accepted grant while recovery unavailable")
			}
		})
	}
}

func TestN5RecoveryNoRedirectOrForeignLocation(t *testing.T) {
	var calls atomic.Int32
	cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.Header().Set("Location", "/redirected")
			w.WriteHeader(307)
		case 2:
			w.Header().Set("Location", "https://foreign.test"+recoveryPath+"/1")
			w.WriteHeader(201)
		default:
			t.Error("redirect followed")
		}
	})
	c := recoveryClient(t, cfg)
	for range 2 {
		if _, res, err := c.AAR(t.Context(), &rx.AAR{}); err == nil && res.Success() {
			t.Fatal("unsafe success")
		}
	}
	if calls.Load() != 2 || c.Sessions() != 0 || c.RecoveryStats().Errors != 1 {
		t.Fatal("unsafe session accepted")
	}
}

func TestN5RecoveryStoreLost(t *testing.T) {
	var deletes atomic.Int32
	cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == recoveryPath {
			w.Header().Set("Location", recoveryPath+"/1")
			w.WriteHeader(201)
			return
		}
		deletes.Add(1)
		w.WriteHeader(204)
	})
	c := recoveryClient(t, cfg)
	sid := recoverableGrant(t, c, true)
	if err := os.Rename(cfg.RecoveryDir, cfg.RecoveryDir+".offline"); err != nil {
		t.Fatal(err)
	}
	if c.STR(t.Context(), sid, 1) == nil || c.PendingDeletes() != 1 || c.RecoveryStats().Errors != 1 || deletes.Load() != 0 {
		t.Fatal("unrecorded release")
	}
	if err := os.Rename(cfg.RecoveryDir+".offline", cfg.RecoveryDir); err != nil {
		t.Fatal(err)
	}
	if c.STR(t.Context(), sid, 1) != nil || c.PendingDeletes() != 0 || deletes.Load() != 1 {
		t.Fatal("release did not recover")
	}
}

func TestN5RecoveryTerminationDuringRelease(t *testing.T) {
	started := make(chan struct{})
	var deletes atomic.Int32
	cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == recoveryPath {
			w.Header().Set("Location", recoveryPath+"/1")
			w.WriteHeader(201)
			return
		}
		if deletes.Add(1) == 1 {
			close(started)
		}
		<-r.Context().Done()
	})
	c := recoveryClient(t, cfg)
	sid := recoverableGrant(t, c, true)
	if _, _, err := c.AAR(t.Context(), &rx.AAR{}); err == nil || c.Sessions() != 1 || !c.Active(sid) {
		t.Fatal("alias stole the grant")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- c.STR(ctx, sid, 1) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("no release")
	}
	rec := httptest.NewRecorder()
	c.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(ctx, "POST", "/n5/"+sid+"/terminate", strings.NewReader("{}")))
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("termination did not cancel the release")
	}
	if rec.Code != 204 || deletes.Load() != 1 || c.PendingDeletes() != 0 || recoveryClient(t, cfg).Sessions() != 0 {
		t.Fatal("late callback resurrected the release")
	}
}

func TestN5RecoveryMissingConfirmation(t *testing.T) {
	var attempts atomic.Int32
	cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == recoveryPath {
			w.Header().Set("Location", recoveryPath+"/1")
			w.WriteHeader(201)
			return
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	})
	c := recoveryClient(t, cfg)
	sid := recoverableGrant(t, c, true)
	resource := c.Resource(sid)
	if c.STR(t.Context(), sid, 1) == nil || c.Active(sid) {
		t.Fatal("refused release reported as complete")
	}
	fresh := recoveryClient(t, cfg)
	if fresh.Restore(sid, resource) {
		t.Fatal("stale checkpoint reclaimed refused release")
	}
	fresh.RetryPending(t.Context(), 8)
	if fresh.PendingDeletes() != 0 || attempts.Load() != 2 || recoveryClient(t, cfg).Restore(sid, resource) {
		t.Fatal("unconfirmed grant left behind")
	}
}

// A failed callback must be retryable. Keep the original UE checkpoint
// throughout, even across a process restart while the PCF awaits its ACK.
func TestN5RecoveryTerminationRequiresDurableRelease(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart-before-retry=%t", restart), func(t *testing.T) {
			cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != recoveryPath {
					t.Error("sent a delete for PCF-terminated resource")
				}
				w.Header().Set("Location", recoveryPath+"/1")
				w.WriteHeader(201)
			})
			c := recoveryClient(t, cfg)
			sid := recoverableGrant(t, c, true)
			resource := c.Resource(sid)
			terminate := func(want int) {
				t.Helper()
				rec := httptest.NewRecorder()
				c.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/n5/"+sid+"/terminate", strings.NewReader("{}")))
				if rec.Code != want || c.Active(sid) {
					t.Fatalf("status=%d active=%v, want %d and inactive", rec.Code, c.Active(sid), want)
				}
			}
			if err := os.Rename(cfg.RecoveryDir, cfg.RecoveryDir+".lost"); err != nil {
				t.Fatal(err)
			}
			terminate(http.StatusServiceUnavailable)
			if c.PendingDeletes() != 1 || c.RecoveryStats().Errors == 0 {
				t.Fatal("lost retry after storage failure")
			}
			if err := os.Rename(cfg.RecoveryDir+".lost", cfg.RecoveryDir); err != nil {
				t.Fatal(err)
			}
			if restart {
				c = recoveryClient(t, cfg)
				if c.RecoveryStats().Loaded != 1 {
					t.Fatal("original grant was not on disk")
				}
				// The restarted process knows only what was on disk. The
				// callback retry must retire even a reclaimed registration.
				if !c.Restore(sid, resource) {
					t.Fatal("pre-retry checkpoint was not reclaimed")
				}
			}
			terminate(http.StatusNoContent)
			terminate(http.StatusNoContent)
			if c.PendingDeletes() != 0 {
				t.Fatal("acknowledged termination retained work")
			}
			fresh := recoveryClient(t, cfg)
			if fresh.Restore(sid, resource) || fresh.Sessions() != 0 {
				t.Fatal("old checkpoint revived acknowledged termination")
			}
		})
	}
}

func TestN5RecoveryTerminationBeforeGrant(t *testing.T) {
	var holder atomic.Pointer[Client]
	cfg := recoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != recoveryPath {
			t.Error("unexpected delete")
			w.WriteHeader(400)
			return
		}
		var body AppSessionContext
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AscReqData == nil {
			t.Error("missing create")
			w.WriteHeader(400)
			return
		}
		rec := httptest.NewRecorder()
		holder.Load().Handler().ServeHTTP(rec, httptest.NewRequest("POST", body.AscReqData.NotifURI+"/terminate", strings.NewReader("{}")))
		if rec.Code != 503 {
			t.Error("acknowledged termination before grant was known")
		}
		w.Header().Set("Location", recoveryPath+"/early")
		w.WriteHeader(201)
	})
	client := recoveryClient(t, cfg)
	holder.Store(client)
	if _, res, err := client.AAR(t.Context(), &rx.AAR{Signalling: true}); err != nil || res.Success() {
		t.Fatalf("early termination: %v", err)
	}
	if client.Sessions() != 0 || recoveryClient(t, cfg).Sessions() != 0 {
		t.Fatal("early termination left a grant behind")
	}
}
