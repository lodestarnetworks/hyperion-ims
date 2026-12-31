package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

func TestN5RecoveryAcrossAppRestart(t *testing.T) {
	const collection = "/npcf-policyauthorization/v1/app-sessions"
	var creates, deletes atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+collection, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", fmt.Sprintf("%s/%d", collection, creates.Add(1)))
		w.WriteHeader(201)
	})
	mux.HandleFunc("POST "+collection+"/{id}/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "2" {
			t.Error("released registration policy")
		}
		deletes.Add(1)
		w.WriteHeader(204)
	})
	srv := httptest.NewUnstartedServer(mux)
	proto := new(http.Protocols)
	proto.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = proto
	srv.Start()
	defer srv.Close()
	dir := t.TempDir()
	setup := func(cfg *config.Config) {
		cfg.Data.Dir = dir
		cfg.PCSCF.Subscribe = false
		cfg.PCSCF.Rx = config.Rx{Enabled: true, SignallingAAR: true, Interface: "n5", PCF: srv.URL,
			NotifyListen: "127.0.0.1:0", NotifyURI: "http://127.0.0.1", N5Recovery: true, N5RecoveryLimit: 4}
	}
	var sid string
	if !t.Run("checkpoint", func(t *testing.T) {
		hss := &fakeHSS{}
		hss.start(t)
		a, newUE := startIMS(t, hss, setup)
		ue := newUE("001010000000001")
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if err := ue.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		for {
			users := a.P.UEs("")
			if len(users) == 1 && users[0].RxSession != "" {
				sid = users[0].RxSession
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("no registration policy")
			case <-time.After(10 * time.Millisecond):
			}
		}
		if _, res, err := a.P.N5.AAR(ctx, &rx.AAR{}); err != nil || !res.Success() {
			t.Fatalf("orphan grant: %v", err)
		}
		next := *a.Env.Cfg()
		next.Data.Dir = t.TempDir()
		if _, err := a.Apply(&next); err == nil {
			t.Fatal("moved recovery directory on reload")
		}
	}) {
		return
	}
	t.Run("restart", func(t *testing.T) {
		hss := &fakeHSS{}
		hss.start(t)
		a, _ := startIMS(t, hss, setup)
		stats := a.P.N5.RecoveryStats()
		if stats.Loaded != 2 || stats.Claimed != 1 || !a.P.N5.Active(sid) || creates.Load() != 2 {
			t.Fatalf("incorrect recovery: %+v", stats)
		}
		before, ok := a.SetMaintenance(true, a.Maintenance().Expected, "lab")
		if !ok || before.Quiet || !before.N5Enabled || before.N5Sessions != 2 || before.N5Creates != 0 || before.N5Deletes != 1 {
			t.Fatal("maintenance missed an abandoned reservation")
		}
		a.P.N5.RetryPending(t.Context(), 8)
		if after := a.Maintenance(); !after.Quiet || after.N5Sessions != 1 || after.N5Deletes != 0 {
			t.Fatal("maintenance confused a registration with pending release")
		}
		if a.P.N5.PendingDeletes() != 0 || deletes.Load() != 1 || !a.P.N5.Active(sid) {
			t.Fatal("reconciliation lost registration or left media")
		}
	})
}

func TestN5RecoveryStartupGuard(t *testing.T) {
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.SCSCF.Enabled, cfg.ICSCF.Enabled = false, false
	cfg.PCSCF.Rx = config.Rx{Enabled: true, Interface: "n5", N5Recovery: true, PCF: "https://pcf.test"}
	dir := filepath.Join(cfg.Data.Dir, "n5-reservations")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Start(t.Context()); err == nil || !strings.Contains(err.Error(), "N5 recovery") {
		t.Fatalf("startup did not reject corrupt journal: %v", err)
	}
}
