package pcscf

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
)

// Deterministically exercise both sides of publication. No callback is
// allowed to leave the old policy attached, even when cleanup needs retry.
func TestN5RecoveryTerminationAtRestore(t *testing.T) {
	for _, stage := range []string{"before-publication", "after-publication", "storage-failure"} {
		t.Run(stage, func(t *testing.T) {
			const collection = "/npcf-policyauthorization/v1/app-sessions"
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != collection {
					t.Error("unexpected request to PCF")
				}
				w.Header().Set("Location", collection+"/signalling")
				w.WriteHeader(201)
			}))
			proto := new(http.Protocols)
			proto.SetUnencryptedHTTP2(true)
			srv.Config.Protocols = proto
			srv.Start()
			defer srv.Close()
			dir := t.TempDir()
			edge := func() *PCSCF {
				t.Helper()
				p, _ := mixedEdge(t)
				cfg := p.Cfg()
				cfg.Data.Dir = dir
				cfg.PCSCF.Rx.N5Recovery = true
				cfg.PCSCF.Rx.PCF = srv.URL
				p.N5 = n5.New(n5Config(cfg), nil)
				if err := p.N5.RecoveryError(); err != nil {
					t.Fatal(err)
				}
				p.N5.OnAbort = p.callbacks("n5").OnAbort
				return p
			}
			p := edge()
			u := acceptBinding(p, "[2001:db8::2]:5000", "sip:b@[2001:db8::2]:5000", "b", true)
			p.afterRegistration(u, copyUE(u), true, false)
			key := u.RxSession
			sid, ok := strings.CutPrefix(key, "n5|")
			if !ok || !p.N5.Active(sid) {
				t.Fatal("initial signalling grant missing")
			}
			file := filepath.Join(dir, "ues.json")
			if err := p.SaveFile(file); err != nil {
				t.Fatal(err)
			}
			restarted := edge()
			saved := p.checkpoint(*u)
			restored := restarted.installRestored([]savedUE{saved})
			if len(restored) != 1 || restored[0].RxSession != key || !restarted.N5.Active(sid) {
				t.Fatal("checkpoint not claimed")
			}
			owner, ok := restarted.rxMap.Load(key)
			if !ok {
				t.Fatal("missing callback owner")
			}
			// Hide the mapping to reproduce the interval between Restore
			// claiming the grant and rxMap.Store publishing its owner.
			if stage == "before-publication" {
				restarted.rxMap.Delete(key)
			}
			terminate := func(want int) {
				t.Helper()
				rec := httptest.NewRecorder()
				restarted.N5.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/n5/"+sid+"/terminate", strings.NewReader("{}")))
				if rec.Code != want {
					t.Fatalf("termination: got %d want %d", rec.Code, want)
				}
			}
			if stage == "storage-failure" {
				store := n5Config(restarted.Cfg()).RecoveryDir
				if err := os.Rename(store, store+".lost"); err != nil {
					t.Fatal(err)
				}
				terminate(503)
				if v := restarted.UEs(""); len(v) != 1 || v[0].RxSession != "" {
					t.Fatal("failed cleanup left live policy")
				}
				if err := os.Rename(store+".lost", store); err != nil {
					t.Fatal(err)
				}
			}
			terminate(204)
			if stage == "before-publication" {
				restarted.rxMap.Store(key, owner)
				restarted.recheckRestoredPolicy(restored)
			}
			if v := restarted.UEs(""); len(v) != 1 || v[0].RxSession != "" {
				t.Fatal("terminated policy still bound to UE")
			}
			if _, ok := restarted.rxMap.Load(key); ok {
				t.Fatal("retained callback ownership")
			}
			next := edge()
			if n, err := next.LoadFile(file); err != nil || n != 1 {
				t.Fatal("could not replay old UE checkpoint")
			}
			if next.UEs("")[0].RxSession != "" || next.N5.Sessions() != 0 {
				t.Fatal("old checkpoint reclaimed a terminated grant")
			}
		})
	}
}
