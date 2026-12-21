package app

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// TestVoNRPolicyN5: on a 5G core the P-CSCF asks the PCF (N5, HTTP/2) for
// the signalling flows at registration and for each call's media, and
// releases them when the call ends.
func TestVoNRPolicyN5(t *testing.T) {
	var mu sync.Mutex
	var created []string // media types per session
	deleted := 0
	n := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions", func(w http.ResponseWriter, r *http.Request) {
		var asc struct {
			AscReqData struct {
				MedComponents map[string]struct {
					MedType     string `json:"medType"`
					MedSubComps map[string]struct {
						FlowUsage string `json:"flowUsage"`
					} `json:"medSubComps"`
				} `json:"medComponents"`
			} `json:"ascReqData"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &asc)
		kind := ""
		for _, mc := range asc.AscReqData.MedComponents {
			kind += mc.MedType
			for _, sc := range mc.MedSubComps {
				if sc.FlowUsage == "AF_SIGNALLING" {
					kind += "SIGNALLING"
				}
			}
		}
		mu.Lock()
		n++
		id := n
		created = append(created, kind)
		mu.Unlock()
		w.Header().Set("Location", "/npcf-policyauthorization/v1/app-sessions/"+string(rune('a'+id)))
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("PATCH /npcf-policyauthorization/v1/app-sessions/{id}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions/{id}/delete", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deleted++
		mu.Unlock()
		w.WriteHeader(204)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: mux, Protocols: p}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Rx = config.Rx{Enabled: true, SignallingAAR: true, Interface: "n5", PCF: "http://" + ln.Addr().String(),
			NotifyListen: "127.0.0.1:27781", NotifyURI: "http://127.0.0.1:27781"}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []any{alice, bob} {
		_ = u
	}
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		kinds, del := strings.Join(created, ","), deleted
		mu.Unlock()
		sig := strings.Count(kinds, "SIGNALLING")
		audio := strings.Count(kinds, "AUDIO")
		if sig >= 2 && audio >= 2 && del >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("PCF saw sessions %q and %d deletions", kinds, del)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
