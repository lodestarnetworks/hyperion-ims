package routing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestRoutingHook(t *testing.T) {
	var mu sync.Mutex
	var lastReq HookRequest
	answer := `{"action":"route","trunks":["carrier"],"number":"441234567890","record":true,"headers":[{"op":"set","name":"X-Route","value":"hook"}]}`
	slow := false
	set := func(a string, s bool) { mu.Lock(); answer, slow = a, s; mu.Unlock() }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sig, ts := r.Header.Get("X-Hyperion-Signature"), r.Header.Get("X-Hyperion-Timestamp")
		m := hmac.New(sha256.New, []byte("s3cret"))
		m.Write([]byte(ts + "." + string(b)))
		if sig != "sha256="+hex.EncodeToString(m.Sum(nil)) {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		_ = json.Unmarshal(b, &lastReq)
		a, s := answer, slow
		mu.Unlock()
		if s {
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = w.Write([]byte(a))
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Enabled: true, Address: "192.0.2.1"}}
	cfg.Routing.Rules = []config.Rule{{ID: "all", Enabled: true, Action: "route", Trunks: []string{"carrier"}}}
	cfg.Routing.Hook = config.RouteHook{URL: srv.URL, Secret: "s3cret", Timeout: config.D(100 * time.Millisecond)}
	cfg.ApplyDefaults()
	e := New(cfg, nil)
	var outcomes []string
	e.HookResult = func(o string, err error) { outcomes = append(outcomes, o) }
	q := &Request{Direction: "originating", Method: "INVITE", Number: "441234000000", From: "tel:+447700900101", When: time.Now()}
	d := e.Decide(q)
	mu.Lock()
	asked := lastReq
	mu.Unlock()
	if !d.Hook || d.Action != "route" || d.Number != "441234567890" || !d.Record || len(d.Headers) != 1 || asked.Number != "441234000000" {
		t.Fatalf("hook decision: %+v (asked %+v)", d, asked)
	}
	// continue: the rules decide.
	set(`{"action":"continue"}`, false)
	if d := e.Decide(q); d.Hook || d.Rule == nil || d.Rule.ID != "all" {
		t.Fatalf("continue: %+v", d)
	}
	// A trunk the configuration lacks is an error: the rules decide.
	set(`{"action":"route","trunks":["nowhere"]}`, false)
	if d := e.Decide(q); d.Hook || d.Rule == nil {
		t.Fatalf("bad trunk: %+v", d)
	}
	// Too slow: the rules, or a refusal when so configured.
	set(`{"action":"reject","code":486}`, true)
	if d := e.Decide(q); d.Hook {
		t.Fatalf("slow hook decided: %+v", d)
	}
	cfg.Routing.Hook.OnError = "reject"
	e2 := New(cfg, nil)
	if d := e2.Decide(q); d.Action != "reject" || d.Code != 503 {
		t.Fatalf("slow hook with on_error reject: %+v", d)
	}
	// Emergency calls never ask.
	set(`{"action":"reject","code":486}`, false)
	before := len(outcomes)
	if d := e.Decide(&Request{Direction: "originating", Number: "999", Emergency: true}); d.Hook || len(outcomes) != before {
		t.Fatalf("an emergency call asked the webhook: %+v", d)
	}
	if outcomes[0] != "decided" || outcomes[1] != "continue" || outcomes[2] != "error" {
		t.Fatalf("outcomes: %v", outcomes)
	}
}
