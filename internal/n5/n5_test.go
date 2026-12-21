package n5

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

// fakePCF answers Npcf_PolicyAuthorization over HTTP/2 without TLS, as an
// Open5GS or free5GC PCF does.
type fakePCF struct {
	mu       sync.Mutex
	created  []AppSessionContext
	patched  int
	deleted  int
	protos   []string
	notifyTo string
	refuse   bool
}

func startPCF(t *testing.T, f *fakePCF) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions", func(w http.ResponseWriter, r *http.Request) {
		var asc AppSessionContext
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &asc)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.protos = append(f.protos, r.Proto)
		if f.refuse {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"status":403,"cause":"REQUESTED_SERVICE_NOT_AUTHORIZED"}`))
			return
		}
		f.created = append(f.created, asc)
		if asc.AscReqData != nil {
			f.notifyTo = asc.AscReqData.NotifURI
		}
		w.Header().Set("Location", "/npcf-policyauthorization/v1/app-sessions/s1")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(asc)
	})
	mux.HandleFunc("PATCH /npcf-policyauthorization/v1/app-sessions/s1", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.patched++
		f.mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions/s1/delete", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.deleted++
		f.mu.Unlock()
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /nbsf-management/v1/pcfBindings", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ipv4Addr") != "10.45.0.7" {
			w.WriteHeader(404)
			return
		}
		host, port, _ := net.SplitHostPort(r.Host)
		_, _ = w.Write([]byte(`{"pcfIpEndPoints":[{"ipv4Address":"` + host + `","port":` + port + `}]}`))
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
	return "http://" + ln.Addr().String()
}

func TestPolicyAuthorization(t *testing.T) {
	f := &fakePCF{}
	base := startPCF(t, f)
	c := New(Config{BSF: base, NotifyURI: "http://127.0.0.1:1"}, nil)
	notifyAddr, err := c.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	c.Configure(Config{BSF: base, NotifyURI: "http://" + notifyAddr.String()})
	var aborted, reauth sync.WaitGroup
	aborted.Add(1)
	reauth.Add(1)
	var gotActs []uint32
	c.OnAbort = func(sid string, cause uint32) { aborted.Done() }
	c.OnReAuth = func(sid string, acts []uint32) { gotActs = acts; reauth.Done() }
	ctx := context.Background()
	media := []rx.MediaComponent{{Number: 1, Type: 0, MaxUL: 49000, MaxDL: 49000, Status: rx.FlowEnabled,
		Flows: []rx.Flow{{Number: 1, Descriptions: []string{"permit out 17 from 10.9.0.1 40000 to 10.45.0.7 5000", "permit in 17 from 10.45.0.7 5000 to 10.9.0.1 40000"}},
			{Number: 2, Descriptions: []string{"permit out 17 from 10.9.0.1 40001 to 10.45.0.7 5001"}, Usage: 1}},
		CodecData: []string{"uplink\noffer\nm=audio 5000 RTP/AVP 96"}}}
	// The UE's PCF is found through the BSF; the session is made over HTTP/2.
	sid, res, err := c.AAR(ctx, &rx.AAR{UE: netip.MustParseAddr("10.45.0.7"), Subscriber: "tel:+447700900101", ICID: "icid-1", Media: media})
	if err != nil || !res.Success() || sid == "" {
		t.Fatalf("create: %v %+v %q", err, res, sid)
	}
	f.mu.Lock()
	asc := f.created[0].AscReqData
	proto := f.protos[0]
	f.mu.Unlock()
	if proto != "HTTP/2.0" {
		t.Fatalf("the PCF was reached over %s, not HTTP/2", proto)
	}
	mc := asc.MedComponents["1"]
	if asc.UEIPv4 != "10.45.0.7" || asc.GPSI != "msisdn-447700900101" || asc.AFChargID != "icid-1" || asc.DNN != "ims" ||
		mc.MedType != "AUDIO" || mc.MarBwUl != "49 Kbps" || len(mc.MedSubComps["1"].FDescs) != 2 || mc.MedSubComps["2"].FlowUsage != "RTCP" ||
		!strings.HasSuffix(asc.NotifURI, "/n5/"+sid) {
		t.Fatalf("app session sent: %+v %+v", asc, mc)
	}
	// An update patches the session.
	if _, res, err := c.AAR(ctx, &rx.AAR{SessionID: sid, UE: netip.MustParseAddr("10.45.0.7"), Media: media, Update: true}); err != nil || !res.Success() {
		t.Fatalf("update: %v %+v", err, res)
	}
	// The PCF's notifications reach the P-CSCF as Rx ones.
	post := func(path, body string) {
		resp, err := http.Post(asc.NotifURI+path, "application/json", strings.NewReader(body))
		if err != nil || resp.StatusCode != 204 {
			t.Fatalf("notify %s: %v %v", path, err, resp)
		}
		resp.Body.Close()
	}
	post("/notify", `{"evNotifs":[{"event":"FAILED_RESOURCES_ALLOCATION"}]}`)
	reauth.Wait()
	if len(gotActs) != 1 || gotActs[0] != 9 {
		t.Fatalf("actions: %v", gotActs)
	}
	post("/terminate", `{"termCause":"PDU_SESSION_TERMINATION","resUri":"x"}`)
	done := make(chan struct{})
	go func() { aborted.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("termination not passed on")
	}
	// A new session, then its end deletes it at the PCF.
	sid2, _, _ := c.AAR(ctx, &rx.AAR{UE: netip.MustParseAddr("10.45.0.7"), Media: media})
	if err := c.STR(ctx, sid2, 1); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	patched, deleted := f.patched, f.deleted
	f.mu.Unlock()
	if patched != 1 || deleted != 1 || c.Sessions() != 0 {
		t.Fatalf("patched %d deleted %d sessions %d", patched, deleted, c.Sessions())
	}
	// A refusal is an Rx-style failure; an unknown UE has no PCF.
	f.mu.Lock()
	f.refuse = true
	f.mu.Unlock()
	if _, res, err := c.AAR(ctx, &rx.AAR{UE: netip.MustParseAddr("10.45.0.7"), Media: media}); err != nil || res.Success() || res.Code != 5063 {
		t.Fatalf("refused: %v %+v", err, res)
	}
	if _, _, err := c.AAR(ctx, &rx.AAR{UE: netip.MustParseAddr("10.45.0.99"), Media: media}); err == nil {
		t.Fatal("a UE the BSF does not know got a PCF")
	}
}
