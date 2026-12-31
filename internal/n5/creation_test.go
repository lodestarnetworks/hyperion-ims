package n5

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

// Deliver the PCF event synchronously before its creation reply. A lost
// allocation needs a deletion, an already terminated one does not.
func TestNotificationBeforeCreation(t *testing.T) {
	for _, mode := range []string{"terminate", "notify"} {
		t.Run(mode, func(t *testing.T) {
			c := New(Config{}, nil)
			notify := c.Handler()
			var deleted atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions", func(w http.ResponseWriter, r *http.Request) {
				var body AppSessionContext
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AscReqData == nil {
					t.Error("missing session")
					w.WriteHeader(400)
					return
				}
				req := httptest.NewRequest("POST", body.AscReqData.NotifURI+"/"+mode, strings.NewReader(`{"evNotifs":[{"event":"FAILED_RESOURCES_ALLOCATION"}]}`))
				rec := httptest.NewRecorder()
				notify.ServeHTTP(rec, req)
				if rec.Code != 204 || c.PendingCreates() != 1 {
					t.Error("pending event was not accepted")
				}
				w.Header().Set("Location", "/npcf-policyauthorization/v1/app-sessions/s1")
				w.WriteHeader(201)
			})
			mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions/s1/delete", func(w http.ResponseWriter, r *http.Request) {
				deleted.Add(1)
				w.WriteHeader(204)
			})
			srv := httptest.NewUnstartedServer(mux)
			proto := new(http.Protocols)
			proto.SetUnencryptedHTTP2(true)
			srv.Config.Protocols = proto
			srv.Start()
			defer srv.Close()
			c.Configure(Config{PCF: srv.URL, NotifyURI: "http://edge.example.invalid"})
			_, res, err := c.AAR(t.Context(), &rx.AAR{UE: netip.MustParseAddr("192.0.2.1"), Signalling: true})
			if err != nil || res.Success() || c.Sessions() != 0 || c.PendingCreates() != 0 || c.PendingDeletes() != 0 {
				t.Fatalf("invalid owner after early notification %v %v", res, err)
			}
			expected := int32(0)
			if mode == "notify" {
				expected = 1
			}
			if deleted.Load() != expected {
				t.Fatalf("deletes %d", deleted.Load())
			}
		})
	}
}
