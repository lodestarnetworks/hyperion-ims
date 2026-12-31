package tas

import (
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestUtChallengesKeepNoState (TAS-04): challenging requests without
// valid credentials leaves nothing behind, and a nonce is good only for
// the algorithm and protocol it was issued for, and only while fresh.
func TestUtChallengesKeepNoState(t *testing.T) {
	c := config.Default()
	c.ApplyDefaults()
	store, err := OpenStore(filepath.Join(t.TempDir(), "services.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &TAS{Env: core.NewEnv(c, slog.New(slog.DiscardHandler), nil, events.NewBus(16), nil), Store: store}
	s.ut.init()
	h := s.UtHandler()
	var nonce string
	for i := 0; i < 10000; i++ {
		req := httptest.NewRequest(http.MethodGet, "/simservs.ngn.etsi.org/users/x/simservs.xml", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", rec.Code)
		}
		a, err := sip.ParseAuth(rec.Header().Get("WWW-Authenticate"))
		if err != nil || a.Get("nonce") == "" {
			t.Fatalf("challenge %q", rec.Header().Get("WWW-Authenticate"))
		}
		nonce = a.Get("nonce")
	}
	s.ut.mu.Lock()
	kept := len(s.ut.nonces)
	s.ut.mu.Unlock()
	if kept != 0 {
		t.Fatalf("%d nonces kept for unauthenticated requests", kept)
	}

	plain, _ := nafProtocol(nil)
	now := time.Now()
	if _, ok := openNAFNonce(nonce, now, "MD5", plain); !ok {
		t.Fatal("the issued nonce does not open")
	}
	other := plain
	other[4] ^= 1
	for _, tc := range []struct {
		name     string
		nonce    string
		at       time.Time
		alg      string
		protocol [5]byte
	}{
		{"another algorithm", nonce, now, "SHA-256", plain},
		{"another protocol", nonce, now, "MD5", other},
		{"stale", nonce, now.Add(nafNonceLife + time.Second), "MD5", plain},
		{"altered", strings.Replace(nonce, nonce[:2], "ff", 1), now, "MD5", plain},
		{"not hex", "zz" + nonce[2:], now, "MD5", plain},
		{"unknown algorithm", nonce, now, "", plain},
	} {
		if _, ok := openNAFNonce(tc.nonce, tc.at, tc.alg, tc.protocol); ok {
			t.Errorf("%s: nonce accepted", tc.name)
		}
	}
}

// TestUtServerBounds (TAS-04): the Ut servers drop slow and idle clients
// and bound request headers.
func TestUtServerBounds(t *testing.T) {
	srv := utServer("127.0.0.1:0", nil)
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.WriteTimeout == 0 || srv.IdleTimeout == 0 || srv.MaxHeaderBytes == 0 {
		t.Fatalf("Ut server without bounds: %+v", srv)
	}
}

// A handset may start bootstrapping as soon as Start returns. Use an
// ephemeral port so this checks the listener of this instance only.
func TestUtReadyAtStart(t *testing.T) {
	c := config.Default()
	c.ApplyDefaults()
	c.Data.Dir = t.TempDir()
	c.TAS.Ut.Listen = "127.0.0.1:0"
	c.TAS.BuiltinVoice = new(bool)
	s, err := New(core.NewEnv(c, slog.New(slog.DiscardHandler), nil, events.NewBus(16), nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if s.utSrv == nil || s.utSrv.Addr == c.TAS.Ut.Listen {
		t.Fatal("Ut did not report a bound listener at startup")
	}
	conn, err := net.DialTimeout("tcp", s.utSrv.Addr, time.Second)
	if err != nil {
		t.Fatalf("Ut not listening at startup: %v", err)
	}
	conn.Close()
}
