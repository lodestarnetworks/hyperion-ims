package tas

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

const (
	bsfKnown   = "001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
	bsfUnknown = "001010000000999@ims.mnc001.mcc001.3gppnetwork.org"
)

// bsfServer is a BSF whose HSS knows bsfKnown only, counting the vectors
// it is asked for.
func bsfServer(t *testing.T) (*TAS, *atomic.Int64) {
	t.Helper()
	c := config.Default()
	c.ApplyDefaults()
	store, err := OpenStore(filepath.Join(t.TempDir(), "services.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &TAS{Env: core.NewEnv(c, slog.New(slog.DiscardHandler), nil, events.NewBus(16), nil), Store: store}
	s.ut.init()
	var calls atomic.Int64
	vector := func(impi string) ([]byte, []byte, []byte, []byte, error) {
		calls.Add(1)
		if impi != bsfKnown {
			return nil, nil, nil, nil, errors.New("HSS: DIAMETER_ERROR_USER_UNKNOWN")
		}
		return randomBytes(32), randomBytes(8), randomBytes(16), randomBytes(16), nil
	}
	s.UtBackend.Vector = func(ctx context.Context, impi string) ([]byte, []byte, []byte, []byte, error) { return vector(impi) }
	return s, &calls
}

func bsfGet(s *TAS, source, user, nonce string, extra ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = source
	v := fmt.Sprintf(`Digest username="%s", realm="%s", uri="/", nonce="%s", response=""`, user, s.Cfg().TAS.Ut.BSFHost, nonce)
	for _, e := range extra {
		v += ", " + e
	}
	req.Header.Set("Authorization", v)
	rec := httptest.NewRecorder()
	s.UtHandler().ServeHTTP(rec, req)
	return rec
}

func bsfNonce(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	a, err := sip.ParseAuth(rec.Header().Get("WWW-Authenticate"))
	if rec.Code != http.StatusUnauthorized || err != nil || a.Get("nonce") == "" {
		t.Fatalf("not a bootstrapping challenge: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	return a.Get("nonce")
}

// TestBSFChallengeReuseAndUnknownIdentity (TAS-05): repeated bootstrapping
// requests for one IMPI get its pending challenge instead of a vector
// each, and an IMPI the HSS does not know is answered exactly as a known
// one is, also when the challenge is answered.
func TestBSFChallengeReuseAndUnknownIdentity(t *testing.T) {
	s, calls := bsfServer(t)
	nonces := map[string]string{}
	for _, user := range []string{bsfKnown, bsfUnknown} {
		for i := 0; i < 50; i++ {
			rec := bsfGet(s, "192.0.2.10:4000", user, "")
			n := bsfNonce(t, rec)
			if prev := nonces[user]; prev != "" && prev != n {
				t.Fatalf("%s: a new challenge for request %d while one was pending", user, i)
			}
			nonces[user] = n
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("%d vectors asked of the HSS for 100 requests, want 2", got)
	}
	// Answering either challenge wrongly reads the same.
	for _, user := range []string{bsfKnown, bsfUnknown} {
		rec := bsfGet(s, "192.0.2.10:4000", user, nonces[user], `algorithm=AKAv1-MD5`, `qop=auth-int`, `nc=00000001`, `cnonce="abc"`)
		if rec.Code != http.StatusForbidden || !bytes.Contains(rec.Body.Bytes(), []byte("authentication failed")) {
			t.Fatalf("%s: wrong answer: %d %s", user, rec.Code, rec.Body)
		}
	}
}

// TestBSFVectorLimits (TAS-05): vectors asked of the HSS are bounded per
// client address, per IMPI, in all and at once.
func TestBSFVectorLimits(t *testing.T) {
	s, calls := bsfServer(t)
	refused := 0
	for i := 0; i < 50; i++ {
		rec := bsfGet(s, "192.0.2.20:4000", fmt.Sprintf("00101000009%04d@ims.mnc001.mcc001.3gppnetwork.org", i), "")
		if rec.Code == http.StatusServiceUnavailable {
			refused++
		}
	}
	// The allowance refills at bsfSourceRate while the loop runs.
	if got := calls.Load(); got < int64(bsfSourceBurst) || got > int64(bsfSourceBurst)+2 || refused != 50-int(got) {
		t.Fatalf("one address: %d vectors, %d refused", got, refused)
	}
	// One IMPI from many addresses, its challenge answered wrongly each
	// time so that none is pending.
	calls.Store(0)
	for i := 0; i < 10; i++ {
		src := fmt.Sprintf("198.51.100.%d:4000", i+1)
		rec := bsfGet(s, src, bsfKnown, "")
		if rec.Code == http.StatusServiceUnavailable {
			continue
		}
		bsfGet(s, src, bsfKnown, bsfNonce(t, rec), `algorithm=AKAv1-MD5`, `qop=auth-int`, `nc=00000001`, `cnonce="abc"`)
	}
	if got := calls.Load(); got != int64(bsfIMPIBurst) {
		t.Fatalf("one IMPI: %d vectors, want %v", got, bsfIMPIBurst)
	}
	// Many addresses and identities: the overall rate.
	calls.Store(0)
	for i := 0; i < 200; i++ {
		bsfGet(s, fmt.Sprintf("203.0.113.%d:4000", i%250+1), fmt.Sprintf("00101000001%04d@ims.mnc001.mcc001.3gppnetwork.org", i), "")
	}
	if got := calls.Load(); got > int64(bsfGlobalBurst)+5 {
		t.Fatalf("all clients: %d vectors for 200 requests at once", got)
	}

	// At once: requests waiting for the HSS.
	s2, _ := bsfServer(t)
	release := make(chan struct{})
	var waiting sync.WaitGroup
	s2.UtBackend.Vector = func(ctx context.Context, impi string) ([]byte, []byte, []byte, []byte, error) {
		waiting.Done()
		<-release
		return nil, nil, nil, nil, errors.New("no")
	}
	waiting.Add(bsfMaxInflight)
	var done sync.WaitGroup
	for i := 0; i < bsfMaxInflight; i++ {
		done.Add(1)
		go func() {
			defer done.Done()
			bsfGet(s2, fmt.Sprintf("192.0.2.%d:4000", 100+i), fmt.Sprintf("00101000002%04d@ims.mnc001.mcc001.3gppnetwork.org", i), "")
		}()
	}
	waiting.Wait()
	if rec := bsfGet(s2, "192.0.2.200:4000", bsfKnown, ""); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("a request while %d wait for the HSS: %d", bsfMaxInflight, rec.Code)
	}
	close(release)
	done.Wait()
}

// TestBSFResynchronisation (TAS-05): an AUTS answer to a challenge brings
// a new one from the HSS, which is given RAND||AUTS.
func TestBSFResynchronisation(t *testing.T) {
	s, _ := bsfServer(t)
	var got []byte
	s.UtBackend.Resync = func(ctx context.Context, impi string, data []byte) ([]byte, []byte, []byte, []byte, error) {
		got = data
		return randomBytes(32), randomBytes(8), randomBytes(16), randomBytes(16), nil
	}
	first := bsfNonce(t, bsfGet(s, "192.0.2.30:4000", bsfKnown, ""))
	auts := randomBytes(14)
	rec := bsfGet(s, "192.0.2.30:4000", bsfKnown, first, `algorithm=AKAv1-MD5`, `auts="`+base64.StdEncoding.EncodeToString(auts)+`"`)
	second := bsfNonce(t, rec)
	rnd, _ := base64.StdEncoding.DecodeString(first)
	if second == first || !bytes.Equal(got, append(rnd[:16:16], auts...)) {
		t.Fatalf("resynchronisation: new nonce %v, HSS given %x", second != first, got)
	}
	// The next plain request gets the resynchronised challenge.
	if again := bsfNonce(t, bsfGet(s, "192.0.2.30:4000", bsfKnown, "")); again != second {
		t.Fatal("the resynchronised challenge was not kept for the IMPI")
	}
}
