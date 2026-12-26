package tas

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/net/netutil"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

var nafTLS12Suites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// TS 33.220 Annex H.3, TS 33.222 §5.3: the certificate-authenticated
// NAF uses its negotiated cipher suite for both TLS 1.2 and TLS 1.3.
// The fixed ID ending in 07 is for external PSK authentication (§5.4),
// which this listener does not negotiate.
func nafProtocol(state *tls.ConnectionState) ([5]byte, bool) {
	if state == nil {
		return [5]byte{1, 0, 0, 0, 2}, true // standalone HTTP Digest
	}
	valid := false
	switch state.Version {
	case tls.VersionTLS12:
		valid = slices.Contains(nafTLS12Suites, state.CipherSuite)
	case tls.VersionTLS13:
		switch state.CipherSuite {
		case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256:
			valid = true
		}
	}
	return [5]byte{1, 0, 1, byte(state.CipherSuite >> 8), byte(state.CipherSuite)}, valid && state.HandshakeComplete
}

func (t *TAS) startUtTLS() error {
	u := t.Cfg().TAS.Ut
	if u.TLSListen == "" {
		return nil
	}
	if t.UtBackend.Certificate == nil {
		return errors.New("Ut TLS has no NAF certificate")
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CipherSuites: nafTLS12Suites,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(hello.ServerName, u.NAFHost) {
				return nil, errors.New("unrecognized NAF server name")
			}
			return t.UtBackend.Certificate(), nil
		},
	}
	ln, err := net.Listen("tcp", u.TLSListen)
	if err != nil {
		return fmt.Errorf("Ut TLS listen: %w", err)
	}
	srv := utServer(ln.Addr().String(), t.nafTLSHandler(u.NAFHost))
	srv.TLSConfig = cfg
	t.utTLSSrv = srv
	safe.Go(t.Log, "tas Ut TLS server", func() {
		if err := srv.ServeTLS(netutil.LimitListener(ln, utMaxConns), "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Log.Error("Ut TLS server failed", "addr", srv.Addr, "err", err)
			t.Emit("tas.ut", "tas", srv.Addr, "Ut TLS server failed: "+err.Error(), nil)
		}
	})
	return nil
}

func (t *TAS) nafTLSHandler(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if r.TLS == nil || !strings.EqualFold(r.TLS.ServerName, name) || !strings.EqualFold(host, name) || t.Cfg().TAS.Ut.NAFHost != name {
			http.Error(w, "unrecognized NAF identity", http.StatusMisdirectedRequest)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/simservs.ngn.etsi.org/") {
			http.NotFound(w, r)
			return
		}
		// This NAF implements GBA_ME. A client offering only other key
		// types must never receive a challenge for a key it did not offer.
		offered, supported := false, false
		for _, p := range strings.Fields(r.UserAgent()) {
			product, _, _ := strings.Cut(strings.ToLower(p), "/")
			if strings.HasPrefix(product, "3gpp-gba") {
				offered = true
				supported = supported || product == "3gpp-gba"
			}
		}
		if offered && !supported {
			w.Header().Set("Connection", "close")
			http.Error(w, "unsupported GBA mode", http.StatusForbidden)
			return
		}
		t.xcap(w, r)
	})
}
