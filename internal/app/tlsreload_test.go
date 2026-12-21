package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// writeCert writes a self-signed certificate and key and returns its
// serial number.
func writeCert(t *testing.T, dir string, serial int64) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "voice.example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"voice.example.org"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	// Each file replaced in one step, as a renewal job does.
	for name, block := range map[string]*pem.Block{"cert.pem": {Type: "CERTIFICATE", Bytes: der}, "key.pem": {Type: "EC PRIVATE KEY", Bytes: kb}} {
		tmp := filepath.Join(dir, "."+name)
		if err := os.WriteFile(tmp, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return big.NewInt(serial).Text(16)
}

// TestCertificateReload: a TLS listener serves a renewed certificate after
// a reload, without a restart, and keeps the one in use when the files
// are unreadable. On the edge proxy the certificate is renewed every two months
// by a job that used to tell Kamailio to reload it.
func TestCertificateReload(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 0x1001)
	hss := &fakeHSS{}
	hss.start(t)
	a, _ := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "p-tls", Proto: "tls", Address: "127.0.0.1:25061",
			TLSCert: filepath.Join(dir, "cert.pem"), TLSKey: filepath.Join(dir, "key.pem")})
		cfg.PCSCF.Listeners = []string{"p", "p-tls"}
	})
	served := func() string {
		t.Helper()
		conn, err := tls.Dial("tcp", "127.0.0.1:25061", &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("TLS: %v", err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Text(16)
	}
	if got := served(); got != "1001" {
		t.Fatalf("serial %s served at first", got)
	}
	writeCert(t, dir, 0x1002)
	if got := served(); got != "1001" {
		t.Fatalf("serial %s served before the reload", got)
	}
	a.ReloadCertificates()
	if got := served(); got != "1002" {
		t.Fatalf("serial %s served after the reload", got)
	}
	// A broken pair: the certificate in use stays.
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.ReloadCertificates()
	if got := served(); got != "1002" {
		t.Fatalf("serial %s served after a failed reload", got)
	}
}
