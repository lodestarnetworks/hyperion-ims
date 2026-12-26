package pg

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer is a PostgreSQL server, or something posing as one, that logs
// a client in one way and records what the client sent it.
type fakeServer struct {
	t    *testing.T
	ln   net.Listener
	cert *tls.Certificate // nil: no TLS
	// auth: trust, password, md5, scram, scram-plus, or scram-no-final (it
	// does not know the password and skips the proof it cannot make).
	auth     string
	password string
	// bindTo is the certificate the server computes the channel binding
	// from: its own unless a relay sits in front of it.
	bindTo []byte

	mu   sync.Mutex
	sent []string // password messages, and SASL mechanism and GS2 headers
}

func newFakeServer(t *testing.T, cert *tls.Certificate, auth string, bindTo []byte) *fakeServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{t: t, ln: ln, cert: cert, auth: auth, password: "s3cret", bindTo: bindTo}
	if bindTo == nil && cert != nil {
		f.bindTo = cert.Certificate[0]
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(nc)
		}
	}()
	// Whatever the host, connections go to this server.
	old := dial
	dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	t.Cleanup(func() { dial = old })
	return f
}

func (f *fakeServer) record(s string) {
	f.mu.Lock()
	f.sent = append(f.sent, s)
	f.mu.Unlock()
}

func (f *fakeServer) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...)
}

func writeMsg(w io.Writer, typ byte, parts ...[]byte) {
	n := 4
	for _, p := range parts {
		n += len(p)
	}
	b := []byte{typ}
	b = binary.BigEndian.AppendUint32(b, uint32(n))
	for _, p := range parts {
		b = append(b, p...)
	}
	_, _ = w.Write(b)
}

func authMsg(code uint32, data ...byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, code), data...)
}

func readMsg(r *bufio.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	b := make([]byte, binary.BigEndian.Uint32(h[1:])-4)
	_, err := io.ReadFull(r, b)
	return h[0], b, err
}

func (f *fakeServer) serve(nc net.Conn) {
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	var conn net.Conn = nc
	r := bufio.NewReader(conn)
	readStartup := func() uint32 {
		var h [8]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return 0
		}
		rest := make([]byte, binary.BigEndian.Uint32(h[:4])-8)
		if _, err := io.ReadFull(r, rest); err != nil {
			return 0
		}
		return binary.BigEndian.Uint32(h[4:])
	}
	code := readStartup()
	if code == 80877103 {
		if f.cert == nil {
			_, _ = conn.Write([]byte("N"))
		} else {
			_, _ = conn.Write([]byte("S"))
			tc := tls.Server(nc, &tls.Config{Certificates: []tls.Certificate{*f.cert}})
			if tc.Handshake() != nil {
				return
			}
			conn, r = tc, bufio.NewReader(tc)
		}
		code = readStartup()
	}
	if code != 196608 {
		return
	}
	ok := func() {
		writeMsg(conn, 'R', authMsg(0))
		writeMsg(conn, 'Z', []byte("I"))
		for {
			if typ, _, err := readMsg(r); err != nil || typ == 'X' {
				return
			}
		}
	}
	switch f.auth {
	case "trust":
		ok()
	case "password", "md5":
		if f.auth == "password" {
			writeMsg(conn, 'R', authMsg(3))
		} else {
			writeMsg(conn, 'R', authMsg(5, 1, 2, 3, 4))
		}
		typ, b, err := readMsg(r)
		if err != nil || typ != 'p' {
			return
		}
		f.record("password " + strings.TrimRight(string(b), "\x00"))
		ok()
	case "scram", "scram-plus", "scram-no-final":
		mechs := "SCRAM-SHA-256\x00\x00"
		if f.auth == "scram-plus" {
			mechs = "SCRAM-SHA-256-PLUS\x00" + mechs
		}
		writeMsg(conn, 'R', authMsg(10, []byte(mechs)...))
		typ, b, err := readMsg(r)
		if err != nil || typ != 'p' {
			return
		}
		mech, rest, _ := strings.Cut(string(b), "\x00")
		first := rest[4:]
		cbflag, rest, _ := strings.Cut(first, ",")
		authzid, bare, _ := strings.Cut(rest, ",")
		gs2 := cbflag + "," + authzid + ","
		f.record(mech + " " + gs2)
		var cbind []byte
		switch {
		case mech == "SCRAM-SHA-256-PLUS" && cbflag == "p=tls-server-end-point" && f.bindTo != nil:
			h := sha256.Sum256(f.bindTo)
			cbind = h[:]
		case mech == "SCRAM-SHA-256" && (cbflag == "n" || cbflag == "y" && f.auth != "scram-plus"):
		default:
			writeMsg(conn, 'E', []byte("SFATAL\x00C08P01\x00Mchannel binding negotiation\x00\x00"))
			return
		}
		cnonce := strings.TrimPrefix(bare, "n=,r=")
		salt := []byte("0123456789abcdef")
		serverFirst := "r=" + cnonce + "srv,s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096"
		writeMsg(conn, 'R', authMsg(11, []byte(serverFirst)...))
		typ, b, err = readMsg(r)
		if err != nil || typ != 'p' {
			return
		}
		final := string(b)
		i := strings.LastIndex(final, ",p=")
		withoutProof, proof64 := final[:i], final[i+3:]
		if f.auth == "scram-no-final" {
			ok()
			return
		}
		wantC := "c=" + base64.StdEncoding.EncodeToString(append([]byte(gs2), cbind...)) + ","
		if !strings.HasPrefix(withoutProof, wantC) {
			writeMsg(conn, 'E', []byte("SFATAL\x0028P01\x00Mchannel binding does not match\x00\x00"))
			return
		}
		salted, _ := pbkdf2.Key(sha256.New, f.password, salt, 4096, 32)
		authMessage := []byte(bare + "," + serverFirst + "," + withoutProof)
		clientKey := mac(salted, []byte("Client Key"))
		stored := sha256.Sum256(clientKey)
		sig := mac(stored[:], authMessage)
		proof, _ := base64.StdEncoding.DecodeString(proof64)
		for i := range proof {
			proof[i] ^= sig[i%len(sig)]
		}
		if got := sha256.Sum256(proof); !hmac.Equal(got[:], stored[:]) {
			writeMsg(conn, 'E', []byte("SFATAL\x0028P01\x00Mpassword authentication failed\x00\x00"))
			return
		}
		serverSig := mac(mac(salted, []byte("Server Key")), authMessage)
		writeMsg(conn, 'R', authMsg(12, []byte("v="+base64.StdEncoding.EncodeToString(serverSig))...))
		ok()
	}
}

func mac(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// testCert is a self-signed certificate for db.example.test, and the file
// holding it as a CA.
func testCert(t *testing.T) (*tls.Certificate, string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "db.example.test"}, DNSNames: []string{"db.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, ca
}

// TestLoginNeedsAVerifiedServer: the account directory says who may make
// calls, so whoever answers for the database must prove it is the
// database before the node sends it a password or believes its rows.
func TestLoginNeedsAVerifiedServer(t *testing.T) {
	cert, ca := testCert(t)
	for _, c := range []struct {
		name, host, auth                   string
		tls                                bool
		sslmode, root, requireAuth, cbMode string
		want                               string // "" to log in, else part of the error
		sent                               string // what the server must have received, if anything
	}{
		{name: "by default a remote server must offer TLS", host: "db.example.test", auth: "password", want: "does not offer TLS"},
		{name: "by default its certificate is checked", host: "db.example.test", auth: "password", tls: true, want: "sslrootcert"},
		{name: "a verified server may ask for the password", host: "db.example.test", auth: "password", tls: true, root: ca, sent: "password s3cret"},
		{name: "a verified server may let the node in", host: "db.example.test", auth: "trust", tls: true, root: ca},
		{name: "no password in cleartext to a server that is not verified", host: "db.example.test", auth: "password", tls: true, sslmode: "require", want: "require_auth=password"},
		{name: "no MD5 to a server that is not verified", host: "db.example.test", auth: "md5", tls: true, sslmode: "require", want: "require_auth=md5"},
		{name: "no trust in a server that is not verified", host: "db.example.test", auth: "trust", tls: true, sslmode: "require", want: "without a password"},
		{name: "no trust without TLS either", host: "db.example.test", auth: "trust", sslmode: "prefer", want: "without a password"},
		{name: "SCRAM is bound to the TLS connection", host: "db.example.test", auth: "scram-plus", tls: true, sslmode: "require", sent: "SCRAM-SHA-256-PLUS p=tls-server-end-point,,"},
		{name: "SCRAM over TLS without binding says it could bind", host: "db.example.test", auth: "scram", tls: true, sslmode: "require", sent: "SCRAM-SHA-256 y,,"},
		{name: "SCRAM without TLS", host: "db.example.test", auth: "scram", sslmode: "disable", sent: "SCRAM-SHA-256 n,,"},
		{name: "SCRAM must end with the server's proof", host: "db.example.test", auth: "scram-no-final", tls: true, sslmode: "require", want: "without proving"},
		{name: "channel_binding=require", host: "db.example.test", auth: "scram", tls: true, sslmode: "require", cbMode: "require", want: "channel_binding=require"},
		{name: "require_auth lets an operator allow cleartext", host: "db.example.test", auth: "password", tls: true, sslmode: "require", requireAuth: "password", sent: "password s3cret"},
		{name: "require_auth applies to verified servers too", host: "db.example.test", auth: "trust", tls: true, root: ca, requireAuth: "scram-sha-256", want: "does not allow"},
		{name: "require_auth with !", host: "db.example.test", auth: "md5", tls: true, root: ca, requireAuth: "!md5,!password", want: "does not allow"},
		{name: "a database on this host is trusted as before", host: "127.0.0.1", auth: "md5", sent: "password md5"},
		{name: "localhost too", host: "localhost", auth: "trust", tls: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var srvCert *tls.Certificate
			if c.tls {
				srvCert = cert
			}
			f := newFakeServer(t, srvCert, c.auth, nil)
			cfg := Config{Host: c.host, Port: 5432, User: "hims", Password: f.password, Database: "scscf", SSLMode: c.sslmode,
				RootCert: c.root, RequireAuth: c.requireAuth, ChannelBinding: c.cbMode, Timeout: 3 * time.Second}
			conn, err := Connect(context.Background(), cfg)
			if err == nil {
				conn.Close()
			}
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("not logged in: %v", err)
			case c.want != "" && err == nil:
				t.Fatal("logged in")
			case c.want != "" && !strings.Contains(err.Error(), c.want):
				t.Fatalf("error %q, want %q", err, c.want)
			}
			sent := f.got()
			for _, s := range sent {
				if strings.HasPrefix(s, "password") && c.sent == "" {
					t.Fatalf("the password went to the server: %q", s)
				}
			}
			if c.sent != "" && (len(sent) == 0 || !strings.HasPrefix(sent[0], c.sent)) {
				t.Fatalf("the server got %q, want %q", sent, c.sent)
			}
		})
	}
}

// TestSCRAMBindingStopsARelay: a machine on the path that relays the
// login with its own certificate gets a binding to its certificate, which
// the database refuses.
func TestSCRAMBindingStopsARelay(t *testing.T) {
	real, _ := testCert(t)
	relay, _ := testCert(t)
	// The relay shows its certificate; the database computes the binding
	// from its own.
	f := newFakeServer(t, relay, "scram-plus", real.Certificate[0])
	_, err := Connect(context.Background(), Config{Host: "db.example.test", Port: 5432, User: "hims", Password: f.password, SSLMode: "require", Timeout: 3 * time.Second})
	if err == nil {
		t.Fatal("a relayed login succeeded")
	}
	var pe *Error
	if !errors.As(err, &pe) || !strings.Contains(pe.Message, "channel binding") {
		t.Fatalf("relayed login: %v", err)
	}
}

func TestDSNSecurityDefaults(t *testing.T) {
	for dsn, want := range map[string]string{
		"postgres://hims@db.example.test/scscf":                 "verify-full",
		"postgres://hims@192.0.2.5:5432/scscf":                  "verify-full",
		"postgres://hims@localhost/scscf":                       "prefer",
		"postgres://hims@127.0.0.1/scscf":                       "prefer",
		"postgres://hims@[::1]/scscf":                           "prefer",
		"host=/var/run/postgresql user=hims":                    "disable",
		"postgres://hims@db.example.test/scscf?sslmode=require": "require",
	} {
		c, err := ParseDSN(dsn)
		if err != nil || c.sslMode() != want {
			t.Errorf("%s: %q %v, want %s", dsn, c.sslMode(), err, want)
		}
	}
	for _, dsn := range []string{
		"postgres://hims@db.example.test/scscf?require_auth=scram-sha-256&channel_binding=require",
		"user=hims require_auth=!password,!md5",
		"user=hims require_auth=password,md5,none",
	} {
		if _, err := ParseDSN(dsn); err != nil {
			t.Errorf("%s: %v", dsn, err)
		}
	}
	for _, dsn := range []string{
		"user=hims require_auth=kerberos",
		"user=hims require_auth=!password,md5",
		"user=hims channel_binding=maybe",
	} {
		if _, err := ParseDSN(dsn); err == nil {
			t.Errorf("accepted %s", dsn)
		}
	}
}
