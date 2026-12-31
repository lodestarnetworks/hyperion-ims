package cluster

// Cluster certificates. Nodes talk to each other over TLS 1.3 with mutual
// authentication: every node has a certificate from the cluster's own
// certificate authority, with the node's name as its common name. A new
// node joins with a one-time token from an existing node that holds the
// authority's key: the token pins the authority (by fingerprint) and
// carries a secret that lets the new node have its key signed.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Files in the cluster directory.
const (
	caFile     = "ca.pem"
	caKeyFile  = "ca-key.pem"
	certFile   = "node.pem"
	keyFile    = "node-key.pem"
	tokensFile = "tokens.json"
	infoFile   = "cluster.json"
	secretFile = "secret.key"
)

// writeSecret stores the cluster's shared secret (used to sign what one
// node's functions vouch for to another's).
func writeSecret(dir string, b []byte) error {
	return os.WriteFile(filepath.Join(dir, secretFile), []byte(hex.EncodeToString(b)+"\n"), 0o600)
}

// ReadSecret returns the cluster's shared secret.
func ReadSecret(dir string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, secretFile))
	if err != nil {
		return nil, err
	}
	out, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(out) < 32 {
		return nil, errors.New("damaged cluster secret")
	}
	return out, nil
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidName reports whether s can be a node name.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Info describes the cluster a node belongs to.
type Info struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	// Peers are cluster addresses learnt when joining.
	Peers []string `json:"peers,omitempty"`
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readPEM(path, typ string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != typ {
		return nil, fmt.Errorf("%s: no %s block", path, typ)
	}
	return blk.Bytes, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return n
}

// Init creates a new cluster in dir: its authority and this node's
// certificate. It refuses to overwrite an existing cluster.
func Init(dir, cluster, node string) error {
	if !ValidName(node) {
		return fmt.Errorf("node name %q: use lower-case letters, digits and '-'", node)
	}
	if cluster == "" {
		cluster = "hyperion"
	}
	if _, err := os.Stat(filepath.Join(dir, certFile)); err == nil {
		return fmt.Errorf("%s already holds a cluster certificate", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Hyperion IMS cluster " + cluster, Organization: []string{"Hyperion IMS"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(20, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, caKeyFile), "EC PRIVATE KEY", keyDER, 0o600); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, caFile), "CERTIFICATE", caDER, 0o644); err != nil {
		return err
	}
	nodeKey, csr, err := newRequest(node)
	if err != nil {
		return err
	}
	der, err := issue(caCert, caKey, csr, node)
	if err != nil {
		return err
	}
	if err := writeKey(filepath.Join(dir, keyFile), nodeKey); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, certFile), "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	sec := make([]byte, 32)
	if _, err := rand.Read(sec); err != nil {
		return err
	}
	if err := writeSecret(dir, sec); err != nil {
		return err
	}
	return writeInfo(dir, Info{Name: cluster, Created: now.UTC()})
}

func writeKey(path string, k *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	return writePEM(path, "EC PRIVATE KEY", der, 0o600)
}

func writeInfo(dir string, in Info) error {
	b, _ := json.MarshalIndent(in, "", "  ")
	return os.WriteFile(filepath.Join(dir, infoFile), b, 0o644)
}

// ReadInfo returns the cluster's description from dir.
func ReadInfo(dir string) (Info, error) {
	var in Info
	b, err := os.ReadFile(filepath.Join(dir, infoFile))
	if err != nil {
		return in, err
	}
	err = json.Unmarshal(b, &in)
	return in, err
}

func newRequest(node string) (*ecdsa.PrivateKey, *x509.CertificateRequest, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: node}}, k)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	return k, csr, err
}

// issue signs a node's certificate request.
func issue(ca *x509.Certificate, caKey crypto.Signer, csr *x509.CertificateRequest, node string) ([]byte, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("certificate request: %w", err)
	}
	if csr.Subject.CommonName != node || !ValidName(node) {
		return nil, fmt.Errorf("certificate request is for %q, not %q", csr.Subject.CommonName, node)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: node, Organization: []string{"Hyperion IMS"}},
		DNSNames:     []string{node},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
}

// Fingerprint is the SHA-256 of a certificate, in hex.
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// identity is a node's loaded certificates.
type identity struct {
	name     string
	cert     tls.Certificate     // leaf followed by its authority
	cas      []*x509.Certificate // the trusted authorities (the bundle)
	ca       *x509.Certificate   // the authority this node signs with, else the newest
	caKey    crypto.Signer       // nil unless this node can admit others
	pool     *x509.CertPool
	caFP     string // of ca
	caPEM    []byte // the bundle
	issuer   *x509.Certificate
	issuerFP string
	expiry   time.Time
	gen      uint64 // of the shared bundle last taken (generationFile)
}

// readCerts reads every certificate of a PEM file.
func readCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return out, nil
}

// newest is the authority issued last.
func newest(cas []*x509.Certificate) *x509.Certificate {
	var best *x509.Certificate
	for _, c := range cas {
		if best == nil || c.NotBefore.After(best.NotBefore) {
			best = c
		}
	}
	return best
}

func bundlePEM(cas []*x509.Certificate) []byte {
	var out []byte
	for _, c := range cas {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func loadIdentity(dir string) (*identity, error) {
	cas, err := readCerts(filepath.Join(dir, caFile))
	if err != nil {
		return nil, err
	}
	certDER, err := readPEM(filepath.Join(dir, certFile), "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	keyDER, err := readPEM(filepath.Join(dir, keyFile), "EC PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	var issuer *x509.Certificate
	for _, ca := range cas {
		if leaf.CheckSignatureFrom(ca) == nil {
			issuer = ca
		}
	}
	if issuer == nil {
		return nil, errors.New("node certificate is not from the cluster authority")
	}
	id := &identity{name: leaf.Subject.CommonName, cas: cas, pool: x509.NewCertPool(), expiry: leaf.NotAfter, issuer: issuer,
		issuerFP: Fingerprint(issuer.Raw), caPEM: bundlePEM(cas), gen: readGeneration(dir),
		cert: tls.Certificate{Certificate: [][]byte{certDER, issuer.Raw}, PrivateKey: key, Leaf: leaf}}
	for _, ca := range cas {
		id.pool.AddCert(ca)
	}
	id.ca = newest(cas)
	if kd, err := readPEM(filepath.Join(dir, caKeyFile), "EC PRIVATE KEY"); err == nil {
		if k, err := x509.ParseECPrivateKey(kd); err == nil {
			for _, ca := range cas {
				if pub, ok := ca.PublicKey.(*ecdsa.PublicKey); ok && pub.Equal(&k.PublicKey) {
					id.ca, id.caKey = ca, k
				}
			}
		}
	}
	id.caFP = Fingerprint(id.ca.Raw)
	return id, nil
}

// caFPs lists the trusted authorities' fingerprints.
func (id *identity) caFPs() []string {
	var out []string
	for _, c := range id.cas {
		out = append(out, Fingerprint(c.Raw))
	}
	return out
}

// verifyPeer checks a peer's chain against the cluster authorities and
// returns its node name.
func (id *identity) verifyPeer(certs []*x509.Certificate) (string, error) {
	if len(certs) == 0 {
		return "", errors.New("no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: id.pool, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return "", err
	}
	name := certs[0].Subject.CommonName
	if !ValidName(name) {
		return "", fmt.Errorf("certificate name %q", name)
	}
	return name, nil
}

// serverTLS presents the current certificate and checks a client's, when
// it gives one, against the current authorities (a joining node has
// none yet).
func (c *Cluster) serverTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := c.ident().cert
			return &cert, nil
		},
		ClientAuth: tls.RequestClientCert,
		NextProtos: []string{"hyperion-cluster/1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			_, err := c.ident().verifyPeer(cs.PeerCertificates)
			return err
		},
	}
}

func (c *Cluster) clientTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert := c.ident().cert
			return &cert, nil
		},
		InsecureSkipVerify: true, // verified against the cluster authorities below
		NextProtos:         []string{"hyperion-cluster/1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := c.ident().verifyPeer(cs.PeerCertificates)
			return err
		},
	}
}

// ---------------------------------------------------------------- join tokens

// token is what a join token carries.
type token struct {
	Addr   string `json:"a"` // cluster address of the admitting node
	CA     string `json:"f"` // authority fingerprint
	Secret string `json:"s"`
}

const tokenPrefix = "HIMS1."

type tokenRecord struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
	Used    bool      `json:"used,omitempty"`
	Node    string    `json:"node,omitempty"` // who used it
	Created time.Time `json:"created"`
}

var tokenMu sync.Mutex

// NewToken makes a one-time join token valid for ttl, for joining through
// the node at addr (its cluster address). The node must hold the
// authority's key.
func NewToken(dir, addr string, ttl time.Duration) (string, error) {
	id, err := loadIdentity(dir)
	if err != nil {
		return "", err
	}
	if id.caKey == nil {
		return "", errors.New("this node does not hold the cluster authority's key (ca-key.pem), so it cannot admit nodes")
	}
	if addr == "" {
		return "", errors.New("the cluster address to join through is required")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	sec := make([]byte, 24)
	if _, err := rand.Read(sec); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(sec)
	tokenMu.Lock()
	defer tokenMu.Unlock()
	recs := readTokens(dir)
	now := time.Now()
	keep := recs[:0]
	for _, r := range recs {
		if r.Expires.After(now) {
			keep = append(keep, r)
		}
	}
	h := sha256.Sum256([]byte(secret))
	keep = append(keep, tokenRecord{Hash: hex.EncodeToString(h[:]), Expires: now.Add(ttl).UTC(), Created: now.UTC()})
	if err := writeTokens(dir, keep); err != nil {
		return "", err
	}
	b, _ := json.Marshal(token{Addr: addr, CA: id.caFP, Secret: secret})
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func readTokens(dir string) []tokenRecord {
	var recs []tokenRecord
	if b, err := os.ReadFile(filepath.Join(dir, tokensFile)); err == nil {
		_ = json.Unmarshal(b, &recs)
	}
	return recs
}

func writeTokens(dir string, recs []tokenRecord) error {
	b, _ := json.MarshalIndent(recs, "", "  ")
	tmp := filepath.Join(dir, tokensFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, tokensFile))
}

// useToken checks a join secret and marks its token used.
func useToken(dir, secret, node string) error {
	tokenMu.Lock()
	defer tokenMu.Unlock()
	recs := readTokens(dir)
	h := sha256.Sum256([]byte(secret))
	want := hex.EncodeToString(h[:])
	now := time.Now()
	for i := range recs {
		if subtle.ConstantTimeCompare([]byte(recs[i].Hash), []byte(want)) != 1 {
			continue
		}
		if recs[i].Used {
			return errors.New("this join token has been used already")
		}
		if now.After(recs[i].Expires) {
			return errors.New("this join token has expired")
		}
		recs[i].Used, recs[i].Node = true, node
		return writeTokens(dir, recs)
	}
	return errors.New("unknown join token")
}

func parseToken(s string) (token, error) {
	var t token
	raw, ok := strings.CutPrefix(strings.TrimSpace(s), tokenPrefix)
	if !ok {
		return t, errors.New("not a Hyperion IMS join token")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return t, errors.New("damaged join token")
	}
	if err := json.Unmarshal(b, &t); err != nil || t.Addr == "" || len(t.CA) != 64 || t.Secret == "" {
		return t, errors.New("damaged join token")
	}
	return t, nil
}

// joinRequest and joinReply are exchanged on a connection without a
// client certificate.
type joinRequest struct {
	Secret string `json:"secret"`
	Node   string `json:"node"`
	CSR    []byte `json:"csr"`
}

type joinReply struct {
	Cert    []byte   `json:"cert"`
	CA      []byte   `json:"ca"`
	Bundle  string   `json:"bundle,omitempty"` // every trusted authority (PEM)
	Cluster string   `json:"cluster"`
	Peers   []string `json:"peers"`
	Secret  []byte   `json:"secret"`
}

// Join admits this node to a cluster with a token: it makes a key, has it
// signed by the node named in the token and stores the certificates and
// the cluster's description in dir. It returns the cluster's description.
func Join(dir, node, tok string, timeout time.Duration) (Info, error) {
	var in Info
	if !ValidName(node) {
		return in, fmt.Errorf("node name %q: use lower-case letters, digits and '-'", node)
	}
	t, err := parseToken(tok)
	if err != nil {
		return in, err
	}
	if _, err := os.Stat(filepath.Join(dir, certFile)); err == nil {
		return in, fmt.Errorf("%s already holds a cluster certificate", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return in, err
	}
	key, csr, err := newRequest(node)
	if err != nil {
		return in, err
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var caDER []byte
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: []string{"hyperion-cluster/1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			// The authority must be the one the token names, and must
			// have signed the node we talk to.
			for _, c := range cs.PeerCertificates {
				if Fingerprint(c.Raw) == t.CA {
					caDER = c.Raw
					if err := cs.PeerCertificates[0].CheckSignatureFrom(c); err != nil {
						return err
					}
					return nil
				}
			}
			return errors.New("the node does not belong to the cluster named in the token")
		}}
	d := &tlsDialer{timeout: timeout}
	nc, err := d.dial(context.Background(), t.Addr, cfg)
	if err != nil {
		return in, fmt.Errorf("joining through %s: %w", t.Addr, err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(timeout))
	body, _ := json.Marshal(joinRequest{Secret: t.Secret, Node: node, CSR: csr.Raw})
	if err := writeFrame(nc, &Frame{T: "join", Body: body}); err != nil {
		return in, err
	}
	f, err := readFrame(nc)
	if err != nil {
		return in, fmt.Errorf("joining through %s: %w", t.Addr, err)
	}
	if f.Err != "" {
		return in, fmt.Errorf("refused: %s", f.Err)
	}
	var rep joinReply
	if err := json.Unmarshal(f.Body, &rep); err != nil {
		return in, err
	}
	leaf, err := x509.ParseCertificate(rep.Cert)
	if err != nil {
		return in, err
	}
	ca, err := x509.ParseCertificate(rep.CA)
	if err != nil || !bytes.Equal(rep.CA, caDER) {
		return in, errors.New("the authority in the reply is not the one in the token")
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil || leaf.Subject.CommonName != node {
		return in, errors.New("the certificate in the reply is not valid")
	}
	if err := writeKey(filepath.Join(dir, keyFile), key); err != nil {
		return in, err
	}
	if err := writePEM(filepath.Join(dir, caFile), "CERTIFICATE", rep.CA, 0o644); err != nil {
		return in, err
	}
	if rep.Bundle != "" {
		// Trust the other authorities too (a rotation in progress).
		_ = writeBundle(dir, []byte(rep.Bundle), ca)
	}
	if err := writePEM(filepath.Join(dir, certFile), "CERTIFICATE", rep.Cert, 0o644); err != nil {
		return in, err
	}
	if len(rep.Secret) >= 32 {
		if err := writeSecret(dir, rep.Secret); err != nil {
			return in, err
		}
	}
	in = Info{Name: rep.Cluster, Created: time.Now().UTC(), Peers: rep.Peers}
	return in, writeInfo(dir, in)
}
