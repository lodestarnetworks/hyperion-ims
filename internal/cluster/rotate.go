package cluster

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Certificates are renewed in place. A node's certificate lasts
// certValidity; renewLoop asks the authority for a new one renewBefore it
// expires (or sooner when the authority is being rotated), over the
// node's authenticated link, and switches to it without dropping a link.
//
// The authority itself is rotated in two steps: RotateCA (on a node that
// holds its key) makes a new authority and shares the trust bundle (old
// and new); every node then renews from the new one. FinishCARotation,
// once every node has moved, drops the old authority from the bundle.

const (
	certValidity = 397 * 24 * time.Hour
	renewBefore  = 30 * 24 * time.Hour
	nsCA         = "cluster.ca" // the trust bundle
)

// ErrNotAuthority is returned by a node that cannot issue certificates.
var ErrNotAuthority = errors.New("cluster: this node does not hold the authority's key")

func (c *Cluster) ident() *identity { return c.idp.Load() }

// writeBundle stores a trust bundle (PEM) that must contain mustHave.
func writeBundle(dir string, pemBytes []byte, mustHave *x509.Certificate) error {
	tmp := filepath.Join(dir, caFile+".tmp")
	if err := os.WriteFile(tmp, pemBytes, 0o644); err != nil {
		return err
	}
	cas, err := readCerts(tmp)
	if err != nil {
		os.Remove(tmp)
		return err
	}
	found := mustHave == nil
	for _, ca := range cas {
		if !ca.IsCA {
			os.Remove(tmp)
			return errors.New("cluster: the bundle holds a certificate that is not an authority")
		}
		if mustHave != nil && bytes.Equal(ca.Raw, mustHave.Raw) {
			found = true
		}
	}
	if !found {
		os.Remove(tmp)
		return errors.New("cluster: the bundle leaves out the authority in use")
	}
	return os.Rename(tmp, filepath.Join(dir, caFile))
}

// reload reads the node's certificates again and uses them for new links.
func (c *Cluster) reload() error {
	id, err := loadIdentity(c.opt.Dir)
	if err != nil {
		return err
	}
	c.idp.Store(id)
	c.mu.Lock()
	c.self.CA = id.issuerFP
	c.mu.Unlock()
	return nil
}

// needsRenewal: the certificate expires soon, or a newer authority took
// over.
func (c *Cluster) needsRenewal() bool {
	id := c.ident()
	return time.Until(id.expiry) < renewBefore || !bytes.Equal(id.issuer.Raw, newest(id.cas).Raw)
}

func (c *Cluster) renewLoop() {
	check := c.opt.RenewCheck
	if check <= 0 {
		check = 6 * time.Hour
	}
	first := time.NewTimer(min(check, time.Minute))
	defer first.Stop()
	t := time.NewTicker(check)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-first.C:
		case <-t.C:
		case <-c.renewKick:
		}
		if !c.needsRenewal() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := c.Renew(ctx); err != nil {
			c.log.Warn("certificate renewal failed; trying again later", "err", err, "expires", c.ident().expiry)
		}
		cancel()
	}
}

type renewRequest struct {
	CSR []byte `json:"csr"`
}

type renewReply struct {
	Cert   []byte `json:"cert"`
	Bundle string `json:"bundle"`
}

// Renew gets this node a new certificate: signed here when this node
// holds the newest authority's key, else by a node that does.
func (c *Cluster) Renew(ctx context.Context) error {
	key, csr, err := newRequest(c.self.Name)
	if err != nil {
		return err
	}
	id := c.ident()
	var rep renewReply
	if id.caKey != nil && bytes.Equal(id.ca.Raw, newest(id.cas).Raw) {
		der, err := issue(id.ca, id.caKey, csr, c.self.Name)
		if err != nil {
			return err
		}
		rep = renewReply{Cert: der, Bundle: string(id.caPEM)}
	} else {
		var last error = ErrNotAuthority
		done := false
		for _, m := range c.Members() {
			if m.Self || m.State != "alive" {
				continue
			}
			if err := c.Call(ctx, m.Name, "cluster.renew", renewRequest{CSR: csr.Raw}, &rep); err != nil {
				last = err
				continue
			}
			done = true
			break
		}
		if !done {
			return last
		}
	}
	return c.install(key, rep)
}

// install switches to a new certificate (and the bundle that came with
// it).
func (c *Cluster) install(key *ecdsa.PrivateKey, rep renewReply) error {
	leaf, err := x509.ParseCertificate(rep.Cert)
	if err != nil {
		return err
	}
	if leaf.Subject.CommonName != c.self.Name {
		return fmt.Errorf("cluster: renewed certificate is for %q", leaf.Subject.CommonName)
	}
	dir := c.opt.Dir
	if rep.Bundle != "" {
		cas, err := readCertsFromPEM([]byte(rep.Bundle))
		if err != nil {
			return err
		}
		var issuer *x509.Certificate
		for _, ca := range cas {
			if leaf.CheckSignatureFrom(ca) == nil {
				issuer = ca
			}
		}
		if issuer == nil {
			return errors.New("cluster: the renewed certificate is not from the bundle's authorities")
		}
		if err := writeBundle(dir, []byte(rep.Bundle), issuer); err != nil {
			return err
		}
	}
	// Key first, then the certificate, each replaced atomically.
	if err := writeKey(filepath.Join(dir, keyFile+".new"), key); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, certFile+".new"), "CERTIFICATE", rep.Cert, 0o644); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dir, keyFile+".new"), filepath.Join(dir, keyFile)); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dir, certFile+".new"), filepath.Join(dir, certFile)); err != nil {
		return err
	}
	if err := c.reload(); err != nil {
		return err
	}
	c.log.Info("cluster certificate renewed", "expires", leaf.NotAfter, "issuer", c.ident().issuerFP[:16])
	if f := c.OnCertificate; f != nil {
		go f(leaf.NotAfter)
	}
	return nil
}

func readCertsFromPEM(b []byte) ([]*x509.Certificate, error) {
	tmp, err := os.CreateTemp("", "hims-bundle-*.pem")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()
	return readCerts(tmp.Name())
}

// handleRenew issues a certificate to the node asking, for its own name.
func (c *Cluster) handleRenew(ctx context.Context, from string, body json.RawMessage) (any, error) {
	id := c.ident()
	if id.caKey == nil || !bytes.Equal(id.ca.Raw, newest(id.cas).Raw) {
		return nil, ErrNotAuthority
	}
	if c.revoked(from) {
		return nil, fmt.Errorf("cluster: %s was revoked", from)
	}
	var req renewRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(req.CSR)
	if err != nil {
		return nil, err
	}
	der, err := issue(id.ca, id.caKey, csr, from) // only for the caller's own name
	if err != nil {
		return nil, err
	}
	c.log.Info("cluster certificate renewed for a node", "node", from)
	return renewReply{Cert: der, Bundle: string(id.caPEM)}, nil
}

// applyBundle installs a trust bundle shared by the authority (runs inside
// replication: no synchronous Put).
func (c *Cluster) applyBundle(it Item) {
	if it.Del {
		return
	}
	var pemText string
	if json.Unmarshal(it.Data, &pemText) != nil || pemText == "" {
		return
	}
	id := c.ident()
	if bytes.Equal(bytes.TrimSpace(id.caPEM), bytes.TrimSpace([]byte(pemText))) {
		return
	}
	if err := writeBundle(c.opt.Dir, []byte(pemText), id.issuer); err != nil {
		c.log.Warn("authority bundle not installed", "err", err)
		return
	}
	if err := c.reload(); err != nil {
		c.log.Warn("authority bundle not loaded", "err", err)
		return
	}
	c.log.Info("cluster authorities updated", "authorities", len(c.ident().cas))
	if c.needsRenewal() {
		select {
		case c.renewKick <- struct{}{}:
		default:
		}
	}
}

// RotateCA makes a new authority on this node (which must hold the
// current one's key) and shares the bundle of old and new; every node
// then renews from the new one.
func (c *Cluster) RotateCA() error {
	id := c.ident()
	if id.caKey == nil {
		return ErrNotAuthority
	}
	if len(id.cas) > 1 {
		return errors.New("cluster: a rotation is already in progress (finish it first)")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Hyperion IMS cluster " + c.info.Name + " " + now.UTC().Format("2006-01-02"), Organization: []string{"Hyperion IMS"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(20, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	ca, _ := x509.ParseCertificate(der)
	dir := c.opt.Dir
	// Keep the old key beside the new one (in case the rotation is
	// abandoned), then switch.
	old := filepath.Join(dir, "ca-key."+id.caFP[:16]+".old.pem")
	if b, err := os.ReadFile(filepath.Join(dir, caKeyFile)); err == nil {
		if err := os.WriteFile(old, b, 0o600); err != nil {
			return err
		}
	}
	bundle := append(append([]byte(nil), id.caPEM...), bundlePEM([]*x509.Certificate{ca})...)
	if err := writeBundle(dir, bundle, id.issuer); err != nil {
		return err
	}
	if err := writeKey(filepath.Join(dir, caKeyFile), key); err != nil {
		return err
	}
	if err := c.reload(); err != nil {
		return err
	}
	if _, err := c.Put(nsCA, "bundle", string(bundle), time.Time{}); err != nil {
		return err
	}
	c.log.Info("cluster authority rotation started", "new", Fingerprint(der)[:16])
	select {
	case c.renewKick <- struct{}{}:
	default:
	}
	return nil
}

// FinishCARotation drops every authority but the newest once all nodes
// (alive or not, unless force) hold certificates from it.
func (c *Cluster) FinishCARotation(force bool) error {
	id := c.ident()
	if id.caKey == nil {
		return ErrNotAuthority
	}
	if len(id.cas) < 2 {
		return errors.New("cluster: no rotation in progress")
	}
	nw := newest(id.cas)
	fp := Fingerprint(nw.Raw)
	var behind []string
	for _, m := range c.Members() {
		if m.State == "left" {
			continue
		}
		if m.CA != fp && (m.State == "alive" || !force) {
			behind = append(behind, m.Name)
		}
	}
	if len(behind) > 0 {
		sort.Strings(behind)
		return fmt.Errorf("cluster: still on the old authority: %v", behind)
	}
	bundle := bundlePEM([]*x509.Certificate{nw})
	if err := writeBundle(c.opt.Dir, bundle, nw); err != nil {
		return err
	}
	if err := c.reload(); err != nil {
		return err
	}
	_, err := c.Put(nsCA, "bundle", string(bundle), time.Time{})
	c.log.Info("cluster authority rotation finished", "authority", fp[:16])
	return err
}
