package cluster

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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
//
// Every node can write any replicated item, so a shared bundle carries the
// signature of an authority the nodes trust already, and a renewed
// certificate must come from one of them: a member without an authority's
// key cannot make the others trust an authority of its own.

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
	if id.caKey != nil && bytes.Equal(id.ca.Raw, newest(id.cas).Raw) {
		der, err := issue(id.ca, id.caKey, csr, c.self.Name)
		if err != nil {
			return err
		}
		return c.install(key, der, id.cas)
	}
	// Any member may answer. Only a certificate from an authority this
	// node trusted before asking is taken, so a member answering with
	// another costs a try and the next member is asked.
	var last error = ErrNotAuthority
	for _, m := range c.Members() {
		if m.Self || m.State != "alive" {
			continue
		}
		var rep renewReply
		callCtx, cancel := context.WithTimeout(ctx, renewCallWait)
		err := c.Call(callCtx, m.Name, "cluster.renew", renewRequest{CSR: csr.Raw}, &rep)
		cancel()
		if err != nil {
			last = err
			continue
		}
		if err := c.install(key, rep.Cert, id.cas); err != nil {
			c.log.Warn("certificate from a renewal answer refused", "node", m.Name, "err", err)
			last = err
			continue
		}
		return nil
	}
	return last
}

// renewCallWait bounds the wait for one member's answer to a renewal.
const renewCallWait = 10 * time.Second

// install switches to a new certificate. It must be for this node's name
// and new key, and come from an authority in trusted, those this node
// trusted before it asked and still trusts. The bundle that comes with an
// answer is not installed: authorities change only through the signed
// bundle the authority shares (applyBundle).
func (c *Cluster) install(key *ecdsa.PrivateKey, der []byte, trusted []*x509.Certificate) error {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if leaf.Subject.CommonName != c.self.Name {
		return fmt.Errorf("cluster: renewed certificate is for %q", leaf.Subject.CommonName)
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("cluster: the renewed certificate is not for this node's new key")
	}
	if now := time.Now(); now.Add(maxSkew).Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("cluster: the renewed certificate is not valid now")
	}
	c.pkiMu.Lock()
	defer c.pkiMu.Unlock()
	var issuer *x509.Certificate
	for _, ca := range trusted {
		if containsCert(c.ident().cas, ca) && leaf.CheckSignatureFrom(ca) == nil {
			issuer = ca
		}
	}
	if issuer == nil {
		return errors.New("cluster: the renewed certificate is not from an authority this node trusts")
	}
	dir := c.opt.Dir
	// Key first, then the certificate, each replaced atomically.
	if err := writeKey(filepath.Join(dir, keyFile+".new"), key); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, certFile+".new"), "CERTIFICATE", der, 0o644); err != nil {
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
// replication: no synchronous Put). Any member can write the shared item,
// so a bundle is taken only with the signature of an authority this node
// trusts already, over a generation newer than that of the last bundle it
// took (an earlier bundle shared again is refused); one that retires an
// authority needs the signature of the newest authority this node trusts,
// as FinishCARotation makes it. Nodes of earlier versions share bundles
// unsigned: those are refused, which is why the authority is not rotated
// while such nodes remain.
func (c *Cluster) applyBundle(it Item) {
	if it.Del {
		return
	}
	var pemText string
	if json.Unmarshal(it.Data, &pemText) != nil || pemText == "" {
		return
	}
	cas, sigs, err := parseBundle([]byte(pemText))
	if err != nil {
		c.log.Warn("authority bundle not installed", "from", it.Node, "err", err)
		return
	}
	c.pkiMu.Lock()
	defer c.pkiMu.Unlock()
	id := c.ident()
	same := sameCerts(cas, id.cas)
	gen, refusal := takeBundle(id, cas, sigs)
	if refusal != "" {
		if !same {
			c.log.Warn("authority bundle refused: "+refusal, "from", it.Node)
		}
		return
	}
	if same {
		// The authorities this node trusts already, as last shared: only
		// their generation is new here (a node that joined since).
		if err := writeGeneration(c.opt.Dir, gen); err != nil {
			c.log.Warn("authority bundle generation not stored", "err", err)
		} else if err := c.reload(); err != nil {
			c.log.Warn("authority bundle not loaded", "err", err)
		}
		return
	}
	if err := writeBundle(c.opt.Dir, bundlePEM(cas), id.issuer); err != nil {
		c.log.Warn("authority bundle not installed", "err", err)
		return
	}
	if err := writeGeneration(c.opt.Dir, gen); err != nil {
		c.log.Warn("authority bundle generation not stored", "err", err)
	}
	if err := c.reload(); err != nil {
		c.log.Warn("authority bundle not loaded", "err", err)
		return
	}
	c.log.Info("cluster authorities updated", "authorities", len(c.ident().cas), "generation", gen)
	if c.needsRenewal() {
		select {
		case c.renewKick <- struct{}{}:
		default:
		}
	}
}

// takeBundle decides whether a node trusting the authorities of id takes
// the shared bundle cas, signed with sigs: it returns the bundle's
// generation, or why it is refused. It must be signed, for a generation
// newer than the last one taken, by an authority this node trusts. One
// that retires an authority must be signed by the newest authority this
// node trusts (FinishCARotation signs with the new one), and one that
// retires the authority whose key this node holds by that authority too.
func takeBundle(id *identity, cas []*x509.Certificate, sigs []*pem.Block) (uint64, string) {
	adds, retires := false, false
	for _, ca := range cas {
		if !containsCert(id.cas, ca) {
			adds = true
		}
	}
	for _, ca := range id.cas {
		if !containsCert(cas, ca) {
			retires = true
		}
	}
	retiresOwn := id.caKey != nil && !containsCert(cas, id.ca)
	newestCA := newest(id.cas)
	var gen uint64
	signed, stale, byNewest, byOwn := false, false, false, false
	for _, s := range signatures(cas, sigs, id.cas) {
		if s.gen <= id.gen {
			stale = true
			continue
		}
		signed = true
		gen = max(gen, s.gen)
		byNewest = byNewest || bytes.Equal(s.by.Raw, newestCA.Raw)
		byOwn = byOwn || bytes.Equal(s.by.Raw, id.ca.Raw)
	}
	switch {
	case !signed && stale:
		return 0, "it is no newer than the bundle this node took last (an earlier bundle shared again)"
	case !signed && adds:
		return 0, "it adds an authority without the signature of one this node trusts (a rotation started on a node of an earlier version: upgrade that node first)"
	case !signed:
		return 0, "it is not signed by an authority this node trusts (a rotation finished on a node of an earlier version: upgrade that node first)"
	case retires && !byNewest:
		return 0, "it retires an authority without the signature of the newest one this node trusts"
	case retiresOwn && !byOwn:
		return 0, "it retires the authority whose key this node holds without that authority's signature (finish the rotation on the node that started it, or remove this node's ca-key.pem)"
	}
	return gen, ""
}

// bundleSigType is the PEM block that carries a shared bundle's signature,
// after its certificates (where nodes of earlier versions skip it). Its
// headers name the signer (by fingerprint) and the bundle's generation.
const bundleSigType = "HYPERION BUNDLE SIGNATURE"

// generationFile holds the generation of the trust bundle in caFile, when
// it came signed (none: 0).
const generationFile = "ca-generation"

// bundleMessage is what a bundle's signature covers: its generation and
// its authorities, in order.
func bundleMessage(cas []*x509.Certificate, gen uint64) []byte {
	msg := []byte("hyperion-ims cluster trust bundle v2\n" + strconv.FormatUint(gen, 10) + "\n")
	for _, ca := range cas {
		msg = append(msg, ca.Raw...)
	}
	return msg
}

// signBundle is the bundle's PEM followed by its signature, for generation
// gen, with the key of signer, an authority every node trusts already.
func signBundle(cas []*x509.Certificate, gen uint64, signer *x509.Certificate, key crypto.Signer) ([]byte, error) {
	sig, err := bundleSignature(cas, gen, signer, key)
	if err != nil {
		return nil, err
	}
	return append(bundlePEM(cas), sig...), nil
}

// bundleSignature is the PEM block of the bundle's signature by signer.
func bundleSignature(cas []*x509.Certificate, gen uint64, signer *x509.Certificate, key crypto.Signer) ([]byte, error) {
	sum := sha256.Sum256(bundleMessage(cas, gen))
	sig, err := key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	blk := &pem.Block{Type: bundleSigType, Headers: map[string]string{"Signer": Fingerprint(signer.Raw), "Generation": strconv.FormatUint(gen, 10)}, Bytes: sig}
	return pem.EncodeToMemory(blk), nil
}

// oldKey is the copy of ca's key kept when a rotation away from it
// started (nil when this node has none).
func oldKey(dir string, ca *x509.Certificate) crypto.Signer {
	der, err := readPEM(filepath.Join(dir, "ca-key."+Fingerprint(ca.Raw)[:16]+".old.pem"), "EC PRIVATE KEY")
	if err != nil {
		return nil
	}
	k, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil
	}
	if pub, ok := ca.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&k.PublicKey) {
		return nil
	}
	return k
}

// writeGeneration records the generation of the bundle in caFile.
func writeGeneration(dir string, gen uint64) error {
	tmp := filepath.Join(dir, generationFile+".tmp")
	if err := os.WriteFile(tmp, []byte(strconv.FormatUint(gen, 10)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, generationFile))
}

// readGeneration is the generation of the bundle in caFile (0 when none
// was recorded).
func readGeneration(dir string) uint64 {
	b, err := os.ReadFile(filepath.Join(dir, generationFile))
	if err != nil {
		return 0
	}
	gen, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return gen
}

// nextGeneration is the generation of a bundle this node shares next: past
// the one it took last and the one shared last, as far as it can tell.
func (c *Cluster) nextGeneration(id *identity) uint64 {
	gen := id.gen
	var pemText string
	if it, ok := c.st.get(nsCA, "bundle"); ok && !it.Del && json.Unmarshal(it.Data, &pemText) == nil {
		if cas, sigs, err := parseBundle([]byte(pemText)); err == nil {
			for _, s := range signatures(cas, sigs, id.cas) {
				gen = max(gen, s.gen)
			}
		}
	}
	return gen + 1
}

// parseBundle splits a shared bundle into its authorities and signatures.
func parseBundle(b []byte) ([]*x509.Certificate, []*pem.Block, error) {
	var cas []*x509.Certificate
	var sigs []*pem.Block
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			ca, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			cas = append(cas, ca)
		case bundleSigType:
			sigs = append(sigs, blk)
		}
	}
	if len(cas) == 0 {
		return nil, nil, errors.New("cluster: the bundle holds no certificate")
	}
	return cas, sigs, nil
}

// bundleSig is a signature of a bundle by an authority, for a generation.
type bundleSig struct {
	by  *x509.Certificate
	gen uint64
}

// signatures lists those of sigs that are signatures of the bundle cas by
// an authority in trusted.
func signatures(cas []*x509.Certificate, sigs []*pem.Block, trusted []*x509.Certificate) []bundleSig {
	var out []bundleSig
	for _, s := range sigs {
		gen, err := strconv.ParseUint(s.Headers["Generation"], 10, 64)
		if err != nil {
			continue
		}
		msg := bundleMessage(cas, gen)
		for _, t := range trusted {
			if s.Headers["Signer"] == Fingerprint(t.Raw) && t.CheckSignature(x509.ECDSAWithSHA256, msg, s.Bytes) == nil {
				out = append(out, bundleSig{by: t, gen: gen})
			}
		}
	}
	return out
}

// signedBy reports whether one of sigs is a signature of the bundle cas by
// an authority in trusted.
func signedBy(cas []*x509.Certificate, sigs []*pem.Block, trusted []*x509.Certificate) bool {
	return len(signatures(cas, sigs, trusted)) > 0
}

func containsCert(list []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range list {
		if bytes.Equal(x.Raw, c.Raw) {
			return true
		}
	}
	return false
}

// sameCerts reports whether two lists hold the same certificates.
func sameCerts(a, b []*x509.Certificate) bool {
	for _, x := range a {
		if !containsCert(b, x) {
			return false
		}
	}
	for _, x := range b {
		if !containsCert(a, x) {
			return false
		}
	}
	return true
}

// RotateCA makes a new authority on this node (which must hold the
// current one's key) and shares the bundle of old and new, signed with the
// current authority's key; every node then renews from the new one.
func (c *Cluster) RotateCA() error {
	c.pkiMu.Lock()
	bundle, fp, err := c.rotateCA()
	c.pkiMu.Unlock()
	if err != nil {
		return err
	}
	if _, err := c.Put(nsCA, "bundle", string(bundle), time.Time{}); err != nil {
		return err
	}
	c.log.Info("cluster authority rotation started", "new", fp[:16])
	select {
	case c.renewKick <- struct{}{}:
	default:
	}
	return nil
}

// rotateCA makes the new authority and returns the signed bundle to share
// and the new authority's fingerprint (with pkiMu held).
func (c *Cluster) rotateCA() ([]byte, string, error) {
	id := c.ident()
	if id.caKey == nil {
		return nil, "", ErrNotAuthority
	}
	if len(id.cas) > 1 {
		return nil, "", errors.New("cluster: a rotation is already in progress (finish it first)")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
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
		return nil, "", err
	}
	ca, _ := x509.ParseCertificate(der)
	cas := append(append([]*x509.Certificate(nil), id.cas...), ca)
	// Every node trusts the current authority: its signature is what lets
	// them take the new one.
	gen := c.nextGeneration(id)
	shared, err := signBundle(cas, gen, id.ca, id.caKey)
	if err != nil {
		return nil, "", err
	}
	dir := c.opt.Dir
	// Keep the old key beside the new one (in case the rotation is
	// abandoned), then switch.
	old := filepath.Join(dir, "ca-key."+id.caFP[:16]+".old.pem")
	if b, err := os.ReadFile(filepath.Join(dir, caKeyFile)); err == nil {
		if err := os.WriteFile(old, b, 0o600); err != nil {
			return nil, "", err
		}
	}
	if err := writeBundle(dir, bundlePEM(cas), id.issuer); err != nil {
		return nil, "", err
	}
	if err := writeKey(filepath.Join(dir, caKeyFile), key); err != nil {
		return nil, "", err
	}
	if err := writeGeneration(dir, gen); err != nil {
		return nil, "", err
	}
	if err := c.reload(); err != nil {
		return nil, "", err
	}
	return shared, Fingerprint(der), nil
}

// FinishCARotation drops every authority but the newest once all nodes
// (alive or not, unless force) hold certificates from it. The bundle is
// shared signed with the newest authority's key, which this node holds and
// every node trusts.
func (c *Cluster) FinishCARotation(force bool) error {
	c.pkiMu.Lock()
	bundle, fp, err := c.finishCARotation(force)
	c.pkiMu.Unlock()
	if err != nil {
		return err
	}
	_, err = c.Put(nsCA, "bundle", string(bundle), time.Time{})
	c.log.Info("cluster authority rotation finished", "authority", fp[:16])
	return err
}

func (c *Cluster) finishCARotation(force bool) ([]byte, string, error) {
	id := c.ident()
	if id.caKey == nil {
		return nil, "", ErrNotAuthority
	}
	if len(id.cas) < 2 {
		return nil, "", errors.New("cluster: no rotation in progress")
	}
	nw := newest(id.cas)
	fp := Fingerprint(nw.Raw)
	if !bytes.Equal(id.ca.Raw, nw.Raw) {
		// The other nodes retire authorities only on the newest one's
		// signature.
		return nil, "", errors.New("cluster: this node does not hold the new authority's key (finish the rotation on the node that started it)")
	}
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
		return nil, "", fmt.Errorf("cluster: still on the old authority: %v", behind)
	}
	cas := []*x509.Certificate{nw}
	gen := c.nextGeneration(id)
	shared, err := signBundle(cas, gen, id.ca, id.caKey)
	if err != nil {
		return nil, "", err
	}
	// A node holding the key of an authority retired here takes the
	// bundle only with that authority's signature as well: it is added
	// with the copy of the key kept when the rotation started.
	for _, ca := range id.cas {
		if bytes.Equal(ca.Raw, nw.Raw) {
			continue
		}
		if key := oldKey(c.opt.Dir, ca); key != nil {
			sig, err := bundleSignature(cas, gen, ca, key)
			if err != nil {
				return nil, "", err
			}
			shared = append(shared, sig...)
		}
	}
	if err := writeBundle(c.opt.Dir, bundlePEM(cas), nw); err != nil {
		return nil, "", err
	}
	if err := writeGeneration(c.opt.Dir, gen); err != nil {
		return nil, "", err
	}
	if err := c.reload(); err != nil {
		return nil, "", err
	}
	return shared, fp, nil
}
