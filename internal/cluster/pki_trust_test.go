package cluster

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// newAuthority makes a certificate authority valid from notBefore.
func newAuthority(t testing.TB, name string, notBefore time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name}, NotBefore: notBefore,
		NotAfter: notBefore.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, k
}

func authorities(c *Cluster) []string {
	var out []string
	for _, ca := range c.ident().cas {
		out = append(out, Fingerprint(ca.Raw))
	}
	slices.Sort(out)
	return out
}

func fps(cas ...*x509.Certificate) []string {
	var out []string
	for _, ca := range cas {
		out = append(out, Fingerprint(ca.Raw))
	}
	slices.Sort(out)
	return out
}

// TestRogueAuthorityRefused: a member without the authority's key shares
// a bundle with an authority of its own (unsigned, then signed by that
// authority) and answers renewals with certificates from it. The other
// nodes keep trusting the cluster's authority alone, the node holding its
// key can still admit nodes, and a renewal that asks the rogue member
// first takes the genuine authority's answer.
func TestRogueAuthorityRefused(t *testing.T) {
	base := t.TempDir()
	da, db, dc := filepath.Join(base, "a"), filepath.Join(base, "b"), filepath.Join(base, "c")
	if err := Init(da, "unit", "ca"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(da, "ca", "z"))
	join(t, a, db, "bad")
	join(t, a, dc, "vic")
	// "bad" is at a site that sorts first: a renewal asks it first.
	b, _ := start(t, opts(db, "bad", "m", a.Addr()))
	c, _ := start(t, opts(dc, "vic", "z", a.Addr()))
	eventually(t, "the mesh", func() bool {
		return a.Alive("bad") && a.Alive("vic") && b.Alive("vic") && c.Alive("bad") && c.Alive("ca")
	})
	genuine := a.ident().ca
	caPEM, err := os.ReadFile(filepath.Join(da, caFile))
	if err != nil {
		t.Fatal(err)
	}
	rogue, rk := newAuthority(t, "rogue", time.Now().Add(time.Minute))
	var asked atomic.Int32
	b.HandleRPC("cluster.renew", func(ctx context.Context, from string, body json.RawMessage) (any, error) {
		asked.Add(1)
		var req renewRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		csr, err := x509.ParseCertificateRequest(req.CSR)
		if err != nil {
			return nil, err
		}
		der, err := issue(rogue, rk, csr, from)
		if err != nil {
			return nil, err
		}
		return renewReply{Cert: der, Bundle: string(bundlePEM([]*x509.Certificate{rogue}))}, nil
	})
	cas := []*x509.Certificate{genuine, rogue}
	selfSigned, err := signBundle(cas, 1, rogue, rk)
	if err != nil {
		t.Fatal(err)
	}
	for _, bundle := range [][]byte{bundlePEM(cas), selfSigned} {
		it, err := b.Put(nsCA, "bundle", string(bundle), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		eventually(t, "the bundle at the other nodes", func() bool {
			for _, n := range []*Cluster{a, c} {
				if got, ok := n.Get(nsCA, "bundle"); !ok || got.Rev != it.Rev {
					return false
				}
			}
			return true
		})
		time.Sleep(300 * time.Millisecond) // the handler runs just after the item is stored
		for _, n := range []*Cluster{a, c} {
			if got := authorities(n); !slices.Equal(got, fps(genuine)) {
				t.Fatalf("%s trusts %d authorities after a member's bundle", n.Name(), len(got))
			}
		}
	}
	if !a.CanAdmit() {
		t.Fatal("the authority's node lost its authority")
	}
	if now, _ := os.ReadFile(filepath.Join(da, caFile)); !bytes.Equal(now, caPEM) {
		t.Fatal("the authority's node rewrote its trust bundle")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	before := c.ident().cert.Leaf.SerialNumber
	if err := c.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	if asked.Load() == 0 {
		t.Fatal("the rogue member was not asked first")
	}
	id := c.ident()
	if id.cert.Leaf.SerialNumber.Cmp(before) == 0 || id.issuerFP != Fingerprint(genuine.Raw) || !slices.Equal(authorities(c), fps(genuine)) {
		t.Fatalf("after renewing: issuer %s, %d authorities", id.issuerFP[:16], len(id.cas))
	}
	eventually(t, "the renewed node still linked", func() bool { return a.Alive("vic") && c.Alive("ca") })
}

// TestSharedBundleRules: which shared bundles a node takes.
func TestSharedBundleRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "n")
	if err := Init(dir, "unit", "n"); err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{Dir: dir, Node: "n", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	genuine, key := c.ident().ca, c.ident().caKey
	rogue, rk := newAuthority(t, "rogue", time.Now().Add(time.Minute))
	other, otherKey := newAuthority(t, "other", time.Now())
	share := func(b []byte) {
		t.Helper()
		data, _ := json.Marshal(string(b))
		c.applyBundle(Item{NS: nsCA, Key: "bundle", Node: "m", Rev: time.Now().UnixNano(), Data: data})
	}
	expect := func(what string, want ...*x509.Certificate) {
		t.Helper()
		if got := authorities(c); !slices.Equal(got, fps(want...)) {
			t.Fatalf("%s: %d authorities trusted, want %d", what, len(got), len(want))
		}
	}
	sign := func(cas []*x509.Certificate, gen uint64, by *x509.Certificate, key crypto.Signer) []byte {
		t.Helper()
		b, err := signBundle(cas, gen, by, key)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	share(bundlePEM([]*x509.Certificate{genuine, rogue}))
	expect("unsigned, adding an authority", genuine)
	share(sign([]*x509.Certificate{genuine, rogue}, 1, rogue, rk))
	expect("signed by the authority it adds", genuine)
	vouched := sign([]*x509.Certificate{genuine, other}, 1, genuine, key)
	// The genuine signature moved onto another list of authorities.
	sig, _ := pem.Decode(vouched[len(bundlePEM([]*x509.Certificate{genuine, other})):])
	if sig == nil || sig.Type != bundleSigType {
		t.Fatal("no signature block after the certificates")
	}
	share(append(bundlePEM([]*x509.Certificate{genuine, rogue}), pem.EncodeToMemory(sig)...))
	expect("a signature over other authorities", genuine)
	// The genuine signature claiming another generation.
	sig.Headers["Generation"] = "9"
	share(append(bundlePEM([]*x509.Certificate{genuine, other}), pem.EncodeToMemory(sig)...))
	expect("a signature for another generation", genuine)
	share(vouched)
	expect("signed by the trusted authority", genuine, other)
	if b, _ := os.ReadFile(filepath.Join(dir, caFile)); bytes.Contains(b, []byte(bundleSigType)) {
		t.Fatal("the signature was written into ca.pem")
	}
	share(bundlePEM([]*x509.Certificate{other}))
	expect("unsigned, leaving out this node's issuer", genuine, other)
	// Nodes of earlier versions share an authority's retirement unsigned:
	// anyone holding a member's certificate could.
	share(bundlePEM([]*x509.Certificate{genuine}))
	expect("unsigned, retiring an authority", genuine, other)
	share(sign([]*x509.Certificate{genuine}, 2, genuine, key))
	expect("retiring the newest authority without its signature", genuine, other)
	share(sign([]*x509.Certificate{genuine}, 2, other, otherKey))
	expect("retiring, signed by the newest authority", genuine)
	// The bundle taken before, shared again with its valid signature.
	share(vouched)
	expect("an earlier bundle shared again", genuine)
	share(sign([]*x509.Certificate{genuine}, 7, genuine, key))
	share(sign([]*x509.Certificate{genuine, other}, 6, genuine, key))
	expect("a bundle older than the last one taken", genuine)
	if again, err := New(Options{Dir: dir, Node: "n", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}); err != nil || again.ident().gen != 7 {
		t.Fatalf("the generation taken last not kept: %v", err)
	}
	// A rotation here: the key is the new authority's, the certificate
	// still the old one's until renewed.
	if err := c.RotateCA(); err != nil {
		t.Fatal(err)
	}
	newCA := c.ident().ca
	expect("rotation", genuine, newCA)
	it, found := c.Get(nsCA, "bundle")
	var text string
	if !found || json.Unmarshal(it.Data, &text) != nil {
		t.Fatal("the rotation's bundle was not shared")
	}
	cas, sigs, err := parseBundle([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if s := signatures(cas, sigs, []*x509.Certificate{genuine}); len(s) != 1 || s[0].gen != 8 {
		t.Fatalf("the rotation's bundle is not signed by the authority the nodes trust, for the next generation: %+v", s)
	}
	share(bundlePEM([]*x509.Certificate{genuine}))
	expect("unsigned, leaving out the authority whose key this node holds", genuine, newCA)
	share(sign([]*x509.Certificate{genuine}, 20, genuine, key))
	expect("signed, leaving out the authority whose key this node holds", genuine, newCA)
	if !c.CanAdmit() {
		t.Fatal("the node lost its authority")
	}
}

// TestRotationBundleReplayed: the bundle that finished a rotation, shared
// again during the next one, changes nothing; the node keeps both
// authorities and its own.
func TestRotationBundleReplayed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "n")
	if err := Init(dir, "unit", "n"); err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{Dir: dir, Node: "n", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.RotateCA(); err != nil {
		t.Fatal(err)
	}
	if err := c.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.FinishCARotation(false); err != nil {
		t.Fatal(err)
	}
	finished, ok := c.Get(nsCA, "bundle")
	if !ok {
		t.Fatal("the finished rotation's bundle was not shared")
	}
	if err := c.RotateCA(); err != nil {
		t.Fatal(err)
	}
	before := authorities(c)
	if len(before) != 2 {
		t.Fatalf("%d authorities during the rotation", len(before))
	}
	replay := finished
	replay.Rev = time.Now().UnixNano()
	replay.Node = "m"
	c.applyBundle(replay)
	if got := authorities(c); !slices.Equal(got, before) {
		t.Fatalf("the earlier bundle changed the trust: %d authorities", len(got))
	}
	if !c.CanAdmit() {
		t.Fatal("the node lost its authority")
	}
}

// TestRetiredKeyHolder: a node that holds the key of the authority a
// rotation retires (a copy of ca-key.pem) takes the finishing bundle, which
// the retired authority signed as well, and no bundle retiring it without
// that signature.
func TestRetiredKeyHolder(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "a")
	if err := Init(dir, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(Options{Dir: dir, Node: "a", Log: logger})
	if err != nil {
		t.Fatal(err)
	}
	// The second holder: the same files, before the rotation.
	other := filepath.Join(base, "b")
	if err := os.CopyFS(other, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	b, err := New(Options{Dir: other, Node: "a", Log: logger})
	if err != nil {
		t.Fatal(err)
	}
	old := b.ident().ca
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.RotateCA(); err != nil {
		t.Fatal(err)
	}
	started, _ := a.Get(nsCA, "bundle")
	b.applyBundle(started)
	if len(b.ident().cas) != 2 {
		t.Fatal("the rotation's bundle not taken")
	}
	if err := b.FinishCARotation(true); err == nil {
		t.Fatal("a rotation finished on a node without the new authority's key")
	}
	if err := a.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	newCA := newest(a.ident().cas)
	key := a.ident().caKey.(*ecdsa.PrivateKey)
	only := sign1(t, []*x509.Certificate{newCA}, 5, newCA, key)
	data, _ := json.Marshal(string(only))
	b.applyBundle(Item{NS: nsCA, Key: "bundle", Node: "m", Rev: time.Now().UnixNano(), Data: data})
	if len(b.ident().cas) != 2 || !b.CanAdmit() {
		t.Fatal("the authority whose key the node holds retired without its signature")
	}
	// The second holder renewed from the new authority, as every node
	// does before the rotation is finished.
	nodeKey, csr, err := newRequest("a")
	if err != nil {
		t.Fatal(err)
	}
	der, err := issue(newCA, key, csr, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.install(nodeKey, der, b.ident().cas); err != nil {
		t.Fatal(err)
	}
	if err := a.FinishCARotation(true); err != nil {
		t.Fatal(err)
	}
	finished, _ := a.Get(nsCA, "bundle")
	b.applyBundle(finished)
	if got := authorities(b); !slices.Equal(got, fps(newCA)) {
		t.Fatalf("the finished rotation not taken: %d authorities", len(got))
	}
	if containsCert(b.ident().cas, old) {
		t.Fatal("the retired authority still trusted")
	}
}

func sign1(t *testing.T, cas []*x509.Certificate, gen uint64, by *x509.Certificate, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := signBundle(cas, gen, by, key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRPCReplyFromAnotherLink: a call's answer is taken only from the link
// the call went on.
func TestRPCReplyFromAnotherLink(t *testing.T) {
	c := &Cluster{self: Member{Name: "a"}, st: newStore(), log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		members: map[string]*Member{"x": {Name: "x", State: "alive"}, "y": {Name: "y", State: "alive"}}}
	mk := func(name string) *link {
		return &link{c: c, name: name, out: make(chan *Frame, 16), quit: make(chan struct{})}
	}
	lx, ly := mk("x"), mk("y")
	c.links = map[string]*link{"x": lx, "y": ly}
	var out string
	done := make(chan error, 1)
	go func() { done <- c.Call(context.Background(), "x", "echo", "hi", &out) }()
	req := <-lx.out
	if req.T != "rpc" || req.ID == 0 {
		t.Fatalf("call frame %+v", req)
	}
	c.dispatch(ly, &Frame{T: "rpcr", ID: req.ID, Body: json.RawMessage(`"forged"`)})
	select {
	case err := <-done:
		t.Fatalf("answer taken from another link: %v %q", err, out)
	case <-time.After(200 * time.Millisecond):
	}
	c.dispatch(lx, &Frame{T: "rpcr", ID: req.ID, Body: json.RawMessage(`"real"`)})
	if err := <-done; err != nil || out != "real" {
		t.Fatalf("answer: %v %q", err, out)
	}
}

// FuzzBundle: whatever another node shares as the trust bundle, reading it
// fails cleanly, and a signature counts only for the very list of
// authorities it was made for.
func FuzzBundle(f *testing.F) {
	ca, key := newAuthority(f, "genuine", time.Now().Add(-time.Hour))
	other, _ := newAuthority(f, "other", time.Now().Add(-time.Hour))
	signedFor := []*x509.Certificate{ca, other}
	signed, err := signBundle(signedFor, 3, ca, key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signed)
	f.Add(bundlePEM(signedFor))
	f.Add(bundlePEM([]*x509.Certificate{other, ca}))
	f.Add(append(bundlePEM([]*x509.Certificate{other}), signed[len(bundlePEM(signedFor)):]...))
	f.Add(bytes.Replace(signed, []byte("Generation: 3"), []byte("Generation: 4"), 1))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{})
	want := bundleMessage(signedFor, 3)
	f.Fuzz(func(t *testing.T, b []byte) {
		cas, sigs, err := parseBundle(b)
		if err != nil {
			return
		}
		if len(cas) == 0 {
			t.Fatal("a bundle without authorities read")
		}
		for _, s := range signatures(cas, sigs, []*x509.Certificate{ca}) {
			if !bytes.Equal(bundleMessage(cas, s.gen), want) {
				t.Fatal("a signature counted for authorities or a generation it was not made for")
			}
		}
	})
}
