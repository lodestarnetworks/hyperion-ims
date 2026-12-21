package cluster

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// TestCertificateRotation: a node renews its certificate over its link
// without dropping it; a node cannot get a certificate for another name;
// the authority is rotated (every node moves to the new one by itself),
// the old one retired, and a restarted node still joins in.
func TestCertificateRotation(t *testing.T) {
	base := t.TempDir()
	dirA, dirB, dirC := filepath.Join(base, "a"), filepath.Join(base, "b"), filepath.Join(base, "c")
	if err := Init(dirA, "test", "a"); err != nil {
		t.Fatal(err)
	}
	a, _ := start(t, opts(dirA, "a", "x"))
	join(t, a, dirB, "b")
	join(t, a, dirC, "c")
	ob, oc := opts(dirB, "b", "x", a.Addr()), opts(dirC, "c", "y", a.Addr())
	ob.RenewCheck, oc.RenewCheck = 100*time.Millisecond, 100*time.Millisecond
	b, _ := start(t, ob)
	c, _ := start(t, oc)
	all := []*Cluster{a, b, c}
	eventually(t, "the mesh", func() bool {
		for _, n := range all {
			if !n.Alive("a") || !n.Alive("b") || !n.Alive("c") {
				return false
			}
		}
		return true
	})
	// Renewal over the link.
	before := b.ident().cert.Leaf.SerialNumber
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := b.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	after := b.ident().cert.Leaf
	if after.SerialNumber.Cmp(before) == 0 || time.Until(after.NotAfter) < 390*24*time.Hour || time.Until(after.NotAfter) > 400*24*time.Hour {
		t.Fatalf("renewed certificate: serial %v, expires %v", after.SerialNumber, after.NotAfter)
	}
	if !a.Alive("b") || !c.Alive("b") {
		t.Fatal("renewal dropped links")
	}
	// Only one's own name.
	_, csr, _ := newRequest("c")
	var rep renewReply
	if err := b.Call(ctx, "a", "cluster.renew", renewRequest{CSR: csr.Raw}, &rep); err == nil {
		t.Fatal("b got a certificate for c")
	}
	// Rotation: new authority, everyone moves.
	old := a.ident().caFP
	if err := a.RotateCA(); err != nil {
		t.Fatal(err)
	}
	newFP := a.ident().caFP
	if newFP == old {
		t.Fatal("the authority did not change")
	}
	eventually(t, "every node on the new authority", func() bool {
		for _, n := range all {
			st := n.Status()
			if st.CertIssuer != newFP || len(st.Authorities) != 2 {
				return false
			}
		}
		for _, m := range a.Members() {
			if m.CA != newFP {
				return false
			}
		}
		return true
	})
	if err := a.FinishCARotation(false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the old authority retired everywhere", func() bool {
		for _, n := range all {
			if len(n.Status().Authorities) != 1 {
				return false
			}
		}
		return true
	})
	// A node restarted after all this reconnects with what it holds now.
	c.Stop()
	c2, _ := start(t, oc)
	eventually(t, "c back in the mesh", func() bool { return a.Alive("c") && b.Alive("c") && c2.Alive("a") && c2.Alive("b") })
	// New nodes join under the new authority.
	join(t, a, filepath.Join(base, "d"), "d")
	d, _ := start(t, opts(filepath.Join(base, "d"), "d", "x", a.Addr()))
	eventually(t, "d joined", func() bool { return a.Alive("d") && b.Alive("d") && d.Alive("c") })
}
