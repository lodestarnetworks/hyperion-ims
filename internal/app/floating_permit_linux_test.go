//go:build linux

package app

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

func permitFixture(t *testing.T) (*App, *fakeInterface, func(...cluster.Member) bool) {
	t.Helper()
	fi := &fakeInterface{}
	fi.install(t)
	cfg := floatConfig("a", 1)
	dir := filepath.Join(t.TempDir(), "permit")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg.Cluster.FloatingPermit = dir
	cfg.Cluster.Floating[0].Preempt = true
	a := floatApp(t, cfg)
	f := a.float
	p := f.permit
	if err := p.open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	f.ready = time.Now()
	f.settle = time.Minute
	a.requestPermit()
	if p.request == "" {
		t.Fatal("missing initial request")
	}
	return a, fi, func(peers ...cluster.Member) bool {
		own := member("a", true, false, 1)
		a.electAmong("a", append([]cluster.Member{own}, peers...))
		return f.holds(netip.MustParseAddr(edgeVIP))
	}
}

func writeGrant(t *testing.T, p *floatingPermit, b string) {
	t.Helper()
	file := filepath.Join(p.path, "next")
	if err := os.WriteFile(file, []byte(b), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file, filepath.Join(p.path, "grant")); err != nil {
		t.Fatal(err)
	}
}

func TestFloatingPermitElection(t *testing.T) {
	a, fi, elect := permitFixture(t)
	f, p := a.float, a.float.permit
	if elect() || fi.list() != "" {
		t.Fatal("elected without a permit")
	}
	c := f.claims()[0]
	if c.Held || !c.Waiting || c.Preempt || c.Priority != failover.LastRank || c.Permit != permitWaiting {
		t.Fatalf("barred member advertised as eligible: %+v", c)
	}
	before := p.request
	writeGrant(t, p, before)
	other := member("b", false, false, 255)
	other.Floating[0].Waiting = true
	other.Floating[0].Permit = permitWaiting
	if !elect(other) || !elect() || !p.active.Load() || f.claims()[0].Permit != permitGranted {
		t.Fatal("authorised owner blocked on startup or isolation")
	}
	// Atomic substitution of IDENTICAL bytes is still retirement of the
	// old grant. Revocation also beats a late ballot and planned renewal.
	writeGrant(t, p, before)
	f.until = time.Now().Add(-time.Minute)
	f.missing.Store(true)
	if elect() || p.active.Load() || p.request == before || p.request == "" || fi.has || p.check().Status != "fail" {
		t.Fatal("reused a grant after replacement")
	}
	for range 10 {
		if elect() {
			t.Fatal("returned on stale grant")
		}
	}
	if strings.Count(fi.list(), "take") != 1 {
		t.Fatalf("moves %s", fi.list())
	}
	writeGrant(t, p, p.request)
	if !elect() {
		t.Fatal("fresh grant was blocked")
	}
	if err := os.Remove(filepath.Join(p.path, "grant")); err != nil {
		t.Fatal(err)
	}
	if elect() || fi.has || p.active.Load() {
		t.Fatal("grant removal left a holder")
	}
}

func TestFloatingPermitPeerVeto(t *testing.T) {
	for _, state := range []string{"", permitGranted, "other", permitWaiting} {
		t.Run("peer-"+state, func(t *testing.T) {
			a, fi, elect := permitFixture(t)
			p := a.float.permit
			first := p.request
			writeGrant(t, p, first)
			if !elect() {
				t.Fatal("initial election")
			}
			m := member("b", false, state == permitWaiting, 200)
			m.Floating[0].Permit = state
			m.Floating[0].Waiting = state == permitWaiting
			if elect(m) || fi.has || p.active.Load() || p.request == first || elect() {
				t.Fatal("competing grant was not retired across a split")
			}
		})
	}
}

func TestFloatingPermitUnknownRelease(t *testing.T) {
	a, fi, elect := permitFixture(t)
	f, p := a.float, a.float.permit
	original := f.release
	old := p.request
	writeGrant(t, p, old)
	if !elect() {
		t.Fatal("not held")
	}
	f.release = func(failover.Address) error { return errors.New("interface busy") }
	if err := os.Remove(filepath.Join(p.path, "grant")); err != nil {
		t.Fatal(err)
	}
	if elect() || !fi.has || p.request != "" || !p.fault.Load() {
		t.Fatal("release failure certified")
	}
	b, err := os.ReadFile(filepath.Join(p.path, "request"))
	if err != nil || string(b) != old {
		t.Fatalf("false clearance: %v", err)
	}
	if err := original(f.addrs[0]); err != nil {
		t.Fatal(err)
	}
	fi.unknown = errors.New("could not observe")
	if elect() || p.request != "" {
		t.Fatal("uncertain address treated as absent")
	}
	fi.unknown = nil
	if elect() || p.request == "" || p.request == old {
		t.Fatal("missing fresh turn after observed release")
	}
	fi.has = true
	writeGrant(t, p, p.request)
	if elect() || p.request != "" || p.active.Load() {
		t.Fatal("an existing entry treated as a newly acquired lease")
	}
}

func TestFloatingPermitPreservesQuorum(t *testing.T) {
	a, fi, elect := permitFixture(t)
	f, p := a.float, a.float.permit
	f.quorum = "on"
	writeGrant(t, p, p.request)
	other := member("b", false, false, 10)
	other.State = "dead"
	if elect(other) || !p.active.Load() || fi.has {
		t.Fatal("grant supplanted the majority check")
	}
}

func TestFloatingPermitDirectory(t *testing.T) {
	a, _, elect := permitFixture(t)
	p := a.float.permit
	for _, path := range []string{p.path, p.path + "-link", p.path + "-bad", p.path + "-parent/permit"} {
		second := &floatingPermit{path: path}
		switch path {
		case p.path + "-link":
			if err := os.Symlink(p.path, path); err != nil {
				t.Fatal(err)
			}
		case p.path + "-bad":
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0755); err != nil {
				t.Fatal(err)
			}
		case p.path + "-parent/permit":
			if err := os.Symlink(filepath.Dir(p.path), p.path+"-parent"); err != nil {
				t.Fatal(err)
			}
		}
		if second.open() == nil {
			second.close()
			t.Fatal("duplicate owner or unsafe directory accepted")
		}
	}
	writeGrant(t, p, p.request)
	if !elect() {
		t.Fatal("initial grant")
	}
	if err := os.Rename(p.path, p.path+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p.path, 0700); err != nil {
		t.Fatal(err)
	}
	writeGrant(t, p, p.request)
	if elect() || p.request != "" {
		t.Fatal("replaced directory accepted")
	}
}

func TestFloatingPermitMalformed(t *testing.T) {
	a, fi, elect := permitFixture(t)
	p := a.float.permit
	path := filepath.Join(p.path, "grant")
	for _, b := range []string{"", p.request + "\n", strings.TrimSpace(p.request), strings.Repeat("x", 4096), "other\x00"} {
		writeGrant(t, p, b)
		if elect() {
			t.Fatalf("accepted invalid grant of %d bytes", len(b))
		}
	}
	writeGrant(t, p, p.request)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if elect() {
		t.Fatal("accepted public grant")
	}
	remove := func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for _, makeFile := range []func() error{
		func() error { return unix.Mkfifo(path, 0600) },
		func() error { return os.Link(filepath.Join(p.path, "request"), path) },
		func() error { return os.Symlink("request", path) },
		func() error { return os.Mkdir(path, 0700) },
	} {
		remove()
		if err := makeFile(); err != nil {
			t.Fatal(err)
		}
		if elect() {
			t.Fatal("non-private file accepted")
		}
	}
	remove()
	if fi.list() != "" {
		t.Fatalf("interface changed: %s", fi.list())
	}
	// Even a private matching file must not take the address if the
	// process's own request was altered.
	writeGrant(t, p, p.request)
	if err := os.WriteFile(filepath.Join(p.path, "request"), []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if elect() {
		t.Fatal("changed request accepted")
	}
}

func TestFloatingPermitNotification(t *testing.T) {
	a, _, elect := permitFixture(t)
	var wg sync.WaitGroup
	closeWatch := a.watchPermit(&wg)
	defer wg.Wait()
	defer closeWatch()
	writeGrant(t, a.float.permit, a.float.permit.request)
	select {
	case <-a.float.kick:
		if !elect() {
			t.Fatal("notification did not lead to normal evaluation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no OS notification")
	}
}

// The operator channel accepts one exact short record. Mutations of the
// payload must never be parsed as commands or as partial authorisations.
func FuzzFloatingPermit(f *testing.F) {
	const original = "hyperion-v1 a ABCDEFGHIJKLMNOPQRSTUVWXYZ ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
	for _, example := range []string{original, "", original + "\x00", original + original, strings.TrimSpace(original), strings.Repeat("a", maxPermitBytes+1)} {
		f.Add(example)
	}
	f.Fuzz(func(t *testing.T, payload string) {
		if len(payload) > 4096 {
			return
		}
		dir := filepath.Join(t.TempDir(), "permit")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		p := &floatingPermit{path: dir, node: "a", request: original}
		if err := p.open(); err != nil {
			t.Fatal(err)
		}
		defer p.close()
		if err := p.publish(original); err != nil {
			t.Fatal(err)
		}
		writeGrant(t, p, payload)
		fd, err := p.match()
		if fd != nil {
			fd.Close()
		}
		if (fd != nil && err == nil) != (payload == original) {
			t.Fatal("incorrect decision for grant payload")
		}
	})
}
