//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netns"
)

// The primary test preserves both hosts' kernel state. Only the two edge
// processes stop. Neither phone registers again before the first call.
// The control replaces both network namespaces, so the same kind of clean
// receipt and phone snapshot must be insufficient to restore protection.
func TestSiteLossMobileRestart(t *testing.T) {
	requireLossNamespace(t)
	for _, kind := range []string{"rx", "n5", "new-kernels"} {
		t.Run(kind, func(t *testing.T) { runMobileRestart(t, kind) })
	}
}

// The new child inherits the original edge's isolated network namespace.
// Do not return the parent thread to the runtime outside its own namespace.
func (f *lossFace) startReplacement(t *testing.T, cmd *exec.Cmd) error {
	t.Helper()
	runtime.LockOSThread()
	home, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer home.Close()
	defer func() {
		lossCheck(t, netns.Set(home))
		runtime.UnlockOSThread()
	}()
	if err := netns.Set(f.ns); err != nil {
		return err
	}
	cmd.SysProcAttr.Cloneflags = 0
	return cmd.Start()
}

func (g *lossGround) restartOn(t *testing.T, old *lossNode, host *lossFace) *lossNode {
	t.Helper()
	if host == nil {
		return g.again(t, old)
	}
	back := &lossNode{lossSpec: old.lossSpec}
	launchLossNodeAt(t, g.bridge, back, host)
	g.nodes[slices.Index(g.nodes, old)] = back
	return back
}

func (n *lossNode) restartFileBytes(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join(n.Data, name)
	info, err := os.Stat(path)
	lossCheck(t, err)
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("%s on %s is accessible outside the owner", name, n.Name)
	}
	b, err := os.ReadFile(path)
	lossCheck(t, err)
	if name == restartFile {
		identity := filepath.Join(n.Dir, restartIdentity)
		other, err := os.ReadFile(identity)
		lossCheck(t, err)
		st, err := os.Stat(identity)
		lossCheck(t, err)
		if !bytes.Equal(b, other) || st.Mode().Perm()&0077 != 0 {
			t.Fatal("inconsistent restart evidence or identity file permissions")
		}
	}
	return b
}

func checkRestartFiles(t *testing.T, holder, spare *lossNode, phones ...*lossMobile) {
	t.Helper()
	h := holder.restartFileBytes(t, restartFile)
	s := spare.restartFileBytes(t, restartFile)
	var own, witness restartReceipt
	lossCheck(t, json.Unmarshal(h, &own))
	lossCheck(t, json.Unmarshal(s, &witness))
	if own.Kind != "owner" || witness.Kind != "witness" || !validTurn(own.Turn) || own.Turn != witness.Turn {
		t.Fatal("missing or mismatched clean shutdown receipts")
	}
	if b := spare.restartFileBytes(t, "pcscf-ues.json"); string(b) != "null" {
		t.Fatal("standby persisted a phone table")
	}
	table := holder.restartFileBytes(t, "pcscf-ues.json")
	for i, p := range phones {
		id := []byte(p.IMPI)
		if bytes.Contains(h, id) || bytes.Contains(s, id) || bytes.Contains(table, id) != (i < 2) {
			t.Fatal("receipt contained a subscriber or saved membership was incorrect")
		}
		for _, secret := range [][]byte{p.sa.IK, p.sa.CK} {
			if len(secret) == 0 {
				t.Fatal("phone has no protected key")
			}
			encoded := []byte(base64.StdEncoding.EncodeToString(secret))
			if bytes.Contains(h, encoded) || bytes.Contains(s, encoded) || bytes.Contains(table, encoded) {
				t.Fatal("traffic key written to disk")
			}
		}
	}
}

func runMobileRestart(t *testing.T, kind string) {
	g := newLossGround(t)
	keepKernel := kind != "new-kernels"
	var policy *lossPolicy
	if keepKernel {
		policy = g.policy(t, kind)
		policy.strict = true
	} else {
		kind = ""
	}
	// Keep the seed and registrar running through the whole test. Let the
	// lower-priority edge win first and only then admit the preferred peer.
	core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	role := groundRole{Kind: "edge", Site: "b", Float: groundEdgeVIP, Phones: true, Dual: true, IPsec: true, Policy: kind, RestartPeer: "edge-a"}
	holder := g.add(t, "edge-b", 100, role)
	eventuallyApp(t, "the lower priority holder", func() bool {
		st := holder.look(t)
		return st.Holds && st.Holds6
	})
	role.Site, role.RestartPeer = "a", "edge-b"
	spare := g.add(t, "edge-a", 200, role)
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, bob, carol := g.phone(t, 1, groundEdgeVIP6), g.phone(t, 2, groundEdgeVIP), g.phone(t, 3, groundEdgeVIP)
	kept := []*lossMobile{alice, bob}
	for _, p := range kept {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	// Identify the original grants before the third phone registers.
	var grants []string
	if policy != nil {
		eventuallyApp(t, "both signalling grants", func() bool { return policy.signalling() == 2 })
		policy.mu.Lock()
		for key := range policy.open {
			grants = append(grants, key)
		}
		policy.mu.Unlock()
	}
	checkGrants := func() {
		t.Helper()
		if policy == nil {
			return
		}
		policy.mu.Lock()
		defer policy.mu.Unlock()
		if len(grants) != 2 || len(policy.open) != 2 || len(policy.unknown) != 0 {
			t.Fatalf("signalling grants at start=%d now=%d unexpected policy requests=%d", len(grants), len(policy.open), len(policy.unknown))
		}
		for _, id := range grants {
			if current := policy.open[id]; current == nil || current.voice {
				t.Fatal("original signalling grant replaced")
			}
		}
	}
	g.protect(t, carol)
	lossCheck(t, carol.Register(ctx, 600))
	eventuallyApp(t, "all three phones shared before withdrawal", func() bool {
		return holder.look(t).Protected == 3 && spare.look(t).Kept == 3 && (policy == nil || policy.signalling() == 3)
	})
	lossCheck(t, carol.Register(ctx, 0))
	eventuallyApp(t, "withdrawn phone removed at both edges", func() bool {
		return holder.look(t).Protected == 2 && spare.look(t).Kept == 2
	})
	var first, second *lossFace
	if keepKernel {
		first, second = holder.face(t), spare.face(t)
	}
	before := make([]uint32, len(kept))
	for i, p := range kept {
		n, refused := p.heardUpTo(t, p.sa)
		if n == 0 || refused != 0 {
			t.Fatal("invalid initial protected packet state")
		}
		before[i] = n
	}
	eventuallyApp(t, "both console checks identify the owner before maintenance", func() bool {
		observe := groundAsk{RestartCheck: true}
		h, w := holder.tell(t, observe).RestartCheck, spare.tell(t, observe).RestartCheck
		return h != nil && w != nil && h.Status == "ok" && w.Status == "ok" && strings.Contains(h.Detail, "This edge holds") && strings.Contains(w.Detail, "directly confirmed that "+holder.Name+" holds")
	})
	spare.stop()
	holder.stop()
	checkRestartFiles(t, holder, spare, alice, bob, carol)
	checkGrants()

	// Start the preferred peer first. Do not wait for its election before
	// launching the other process. Neither one can have the peer's keys on disk.
	at := time.Now()
	spare = g.restartOn(t, spare, second)
	holder = g.restartOn(t, holder, first)
	eventuallyApp(t, "one owner of both addresses after coordinated restart", func() bool {
		passive := spare.look(t)
		if passive.Holds || passive.Holds6 || passive.Phones != 0 {
			t.Fatal("preferred peer took the pair or served registrations")
		}
		st := holder.look(t)
		return st.Holds && st.Holds6 && len(st.Alive) == 3 && len(passive.Alive) == 3 && len(core.look(t).Alive) == 3
	})
	for _, n := range []*lossNode{holder, spare} {
		if len(n.restartFileBytes(t, restartFile)) != 0 {
			t.Error("previous shutdown evidence still present")
		}
	}
	st := holder.look(t)
	t.Logf("RESTART after=%v previous_owner=%t protected=%d active=%d retained_kernel=%t", time.Since(at), st.Holds && st.Holds6, st.Protected, st.Phones, keepKernel)
	if !keepKernel {
		if st.Phones != 0 || st.Protected != 0 || spare.look(t).Kept != 0 {
			t.Fatal("registration accepted with missing kernel associations")
		}
		for _, p := range kept {
			p.attach()
			lossCheck(t, p.Register(ctx, 600))
			if p.agreed != 2 {
				t.Fatal("fresh registration did not negotiate new protection")
			}
		}
		if holder.look(t).Protected != 2 || groundTry(t, ctx, alice, bob) != "200 OK" {
			t.Fatal("service did not return after fresh protected registration")
		}
		return
	}
	if st.Phones != 2 || st.Protected != 2 {
		t.Fatal("owner did not restore exactly the two protected registrations")
	}
	eventuallyApp(t, "two protected registrations copied to the preferred peer", func() bool { return spare.look(t).Kept == 2 })
	checkGrants()
	id := alice.call(t, ctx, bob).CallID
	checkDualEdge(t, holder, spare, edgeLoss{ipv6: 1, ipsec: true}, id, alice, bob)
	eventuallyApp(t, "both voice grants and call legs", func() bool {
		return len(policy.voice()) == 2 && holder.look(t).answered("pcscf", id) == 2 && core.look(t).answered("scscf", id) == 2
	})
	if !hear(t, &alice.lossEnd, &bob.lossEnd) {
		t.Fatal("no two-way audio after restart")
	}
	if bye, told := groundHangUp(t, ctx, id, bob, &alice.lossEnd); bye != "200 OK" || !told {
		t.Fatalf("hangup got %s, other end notified=%t", bye, told)
	}
	eventuallyApp(t, "media and call legs cleared", func() bool {
		st := holder.look(t)
		return st.Relays == 0 && st.recorded("pcscf", id) == 2 && core.look(t).answered("scscf", id) == 0
	})
	policy.settled(t, 2, "")
	checkGrants()
	for i, p := range kept {
		if n, refused := p.heardUpTo(t, p.sa); n <= before[i] || refused != 0 || p.agreed != 1 {
			t.Fatalf("phone %d did not advance on its original protected association", i+1)
		}
	}
	if got := groundTry(t, ctx, alice, carol); got != "480 Temporarily Unavailable" {
		t.Fatalf("withdrawn phone returned %s", got)
	}
	// The active edge and standby must never have swapped roles in between
	// polls. Each node appends both process lifetimes to the same log.
	for _, n := range []*lossNode{holder, spare} {
		log, err := os.ReadFile(lossLog(n.lossSpec))
		lossCheck(t, err)
		want := 0
		if n == holder {
			want = 2
		}
		if got := bytes.Count(log, []byte(`msg="floating address taken"`)); got != want {
			t.Fatalf("%s took the pair %d times, want %d", n.Name, got, want)
		}
	}
	t.Log("RESTART two original protected registrations and signalling grants, two-way call released, withdrawn phone unreachable")
}
