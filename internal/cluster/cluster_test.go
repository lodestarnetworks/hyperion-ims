package cluster

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu    sync.Mutex
	items map[string]Item
}

func (r *recorder) handle(it Item) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.items == nil {
		r.items = map[string]Item{}
	}
	r.items[it.NS+"/"+it.Key] = it
}

func (r *recorder) get(k string) (Item, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	it, ok := r.items[k]
	return it, ok
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func opts(dir, node, site string, peers ...string) Options {
	return Options{Dir: dir, Node: node, Site: site, Listen: "127.0.0.1:0", Peers: peers,
		Heartbeat: 50 * time.Millisecond, DeadAfter: 400 * time.Millisecond, AntiEntropy: 200 * time.Millisecond, Version: "test"}
}

func start(t *testing.T, o Options, roles ...string) (*Cluster, *recorder) {
	t.Helper()
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	c.SetLocal(roles, map[string][]string{"scscf": {"udp:127.0.0.1:6060"}}, nil, "")
	for _, ns := range []string{"reg", "svc"} {
		c.Handle(ns, rec.handle)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	return c, rec
}

func join(t *testing.T, via *Cluster, dir, node string) {
	t.Helper()
	tok, err := NewToken(via.opt.Dir, via.Addr(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Join(dir, node, tok, 5*time.Second); err != nil {
		t.Fatalf("join %s: %v", node, err)
	}
	// A token admits one node only.
	if _, err := Join(filepath.Join(t.TempDir(), "again"), node+"-x", tok, 5*time.Second); err == nil || !strings.Contains(err.Error(), "used") {
		t.Fatalf("a used token was accepted again: %v", err)
	}
}

func TestClusterJoinReplicateFailover(t *testing.T) {
	root := t.TempDir()
	da, db, dc := filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(root, "c")
	if err := Init(da, "uk", "man-1"); err != nil {
		t.Fatal(err)
	}
	a, ra := start(t, opts(da, "man-1", "manchester"), "scscf", "icscf")
	join(t, a, db, "lon-1")
	join(t, a, dc, "lon-2")
	if in, _ := ReadInfo(db); in.Name != "uk" || len(in.Peers) == 0 {
		t.Fatalf("joined node's cluster info: %+v", in)
	}
	if s1, _ := ReadSecret(da); len(s1) != 32 || string(s1) != string(must(ReadSecret(dc))) {
		t.Fatal("the cluster secret was not handed to the joining node")
	}
	// b and c only know a (from the join); they find each other by gossip.
	b, rb := start(t, opts(db, "lon-1", "london"), "scscf")
	c, rc := start(t, opts(dc, "lon-2", "london"), "pcscf")
	for _, n := range []*Cluster{a, b, c} {
		eventually(t, n.Name()+" sees everyone", func() bool {
			return n.Alive("man-1") && n.Alive("lon-1") && n.Alive("lon-2")
		})
	}
	// Replication both ways, to every node.
	if _, err := a.Put("reg", "sip:alice@ims", map[string]string{"contact": "x"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*recorder{"lon-1": rb, "lon-2": rc} {
		eventually(t, "item at "+name, func() bool { _, ok := r.get("reg/sip:alice@ims"); return ok })
	}
	b.Delete("reg", "sip:alice@ims")
	eventually(t, "deletion at man-1", func() bool { it, ok := ra.get("reg/sip:alice@ims"); return ok && it.Del })
	// Last writer wins whatever the order.
	_, _ = c.Put("svc", "4477", map[string]int{"v": 1}, time.Time{})
	_, _ = b.Put("svc", "4477", map[string]int{"v": 2}, time.Time{})
	for _, n := range []*Cluster{a, b, c} {
		eventually(t, "convergence at "+n.Name(), func() bool {
			it, ok := n.Get("svc", "4477")
			return ok && string(it.Data) == `{"v":2}`
		})
	}
	// Pools: this node first, then its site, then the rest, once the nodes are
	// no longer new (TestPoolNamesNewNodeLast).
	eventually(t, "lon-1's S-CSCF pool", func() bool { return slices.Equal(names(b.Pool("scscf", "k")), []string{"lon-1", "man-1"}) })
	eventually(t, "lon-2 (an edge) preferring its own site's core", func() bool {
		p := names(c.Pool("scscf", "k"))
		return len(p) == 2 && p[0] == "lon-1"
	})
	if len(c.Pool("scscf", "k")) != 2 {
		t.Fatal("lon-2 does not see both cores")
	}
	// Calls between nodes.
	b.HandleRPC("echo", func(ctx context.Context, from string, body json.RawMessage) (any, error) {
		return map[string]string{"from": from, "body": string(body)}, nil
	})
	var out map[string]string
	if err := a.Call(context.Background(), "lon-1", "echo", "hi", &out); err != nil || out["from"] != "man-1" || out["body"] != `"hi"` {
		t.Fatalf("rpc: %v %v", err, out)
	}
	if err := a.Call(context.Background(), "lon-1", "nope", nil, nil); err == nil {
		t.Fatal("unknown method answered")
	}
	// Failure: lon-1 stops; the others notice and its records change owner.
	if a.Owner("scscf", "sip:bob@ims", "lon-1") != "lon-1" {
		t.Fatal("a live origin should own its records")
	}
	b.Stop()
	eventually(t, "lon-1 seen gone", func() bool { return !a.Alive("lon-1") && !c.Alive("lon-1") })
	if o := a.Owner("scscf", "sip:bob@ims", "lon-1"); o != "man-1" {
		t.Fatalf("owner after failure: %q", o)
	}
	if p := c.Pool("scscf", "k"); len(p) != 1 || p[0].Name != "man-1" {
		t.Fatalf("pool after failure: %+v", names(p))
	}
	// While lon-1 is away, a change happens; it catches up when back.
	_, _ = a.Put("svc", "4488", map[string]int{"v": 7}, time.Time{})
	b2, rb2 := start(t, opts(db, "lon-1", "london"), "scscf")
	eventually(t, "catch-up after restart", func() bool { _, ok := rb2.get("svc/4488"); return ok })
	if it, ok := b2.Get("svc", "4477"); !ok || string(it.Data) != `{"v":2}` {
		t.Fatalf("state kept across restart: %+v %v", it, ok)
	}
	eventually(t, "lon-1 back", func() bool { return a.Alive("lon-1") && c.Alive("lon-1") })
	// Revocation: refused everywhere.
	if err := a.Revoke("lon-2"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "lon-2 refused", func() bool { return !a.Alive("lon-2") && !b2.Alive("lon-2") })
	time.Sleep(300 * time.Millisecond)
	if a.Alive("lon-2") || b2.Alive("lon-2") {
		t.Fatal("a revoked node reconnected")
	}
	st := a.Status()
	if st.Cluster != "uk" || !st.CanAdmit || st.Items["svc"] != 2 {
		t.Fatalf("status: %+v", st)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func names(ms []Member) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Name)
	}
	return out
}

func TestJoinRefusals(t *testing.T) {
	root := t.TempDir()
	da := filepath.Join(root, "a")
	if err := Init(da, "uk", "man-1"); err != nil {
		t.Fatal(err)
	}
	if err := Init(da, "uk", "man-1"); err == nil {
		t.Fatal("init over an existing cluster")
	}
	a, _ := start(t, opts(da, "man-1", "m"))
	// A token naming another authority is refused before anything is sent.
	other := filepath.Join(root, "other")
	if err := Init(other, "elsewhere", "x-1"); err != nil {
		t.Fatal(err)
	}
	tok, err := NewToken(other, a.Addr(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Join(filepath.Join(root, "b"), "lon-1", tok, 3*time.Second); err == nil {
		t.Fatal("joined a cluster the token does not name")
	}
	// A made-up secret for the right cluster is refused by the node.
	good, _ := NewToken(da, a.Addr(), time.Hour)
	tk, _ := parseToken(good)
	tk.Secret = "made-up"
	b, _ := json.Marshal(tk)
	if _, err := Join(filepath.Join(root, "c"), "lon-2", tokenPrefix+base64.RawURLEncoding.EncodeToString(b), 3*time.Second); err == nil || !strings.Contains(err.Error(), "unknown join token") {
		t.Fatalf("made-up secret: %v", err)
	}
	// The node's own name cannot be taken.
	if _, err := Join(filepath.Join(root, "d"), "man-1", good, 3*time.Second); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, err := New(Options{Dir: filepath.Join(root, "missing"), Node: "z"}); err == nil {
		t.Fatal("started without certificates")
	}
	if _, err := New(Options{Dir: da, Node: "someone-else"}); err == nil {
		t.Fatal("started under another node's certificate")
	}
	if _, err := parseToken("nonsense"); err == nil {
		t.Fatal("parsed a bad token")
	}
	if err := (&Cluster{}).Call(context.Background(), "x", "m", nil, nil); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("call without a link: %v", err)
	}
}
