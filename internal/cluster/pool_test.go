package cluster

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestPoolNamesNewNodeLast: a node that has just come back does not know the
// newest calls and registrations yet. For a few heartbeats every node, itself
// included, names it after the others, and then where it belongs.
func TestPoolNamesNewNodeLast(t *testing.T) {
	base := t.TempDir()
	da, db := filepath.Join(base, "a"), filepath.Join(base, "b")
	if err := Init(da, "unit", "a"); err != nil {
		t.Fatal(err)
	}
	start := func(dir, name string, peers ...string) *Cluster {
		o := opts(dir, name, "x", peers...)
		o.Heartbeat, o.DeadAfter = 200*time.Millisecond, 2*time.Second
		return startWith(t, o, func(c *Cluster) { c.SetLocal([]string{"scscf"}, nil, nil, "") })
	}
	pool := func(c *Cluster) (names []string) {
		for _, m := range c.Pool("scscf", "k") {
			names = append(names, m.Name)
		}
		return names
	}
	a := start(da, "a")
	join(t, a, db, "b")
	time.Sleep((newFor + 1) * 200 * time.Millisecond)
	b := start(db, "b", a.Addr())
	eventually(t, "the two nodes", func() bool { return a.Alive("b") && b.Alive("a") })
	if at, bt := pool(a), pool(b); !slices.Equal(at, []string{"a", "b"}) || !slices.Equal(bt, []string{"a", "b"}) {
		t.Errorf("with b new, a names %v and b names %v", at, bt)
	}
	eventually(t, "b first at itself", func() bool { return slices.Equal(pool(b), []string{"b", "a"}) })
	if at := pool(a); !slices.Equal(at, []string{"a", "b"}) {
		t.Errorf("later, a names %v", at)
	}
	// A node that is about to stop sends its own requests to the others, also
	// when their links have closed already.
	b.Leave()
	if bt := pool(b); !slices.Equal(bt, []string{"a", "b"}) {
		t.Errorf("b, leaving, names %v", bt)
	}
	a.Stop()
	eventually(t, "a gone", func() bool { return !b.Alive("a") })
	if bt := pool(b); !slices.Equal(bt, []string{"a", "b"}) {
		t.Errorf("b, stopping, names %v", bt)
	}
}

func TestPoolRanking(t *testing.T) {
	role := []string{"scscf"}
	old, recent := time.Now().Add(-time.Hour), time.Now()
	c := &Cluster{
		opt:  Options{Heartbeat: time.Minute},
		self: Member{Name: "me", Site: "home", Roles: role, Started: recent},
		members: map[string]*Member{
			"a":     {Name: "a", Site: "home", State: "alive", Roles: role, joined: old, RTT: 70},
			"b":     {Name: "b", Site: "home", State: "alive", Roles: role, joined: old, RTT: 2},
			"c":     {Name: "c", Site: "away", State: "alive", Roles: role, joined: old, RTT: 3},
			"d":     {Name: "d", Site: "away", State: "alive", Roles: role, joined: old, RTT: 3},
			"e":     {Name: "e", Site: "away", State: "alive", Roles: role, joined: old, RTT: 1},
			"f":     {Name: "f", Site: "home", State: "alive", Roles: role, joined: recent},
			"g":     {Name: "g", Site: "away", State: "alive", Roles: role, joined: recent},
			"dead":  {Name: "dead", State: "dead", Roles: role},
			"other": {Name: "other", State: "alive", Roles: []string{"sms"}},
		},
	}
	check := func(key string, want ...string) {
		t.Helper()
		got := c.Pool("scscf", key)
		if (got == nil) != (want == nil) || len(got) != len(want) {
			t.Fatalf("key %q: got %d nodes (nil %t), want %v", key, len(got), got == nil, want)
		}
		for i := range got {
			if got[i].Name != want[i] {
				t.Fatalf("key %q: got %q at %d, want %v", key, got[i].Name, i, want)
			}
		}
	}
	for _, key := range []string{"", "x", "phone"} {
		pair := func(a, b string) (string, string) {
			if rendezvous(key, a) > rendezvous(key, b) {
				return a, b
			}
			return b, a
		}
		a, b := pair("a", "b")
		x, y := pair("c", "d")
		check(key, a, b, "e", x, y, "me", "f", "g")
	}
	// More eligible peers than the short pointer buffer, all new.
	c.heirs = map[string]*Member{}
	for i, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} {
		c.heirs[name] = &Member{Name: name, Site: "away", State: "alive", Roles: role, joined: recent, RTT: int64(i)}
	}
	check("x", "a", "b", "c", "d", "e", "f", "g", "h", "i", "me")
	c.heirs = map[string]*Member{"a": c.members["a"], "g": c.members["g"]}
	check("x", "a", "g", "me")
	c.self.Roles = nil
	check("x", "a", "g")
	c.heirs = map[string]*Member{}
	check("x")
	c.heirs, c.members = nil, nil
	check("x")
	c.self.Roles = role
	check("x", "me")
}

func TestPoolAgeBoundary(t *testing.T) {
	cut := time.Unix(100, 0)
	after := cut.Add(time.Nanosecond)
	before := cut.Add(-time.Nanosecond)
	got := knownFirst([]Member{
		{Name: "new1", joined: after}, {Name: "at", joined: cut},
		{Name: "new2", joined: after}, {Name: "old", joined: before},
	}, cut)
	if len(got) != 4 || got[0].Name != "at" || got[1].Name != "old" || got[2].Name != "new1" || got[3].Name != "new2" {
		t.Fatalf("wrong order at age boundary: %v", got)
	}
}

func BenchmarkPoolThreeSites(b *testing.B) {
	role := []string{"scscf"}
	c := &Cluster{
		opt:  Options{Heartbeat: time.Second},
		self: Member{Name: "a", Site: "one", Roles: role},
		members: map[string]*Member{
			"b": {Name: "b", Site: "two", State: "alive", Roles: role, RTT: 5},
			"c": {Name: "c", Site: "three", State: "alive", Roles: role, RTT: 8},
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		if len(c.Pool("scscf", "phone")) != 3 {
			b.Fatal("missing member")
		}
	}
}
