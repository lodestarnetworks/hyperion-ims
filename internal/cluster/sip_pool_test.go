package cluster

import (
	"slices"
	"testing"
	"time"
)

func TestSIPPoolRoutingWithoutCounters(t *testing.T) {
	const role = "scscf"
	node := func(name string) *Member {
		return &Member{Name: name, Roles: []string{role}, State: "alive", SIP: map[string][]string{role: {"udp:" + name, "tcp:" + name}, "other": {"ignored"}}}
	}
	a, b, c := node("a"), node("b"), node("c")
	c.Site = "remote"
	cl := &Cluster{self: *a, members: map[string]*Member{"b": b, "c": c}}
	cl.opt.Heartbeat = time.Second
	calls := 0
	cl.SetStats(func() map[string]int64 { calls++; return map[string]int64{"ues": int64(calls)} })
	check := func(order ...string) {
		t.Helper()
		before := calls
		got := cl.SIPPool(role, "key")
		if calls != before {
			t.Fatal("routing collected operational counters")
		}
		var want []string
		for _, n := range order {
			want = append(want, "udp:"+n, "tcp:"+n)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %q want %q", got, want)
		}
		got[0] = "changed"
		var all []string
		for _, m := range cl.Pool(role, "key") {
			if m.Name == "a" && m.Stats["ues"] != int64(before+1) {
				t.Error("full pool missing current counters")
			}
			all = append(all, m.SIP[role]...)
		}
		if !slices.Equal(all, want) || calls != before+1 {
			t.Fatalf("full pool %q, stats calls %d", all, calls-before)
		}
	}
	check("a", "b", "c")
	b.joined = time.Now()
	check("a", "c", "b")
	c.State = "dead"
	check("a", "b")
	cl.heirs = map[string]*Member{"b": b}
	check("b", "a")
	if cl.SIPPool("absent", "key") != nil {
		t.Fatal("unknown SIP role returned endpoints")
	}
}
