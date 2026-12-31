package app

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// TestStoppedFunction: a route entry names a stopped node's TAS only when the
// node that advertised the address has stopped for certain and no other TAS
// answers there.
func TestStoppedFunction(t *testing.T) {
	at := map[string][]string{"tas": {"udp:192.0.2.1:7060"}}
	other := map[string][]string{"tas": {"udp:192.0.2.2:7060"}}
	for _, tc := range []struct {
		name    string
		members []cluster.Member
		uri     string
		want    bool
	}{
		{"stopped", []cluster.Member{{Name: "a", State: "dead", SIP: at}, {Name: "b", Self: true, SIP: other}}, "sip:192.0.2.1:7060;lr;tas=o", true},
		{"left", []cluster.Member{{Name: "a", State: "left", SIP: at}}, "sip:192.0.2.1:7060;lr;tas=o", true},
		{"alive", []cluster.Member{{Name: "a", State: "alive", SIP: at}}, "sip:192.0.2.1:7060;lr;tas=o", false},
		{"still heard by another", []cluster.Member{{Name: "a", State: "dead", HeardBy: []string{"c"}, SIP: at}}, "sip:192.0.2.1:7060;lr;tas=o", false},
		{"not certain yet", []cluster.Member{{Name: "a", State: "dead", Unsure: true, SIP: at}}, "sip:192.0.2.1:7060;lr;tas=o", false},
		{"its address answers elsewhere now", []cluster.Member{{Name: "a", State: "dead", SIP: at}, {Name: "b", State: "alive", SIP: at}}, "sip:192.0.2.1:7060;lr;tas=o", false},
		{"another port", []cluster.Member{{Name: "a", State: "dead", SIP: at}}, "sip:192.0.2.1:5060;lr;tas=o", false},
		{"another transport", []cluster.Member{{Name: "a", State: "dead", SIP: at}}, "sip:192.0.2.1:7060;transport=tcp;lr;tas=o", false},
		{"nobody's", []cluster.Member{{Name: "a", State: "dead", SIP: at}}, "sip:192.0.2.9:7060;lr;tas=o", false},
	} {
		u, err := sip.ParseURI(tc.uri)
		if err != nil {
			t.Fatal(err)
		}
		if got := stoppedFunction(tc.members, "tas", &u); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestGoneAddrs: requests to an address fail at once only when nobody that goes
// on has it.
func TestGoneAddrs(t *testing.T) {
	at := func(s ...string) map[string][]string { return map[string][]string{"scscf": s} }
	got := goneAddrs([]cluster.Member{
		{Name: "me", Self: true, SIP: at("udp:192.0.2.1:5060")},
		{Name: "a", State: "dead", SIP: at("udp:192.0.2.1:5060", "udp:192.0.2.2:5060", "tcp:192.0.2.3:5060")},
		{Name: "b", State: "alive", SIP: at("udp:192.0.2.3:5060")},
		{Name: "c", State: "dead", Unsure: true, SIP: at("udp:192.0.2.4:5060")},
		{Name: "d", State: "left", SIP: at("udp:192.0.2.5:5060")},
	})
	if len(got) != 2 || !got[netip.MustParseAddrPort("192.0.2.2:5060")] || !got[netip.MustParseAddrPort("192.0.2.5:5060")] {
		t.Errorf("gone: %v", got)
	}
}

// TestOwnURI: what only one core can take back goes to an address that no other
// core has, at the port of its name rather than at one for carriers.
func TestOwnURI(t *testing.T) {
	floating := func(ip netip.Addr) bool { return ip == netip.MustParseAddr("192.0.2.11") }
	for want, listeners := range map[string][]string{
		"sip:192.0.2.1:6060":                   {"udp:192.0.2.1:5082", "tcp:192.0.2.1:6060", "udp:192.0.2.1:6060", "udp:192.0.2.11:5080"},
		"sip:192.0.2.1:5082":                   {"udp:192.0.2.11:6060", "udp:192.0.2.1:5082"},
		"sip:[2001:db8::1]:6060;transport=tcp": {"tcp:[2001:db8::1]:6060"},
		"":                                     {"udp:192.0.2.11:6060", "udp:0.0.0.0:6060", "udp:core.example:6060"},
	} {
		if got := ownURI(cluster.Member{SIP: map[string][]string{"scscf": listeners}}, "scscf", 6060, floating); got != want {
			t.Errorf("of %q: %q, want %q", listeners, got, want)
		}
	}
}

// TestFatesOfAFailedNodesAddresses: what waits for a failed node's own address
// has nothing to wait for. A floating one is answered by the next node, and what
// waits there is judged by when it began: before that node was there, or since.
// This one learns that late, also when the first node had let go of the address
// before it said goodbye.
func TestFatesOfAFailedNodesAddresses(t *testing.T) {
	const own, vip = "192.0.2.1:5060", "192.0.2.10:5060"
	at := map[string][]string{"pcscf": {"udp:" + own, "udp:" + vip}}
	next := cluster.Member{Name: "b", State: "alive", SIP: map[string][]string{"pcscf": {"udp:192.0.2.2:5060", "udp:" + vip}}}
	now := time.Now()
	held := func(state string, held bool, lost time.Time) cluster.Member {
		return cluster.Member{Name: "a", State: state, SIP: at, Lost: lost, Floating: []failover.Claim{{Address: "192.0.2.10", Held: held}}}
	}
	dead := held("dead", true, now.Add(time.Second))
	for _, tc := range []struct {
		name    string
		members []cluster.Member
		want    txn.Fate
	}{{"another node stands by", []cluster.Member{dead, next}, txn.Moved}, {"nobody does", []cluster.Member{dead}, txn.Gone}} {
		fate := (&App{}).fates(dead, goneAddrs(tc.members))
		if got := fate[netip.MustParseAddrPort(vip)]; got != tc.want {
			t.Errorf("%s: the floating address is taken for %v, want %v", tc.name, got, tc.want)
		}
		if got := fate[netip.MustParseAddrPort(own)]; got != txn.Gone {
			t.Errorf("%s: the node's own address is taken for %v", tc.name, got)
		}
	}
	g, ip := newGoneNodes(), netip.MustParseAddr("192.0.2.10")
	g.note([]cluster.Member{held("alive", true, time.Time{})}, now)
	if got := g.until(dead, ip); !got.Equal(dead.Lost) {
		t.Errorf("a node that failed had the address until %v", got)
	}
	g.note([]cluster.Member{held("alive", false, time.Time{}), next}, now)
	g.note([]cluster.Member{held("left", false, now.Add(time.Second)), next}, now.Add(time.Second))
	if got := g.until(held("left", false, now.Add(time.Second)), ip); !got.Equal(now) {
		t.Errorf("a node that let go of the address had it until %v after that", got.Sub(now))
	}
	// A phone rings behind the holder, and the node that only stands by for the
	// address fails: the call is none of that node's.
	if got := newGoneNodes().until(held("dead", false, now.Add(time.Second)), ip); !got.IsZero() {
		t.Errorf("a node that only stood by for the address had it until %v", got)
	}
}
