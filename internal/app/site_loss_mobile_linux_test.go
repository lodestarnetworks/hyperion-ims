//go:build linux

package app

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// edgeFindings is what becomes of a call between two mobile phones behind one
// edge when that edge is lost and a standby takes its address.
var edgeFindings = lossFindings{
	{"the audio goes on, on the same ports", "true", "true", ""},
	{"phones the edge knows", "2", "0", "step 10"},
	{"a phone's BYE", "200 OK", "403 Forbidden (not the dialog's route set)", "step 10"},
	{"the other phone hears of it", "true", "false", "step 10"},
	{"the network's BYE, answers of caller and callee", "[200 200]", "[481 481]", "step 10"},
	{"caller and callee hear of the network's BYE", "[true true]", "[false false]", "step 10"},
	{"legs of the ended call at the core", "0", "2", "step 10, and step 6 after 20 s"},
	{"legs of the ended call in the cluster's records", "0", "2", "step 10, and step 6 after 20 s"},
	{"media sessions of the ended call at the edge", "0", "2", "step 12"},
	{"the edge's records of the call", "2", "0", "step 12"},
	{"a new call to a phone", "200 OK", "480 Temporarily Unavailable (UE not registered here)", "step 10"},
	{"a new call from a phone", "200 OK", "403 Forbidden (register first)", "step 10"},
	{"a new call once both phones have registered again", "200 OK", "200 OK", ""},
}

// phonesFindings is the same where the phones and their calls go with the address
// (cluster.recover_mobile_calls).
var phonesFindings = lossFindings{
	{"the audio goes on, on the same ports", "true", "true", ""},
	{"phones the edge knows", "2", "2", ""},
	{"what the caller changes in the call", "all of it", "all of it", ""},
	{"what the callee changes in the call", "all of it", "all of it", ""},
	{"the audio goes on after the changes", "true", "true", ""},
	{"the called phone sees a number that was withheld", "false", "false", ""},
	{"voice bearers of the call", "2", "2", ""},
	{"they follow the changes", "true", "true", ""},
	{"voice bearers released", "2", "2", ""},
	{"voice bearers left, and what else the policy server was told", "0 []", "0 []", ""},
	{"signalling sessions left", "2", "2", ""},
	{"a phone's BYE", "200 OK", "200 OK", ""},
	{"the other phone hears of it", "true", "true", ""},
	{"the network's BYE, answers of caller and callee", "[200 200]", "[200 200]", ""},
	{"caller and callee hear of the network's BYE", "[true true]", "[true true]", ""},
	{"legs of the ended call at the core", "0", "0", ""},
	{"legs of the ended call in the cluster's records", "0", "0", ""},
	{"media sessions of the ended call at the edge", "0", "0", ""},
	{"the edge's records of the call", "2", "2", ""},
	{"what they say", "each leg once, from its start", "each leg once, from its start", ""},
	{"a new call to a phone", "200 OK", "200 OK", ""},
	{"a new call from a phone", "200 OK", "200 OK", ""},
	{"a new call once both phones have registered again", "200 OK", "200 OK", ""},
	{"phones the edge knows once one has deregistered", "2", "2", ""},
	{"a new call to the phone that has deregistered", "480 Temporarily Unavailable", "480 Temporarily Unavailable", ""},
}

type edgeLoss struct {
	name  string
	cores int    // beside the two edges; 0 for three nodes that each do everything
	how   string // the edge is killed or cut off, or nothing happens
	ends  string // who ends the call: caller, callee or network
	// phones has the phones and their calls go with the address, ipsec has them
	// register with security associations, and apart puts the called one behind
	// an edge of its own that nothing happens to. held has the caller put the
	// call on hold before the loss, and hides have it withhold the number.
	phones, ipsec, apart, held, hides bool
	policy                            string // the policy server that the edges ask
	ipv6                              int    // which of the first two phones uses the edge's IPv6 address (0 for neither)
}

// TestSiteLossEdgeControl uses the isolated runner documented on
// TestSiteLossProtectedMedia. Two phones talk through the edge that holds the
// floating address of the P-CSCF and its relay. That edge is lost, and the
// standby, which knows the call's media and nothing of its phones, takes the
// address. The trials that lose nothing show that the ground is sound, and
// what the steps of the plan are to reach.
func TestSiteLossEdgeControl(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []edgeLoss{
		{name: "nothing lost, caller hangs up", cores: 1, ends: "caller"},
		{name: "nothing lost, network hangs up", cores: 2, ends: "network"},
		{name: "edge killed, caller hangs up", cores: 1, how: "killed", ends: "caller"},
		{name: "edge killed, callee hangs up", cores: 2, how: "killed", ends: "callee"},
		{name: "edge killed, network hangs up", cores: 2, how: "killed", ends: "network"},
		{name: "edge cut off, caller hangs up", cores: 1, how: "cut off", ends: "caller"},
		{name: "edge and core killed, caller hangs up", cores: 0, how: "killed", ends: "caller"},
	} {
		t.Run(tc.name, func(t *testing.T) { runEdgeLoss(t, tc, edgeFindings) })
	}
}

// TestSiteLossEdge uses the isolated runner documented on
// TestSiteLossProtectedMedia. It is TestSiteLossEdgeControl with the phones and
// their calls handed over: the standby has them as soon as it has the address.
// Both phones do with the call what they would have done at the first edge, and
// its bearers and records end with it.
func TestSiteLossEdge(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []edgeLoss{
		{name: "nothing lost, caller hangs up", cores: 1, ends: "caller", policy: "rx", held: true},
		{name: "edge killed, caller hangs up", cores: 1, how: "killed", ends: "caller", policy: "rx", hides: true},
		{name: "edge killed, callee hangs up", cores: 2, how: "killed", ends: "callee", policy: "n5"},
		{name: "edge killed, network hangs up", cores: 2, how: "killed", ends: "network", policy: "n5", held: true},
		{name: "edge cut off, caller hangs up", cores: 1, how: "cut off", ends: "caller", policy: "n5", hides: true},
		{name: "edge cut off, callee hangs up", cores: 2, how: "cut off", ends: "callee", policy: "rx", held: true},
		{name: "edge and core killed, caller hangs up", cores: 0, how: "killed", ends: "caller", policy: "mixed"},
	} {
		tc.phones = true
		t.Run(tc.name, func(t *testing.T) { runEdgeLoss(t, tc, phonesFindings) })
	}
}

// TestSiteLossEdgeApart uses the isolated runner documented on
// TestSiteLossProtectedMedia. The called phone of TestSiteLossEdge is behind an
// edge of its own, which goes on.
func TestSiteLossEdgeApart(t *testing.T) {
	requireLossNamespace(t)
	findings := phonesFindings.with("phones the edge knows", "1", "1").with("the edge's records of the call", "1", "1")
	for _, tc := range []edgeLoss{
		{name: "nothing lost, callee hangs up", cores: 1, ends: "callee", policy: "n5", hides: true},
		{name: "edge killed, caller hangs up", cores: 1, how: "killed", ends: "caller", policy: "rx"},
		{name: "edge killed, callee hangs up", cores: 1, how: "killed", ends: "callee", policy: "n5", held: true},
		{name: "edge killed, network hangs up", cores: 1, how: "killed", ends: "network"},
		{name: "edge cut off, callee hangs up", cores: 1, how: "cut off", ends: "callee", policy: "rx"},
	} {
		tc.phones, tc.apart = true, true
		t.Run(tc.name, func(t *testing.T) { runEdgeLoss(t, tc, findings) })
	}
}

// TestSiteLossEdgeProtected uses the isolated runner documented on
// TestSiteLossProtectedMedia. It is TestSiteLossEdge with phones that are
// registered with IPsec: the standby's kernel has their associations before it
// has the address, and goes on with them where the phones take it for the edge
// that they know.
func TestSiteLossEdgeProtected(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []edgeLoss{
		{name: "nothing lost, caller hangs up", cores: 1, ends: "caller", policy: "rx"},
		{name: "edge killed, caller hangs up", cores: 1, how: "killed", ends: "caller", policy: "rx", held: true},
		{name: "edge killed, callee hangs up", cores: 2, how: "killed", ends: "callee", policy: "n5", hides: true},
		{name: "edge killed, network hangs up", cores: 1, how: "killed", ends: "network"},
		{name: "edge cut off, caller hangs up", cores: 1, how: "cut off", ends: "caller", policy: "n5"},
		{name: "edge and core killed, callee hangs up", cores: 0, how: "killed", ends: "callee", policy: "rx"},
	} {
		tc.phones, tc.ipsec = true, true
		t.Run(tc.name, func(t *testing.T) { runEdgeLoss(t, tc, phonesFindings) })
	}
}

// TestSiteLossEdgeProtectedTwice uses the isolated runner documented on
// TestSiteLossProtectedMedia. Two edges are lost one after the other. The packets
// of an association go on being numbered from edge to edge, above what the phone
// has had, also in an association that it made with the second edge.
func TestSiteLossEdgeProtectedTwice(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: true}
	edges := []*lossNode{g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 150, role), g.add(t, "edge-c", 100, role)}
	core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	g.add(t, "core-b", 0, groundRole{Kind: "core", Site: "b"}) // without it the last edge would be in no majority
	g.ready(t, edges[0])
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, bob, carol := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP), g.phone(t, 3, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob, carol} {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	numbers := func(what string, p *lossMobile, turn uint32) {
		t.Helper()
		if n, refused := p.heardUpTo(t, p.sa); n>>24 != turn || refused != 0 {
			t.Errorf("%s: %s has heard packets up to number %#x and refused %d, want turn %d", what, p.name, n, refused, turn)
		}
	}
	lose := func(n *lossNode, next ...*lossNode) {
		t.Helper()
		eventuallyApp(t, "the phones at the edges that stand by", func() bool {
			return !slices.ContainsFunc(next, func(n *lossNode) bool { return n.look(t).Kept != 3 })
		})
		id := alice.call(t, ctx, bob).CallID
		n.kill(t)
		eventuallyApp(t, "the address at "+next[0].Name, func() bool { return next[0].look(t).Holds })
		if st := next[0].look(t); st.Phones != 3 || st.Protected != 3 {
			t.Errorf("%s knows %d phones, %d of them with IPsec", next[0].Name, st.Phones, st.Protected)
		}
		if bye, told := groundHangUp(t, ctx, id, bob, &alice.lossEnd); bye != "200 OK" || !told {
			t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
		}
		eventuallyApp(t, "the call closed at the core", func() bool { return core.look(t).answered("scscf", id) == 0 })
		for _, p := range [][2]*lossMobile{{alice, bob}, {bob, alice}} {
			if got := groundTry(t, ctx, p[0], p[1]); got != "200 OK" {
				t.Errorf("a new call from %s: %s", p[0].name, got)
			}
		}
	}
	numbers("before the loss", alice, 0)
	lose(edges[0], edges[1], edges[2])
	numbers("at the second edge", alice, 1)
	numbers("at the second edge", bob, 1)
	lossCheck(t, alice.Register(ctx, 600)) // over the association that it has
	numbers("registered again", alice, 1)
	bob.attach() // it was switched off, and has lost its own
	lossCheck(t, bob.Register(ctx, 600))
	numbers("switched off and on", bob, 0)
	lose(edges[1], edges[2])
	numbers("at the third edge", alice, 2)
	numbers("at the third edge", bob, 1)
	// The second edge has had nothing from this phone, but its turn.
	if got := groundTry(t, ctx, bob, carol); got != "200 OK" {
		t.Errorf("a new call to %s: %s", carol.name, got)
	}
	numbers("at the third edge", carol, 2)
}

// TestSiteLossEdgeReplay uses the isolated runner documented on
// TestSiteLossProtectedMedia. Somebody on the way has recorded what a phone has sent
// with IPsec: a text, and a call that is over. The edge is lost, and all of that is
// sent once more. The next edge knows that the one before it had it. What the phone
// itself sends then is taken.
func TestSiteLossEdgeReplay(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: true}
	holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
	g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
	const all = unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8 // in the order of the network
	tap, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, all&0xffff)
	lossCheck(t, err)
	defer unix.Close(tap)
	lossCheck(t, unix.Bind(tap, &unix.SockaddrLinklayer{Protocol: all & 0xffff, Ifindex: g.bridge.Attrs().Index}))
	lossCheck(t, unix.SetNonblock(tap, true))
	for _, p := range []*lossMobile{alice, bob} {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	text := func(what string) {
		t.Helper()
		was := bob.Messages.Load()
		if res, err := alice.SendMessage(ctx, "tel:+"+bob.number, what); err != nil || res.StatusCode/100 != 2 {
			t.Fatalf("a text: %v %s", err, statusOf(res))
		}
		eventuallyApp(t, "the text at the other phone", func() bool { return bob.Messages.Load() == was+1 })
	}
	text("once")
	if got := groundTry(t, ctx, alice, bob); got != "200 OK" {
		t.Fatalf("a call: %s", got)
	}
	var recorded [][]byte
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(tap, buf, 0)
		if err != nil {
			break
		}
		if n > 20 && buf[0]>>4 == 4 && buf[9] == unix.IPPROTO_ESP && netip.AddrFrom4([4]byte(buf[12:16])) == alice.T.Local().Addr() {
			recorded = append(recorded, slices.Clone(buf[:n]))
		}
	}
	if len(recorded) < 5 { // the registration, the text, INVITE, ACK and BYE
		t.Fatalf("%d packets of the phone recorded", len(recorded))
	}
	time.Sleep(300 * time.Millisecond) // the edge tells of them a tenth of a second later
	holder.kill(t)
	eventuallyApp(t, "the address at the next edge", func() bool { return spare.look(t).Holds })
	raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	lossCheck(t, err)
	defer unix.Close(raw)
	texts := bob.Messages.Load()
	for _, p := range recorded {
		lossCheck(t, unix.Sendto(raw, p, 0, &unix.SockaddrInet4{Addr: netip.MustParseAddr(groundEdgeVIP).As4()}))
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	if n, calls := bob.Messages.Load()-texts, len(bob.calls); n != 0 || calls != 0 || spare.repeated(t) < 3 {
		t.Errorf("%d texts and %d calls came again, and the next edge has refused %d of %d packets", n, calls, spare.repeated(t), len(recorded))
	}
	was := spare.repeated(t)
	text("something new")
	if got := groundTry(t, ctx, alice, bob); got != "200 OK" || spare.repeated(t) != was {
		t.Errorf("a call after that: %s, and %d packets of the phones were refused", got, spare.repeated(t)-was)
	}
}

// repeated counts the packets that a node's kernel has refused, as they had come before
// by all that it knows.
func (n *lossNode) repeated(t *testing.T) (count int) {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/xfrm_stat", n.cmd.Process.Pid))
	lossCheck(t, err)
	_, rest, ok := strings.Cut(string(b), "XfrmInStateSeqError")
	if _, err := fmt.Sscan(rest, &count); !ok || err != nil {
		t.Fatalf("%s %v", b, err)
	}
	return count
}

// TestSiteLossEdgeRenewed uses the isolated runner documented on
// TestSiteLossProtectedMedia. A phone has registered again and agreed on new
// associations, and the edge is killed before it takes them into use. The next
// edge goes on by the old ones until the phone does, and so does the third.
func TestSiteLossEdgeRenewed(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: true, Renews: true}
	edges := []*lossNode{g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 150, role), g.add(t, "edge-c", 100, role)}
	for _, site := range []string{"a", "b"} {
		g.add(t, "core-"+site, 0, groundRole{Kind: "core", Site: site})
	}
	g.ready(t, edges[0])
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	alice.renew()
	lossCheck(t, alice.Register(ctx, 600))
	if len(alice.earlier) != 1 || alice.Client == nil {
		t.Fatal("the phone has agreed on nothing new")
	}
	old, new := alice.earlier[0], alice.sa
	lose := func(n, next *lossNode) {
		t.Helper()
		eventuallyApp(t, "the phones at the edge that stands by", func() bool { return next.look(t).Kept == 2 })
		n.kill(t)
		eventuallyApp(t, "the address at "+next.Name, func() bool { return next.look(t).Holds })
	}
	call := func(from, to *lossMobile, what string, by *ipsec.SA, turn uint32, silent *ipsec.SA) {
		t.Helper()
		before, _ := alice.heardUpTo(t, silent)
		if got := groundTry(t, ctx, from, to); got != "200 OK" {
			t.Fatalf("%s: %s", what, got)
		}
		n, refused := alice.heardUpTo(t, by)
		after, _ := alice.heardUpTo(t, silent)
		if n>>24 != turn || refused != 0 || after != before {
			t.Errorf("%s: the phone has heard packets up to number %#x by the right association and refused %d, want turn %d, and %d by the other", what, n, refused, turn, after-before)
		}
	}
	call(bob, alice, "a call to the phone before the loss", old, 0, new)
	lose(edges[0], edges[1])
	call(bob, alice, "a call to the phone at the second edge", old, 1, new)
	call(alice, bob, "a call from the phone", new, 1, old)
	call(bob, alice, "a call to the phone after that", new, 1, old)
	lose(edges[1], edges[2])
	call(bob, alice, "a call to the phone at the third edge", new, 2, old)
	call(alice, bob, "a call from the phone at the third edge", new, 2, old)
}

// TestSiteLossEdgeLongCall uses the isolated runner documented on
// TestSiteLossProtectedMedia. The node that had the edge and the core of a call
// is killed, and the call goes on. When the other nodes go through the calls of
// the one that is gone, this one is not among those that nobody has.
func TestSiteLossEdgeLongCall(t *testing.T) {
	requireLossNamespace(t)
	const wait = time.Second
	g := newLossGround(t)
	var nodes []*lossNode
	for i, site := range []string{"a", "b", "c"} {
		nodes = append(nodes, g.add(t, "full-"+site, 200-50*i, groundRole{Kind: "full", Site: site, Float: groundEdgeVIP, Phones: true, Lost: wait}))
	}
	holder, now, third := nodes[0], nodes[1], nodes[2]
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		lossCheck(t, p.Register(ctx, 600))
	}
	id := alice.call(t, ctx, bob).CallID
	eventuallyApp(t, "the call's media and phones at the standbys", func() bool {
		b, c := now.look(t), third.look(t)
		return b.Copies == 2 && b.Kept == 2 && b.Shared == 2 && c.Copies == 2 && c.Kept == 2
	})
	talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
	if !talk.both(0, 50, 10*time.Second) {
		t.Fatal("no audio before the loss")
	}
	talk.lose()
	holder.kill(t)
	time.Sleep(5 * wait)
	if !talk.end(t, 2*time.Second) {
		t.Fatal("the audio did not go on")
	}
	records := func() (n, code int) {
		for _, node := range nodes[1:] {
			for _, c := range node.look(t).Recent {
				if c.Function == "scscf" && c.CallID == id {
					n, code = n+1, c.Code
				}
			}
		}
		return n, code
	}
	if n, code := records(); n != 0 {
		t.Fatalf("%d legs of a call that goes on were recorded as ended (%d)", n, code)
	}
	if bye, told := groundHangUp(t, ctx, id, alice, &bob.lossEnd); bye != "200 OK" || !told {
		t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
	}
	eventuallyApp(t, "one record of each leg", func() bool { n, _ := records(); return n == 2 })
	if _, code := records(); code != 200 {
		t.Errorf("recorded as ended with %d", code)
	}
}

// TestSiteLossEdgeFresh uses the isolated runner documented on
// TestSiteLossProtectedMedia. The edge is killed as soon as a phone has the 200
// OK to its registration, to its call, or as it puts the call on hold. The standby
// has heard of it by then.
func TestSiteLossEdgeFresh(t *testing.T) {
	requireLossNamespace(t)
	for _, again := range []bool{false, true} {
		t.Run(map[bool]string{false: "first registration", true: "registered again"}[again], func(t *testing.T) {
			g := newLossGround(t)
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true}
			holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
			g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, carol := g.phone(t, 1, groundEdgeVIP), g.phone(t, 3, groundEdgeVIP)
			if again {
				lossCheck(t, alice.Register(ctx, 60))
				eventuallyApp(t, "the phone at the standby", func() bool { return spare.look(t).Kept == 1 })
			}
			lossCheck(t, alice.Register(ctx, 600))
			holder.kill(t)
			eventuallyApp(t, "the address at the standby", func() bool { return spare.look(t).Holds })
			st := spare.look(t)
			t.Logf("SEEN %s: phones the edge knows: %d", t.Name(), st.Phones)
			if st.Phones != 1 {
				t.Errorf("%d phones known", st.Phones)
			} else if left := time.Until(st.Until); left < 500*time.Second {
				t.Errorf("the registration is known to run out in %v", left)
			}
			lossCheck(t, carol.Register(ctx, 600))
			if got := groundTry(t, ctx, carol, alice); got != "200 OK" {
				t.Errorf("a call to the phone: %s", got)
			}
		})
	}
	t.Run("call", func(t *testing.T) {
		g := newLossGround(t)
		role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true}
		holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
		g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
		g.ready(t, holder)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
		for _, p := range []*lossMobile{alice, bob} {
			lossCheck(t, p.Register(ctx, 600))
		}
		eventuallyApp(t, "the phones at the standby", func() bool { return spare.look(t).Kept == 2 })
		d, res, err := alice.Call(ctx, "tel:+"+bob.number)
		if err != nil {
			t.Fatalf("the call: %v %s", err, statusOf(res))
		}
		holder.kill(t)
		eventuallyApp(t, "the address at the standby", func() bool { return spare.look(t).Holds })
		legs, relays := 0, 0
		for until := time.Now().Add(time.Second); legs+relays < 4 && time.Now().Before(until); {
			st := spare.look(t)
			legs, relays = st.answered("pcscf", d.CallID), st.Relays
		}
		t.Logf("SEEN %s: legs of the call that the edge knows: %d, with audio: %d", t.Name(), legs, relays)
		if legs != 2 || relays != 2 {
			t.Errorf("%d legs known, %d with audio", legs, relays)
		}
		alice.through(t, res.Body, alice.Cfg.PCSCF.Addr())
		if res := alice.hold(t, ctx, d); statusOf(res) != "200 OK" || sdpTarget(t, res.Body) != alice.to {
			t.Errorf("the phone's hold: %s", res.Bytes())
		}
		if bye, told := groundHangUp(t, ctx, d.CallID, alice, &bob.lossEnd); bye != "200 OK" || !told {
			t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
		}
		eventuallyApp(t, "the call over at the edge", func() bool { st := spare.look(t); return st.recorded("pcscf", d.CallID) == 2 && st.Relays == 0 })
	})
	t.Run("hold", func(t *testing.T) {
		g := newLossGround(t)
		role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true}
		holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
		g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
		g.ready(t, holder)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
		for _, p := range []*lossMobile{alice, bob} {
			lossCheck(t, p.Register(ctx, 600))
		}
		d := alice.call(t, ctx, bob)
		eventuallyApp(t, "the call at the standby", func() bool { st := spare.look(t); return st.Legs == 2 && st.Copies == 2 })
		if got := statusOf(alice.hold(t, ctx, d)); got != "200 OK" {
			t.Fatalf("the hold: %s", got)
		}
		holder.kill(t)
		eventuallyApp(t, "the call at the next edge", func() bool {
			st := spare.look(t)
			return st.Holds && st.answered("pcscf", d.CallID) == 2 && st.Relays == 2
		})
		held := spare.look(t).Held
		t.Logf("SEEN %s: legs whose audio the edge knows to be on hold: %d", t.Name(), held)
		if held != 2 { // it would end the call when it has been silent for a minute
			t.Errorf("%d of 2 legs are known to be on hold", held)
		}
		if got := statusOf(alice.reinvite(t, ctx, d, alice.audio(codecsUsual, "sendrecv"))); got != "200 OK" || spare.look(t).Held != 0 {
			t.Errorf("taking the call back: %s, %d legs on hold", got, spare.look(t).Held)
		}
		if bye, told := groundHangUp(t, ctx, d.CallID, bob, &alice.lossEnd); bye != "200 OK" || !told {
			t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
		}
	})
}

// TestSiteLossEdgeDelay uses the isolated runner documented on
// TestSiteLossProtectedMedia. It measures how long after the loss of its edge a
// phone can hang up. A phone hangs up once, so it asks something else in the call
// every 10 ms, which takes the same way and the same checks.
func TestSiteLossEdgeDelay(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct {
		how    string
		secure bool
	}{{"killed", false}, {"cut off", false}, {"killed", true}, {"cut off", true}} {
		how, secure := tc.how, tc.secure
		t.Run("edge "+how+map[bool]string{true: ", with IPsec"}[secure], func(t *testing.T) {
			g := newLossGround(t)
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: secure}
			holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
			g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
			for _, p := range []*lossMobile{alice, bob} {
				if secure {
					g.protect(t, p)
				}
				lossCheck(t, p.Register(ctx, 600))
			}
			d := alice.call(t, ctx, bob)
			eventuallyApp(t, "the phones at the standby", func() bool { return spare.look(t).Kept == 2 })
			budget := 2 * time.Second
			at := time.Now()
			if how == "killed" {
				holder.kill(t)
			} else {
				holder.cutOff(t)
				budget += lossDeadAfter()
			}
			type answer struct{ sent, came time.Duration }
			answers := make(chan answer, 1000)
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			var first answer
			for n := 1; first.came == 0; n++ {
				if time.Since(at) > budget {
					t.Fatalf("nothing got through in %v", budget)
				}
				m := lossBye(d)
				m.Method = sip.MethodInfo
				m.Set(sip.HdrCSeq, fmt.Sprintf("%d INFO", d.CSeq+n))
				sent := time.Since(at)
				go func() {
					if res, err := alice.T.Do(ctx, m, alice.Cfg.PCSCF, nil); err == nil && res.StatusCode == 200 {
						groundNote(answers, answer{sent, time.Since(at)})
					} else if err == nil {
						t.Errorf("%s after %v", statusOf(res), time.Since(at))
					}
				}()
				select {
				case first = <-answers:
				case <-tick.C:
				}
			}
			t.Logf("HANGUP %s: works after %d ms, asked after %d ms; %s", t.Name(), first.came.Milliseconds(), first.sent.Milliseconds(), spare.takeover(t, holder.Name, at))
			if n := spare.repeated(t); secure && n != 0 {
				t.Errorf("the next edge has taken %d packets of the phones for repeated ones", n)
			}
			d.CSeq += 1000
			if bye, told := groundHangUp(t, ctx, d.CallID, alice, &bob.lossEnd); bye != "200 OK" || !told {
				t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
			}
		})
	}
}

// TestSiteLossEdgeCalls uses the isolated runner documented on
// TestSiteLossProtectedMedia. A phone goes on placing calls while its edge is
// killed, or stopped on purpose. A call placed when the next edge has the address
// connects, although others may learn only later that the first one has gone. One
// that was being set up there may get no answer: what had it is gone.
func TestSiteLossEdgeCalls(t *testing.T) {
	requireLossNamespace(t)
	for _, how := range []string{"killed", "stopped"} {
		t.Run("edge "+how, func(t *testing.T) {
			g := newLossGround(t)
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Hurry: true}
			holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
			for _, name := range []string{"core-a", "core-b"} {
				g.add(t, name, 0, groundRole{Kind: "core", Site: "a", Hurry: true})
			}
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
			for _, p := range []*lossMobile{alice, bob} {
				lossCheck(t, p.Register(ctx, 600))
			}
			eventuallyApp(t, "the phones at the standby", func() bool { return spare.look(t).Kept == 2 })
			bob.SetRingDelay(150 * time.Millisecond) // some calls are being set up at any time
			type outcome struct {
				placed    time.Time
				took      time.Duration
				call, bye string
			}
			var calls [80]outcome
			var all sync.WaitGroup
			var at time.Time
			tick := time.NewTicker(25 * time.Millisecond)
			defer tick.Stop()
			for i := range calls {
				<-tick.C
				if i == 20 {
					at = time.Now()
					if how == "killed" {
						holder.kill(t)
					} else {
						holder.killed = true
						all.Go(holder.stop)
					}
				}
				all.Go(func() {
					o := outcome{placed: time.Now(), bye: "no call"}
					ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
					defer cancel()
					d, res, _ := alice.Call(ctx, "tel:+"+bob.number)
					o.took, o.call = time.Since(o.placed), statusOf(res)
					if d != nil {
						bye, _ := alice.Hangup(ctx, d)
						o.bye = statusOf(bye)
					}
					calls[i] = o
				})
			}
			all.Wait()
			taken := spare.tookAddress(t, at)
			before, after := map[string]int{}, map[string]int{}
			for _, o := range calls {
				if o.placed.Before(taken) {
					before[o.call+", "+o.bye]++
					continue
				}
				if after[o.call+", "+o.bye]++; o.call != "200 OK" || o.bye != "200 OK" {
					t.Errorf("a call placed %v after the next edge had the address: %s after %v, then %s", o.placed.Sub(taken), o.call, o.took, o.bye)
				}
			}
			t.Logf("CALLS %s: the address moved after %v; placed before that: %v, after: %v", t.Name(), taken.Sub(at), before, after)
		})
	}
}

// TestSiteLossEdgeTwice uses the isolated runner documented on
// TestSiteLossProtectedMedia. Two edges are lost one after the other. The third
// knows what the phones told either of them: one that registered with the second
// is there, one that deregistered there is not, although the first had told of it.
// A call goes on through both losses.
func TestSiteLossEdgeTwice(t *testing.T) {
	requireLossNamespace(t)
	t.Run("phones", func(t *testing.T) {
		g := newLossGround(t)
		edges, _ := g.threeEdges(t, groundRole{})
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		alice, bob, carol := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP), g.phone(t, 3, groundEdgeVIP)
		for _, p := range []*lossMobile{alice, bob} {
			lossCheck(t, p.Register(ctx, 600))
		}
		eventuallyApp(t, "the phones at both standbys", func() bool { return edges[1].look(t).Kept == 2 && edges[2].look(t).Kept == 2 })
		lose := func(n, next *lossNode, phones int) {
			t.Helper()
			n.kill(t)
			eventuallyApp(t, "the address at "+next.Name, func() bool { return next.look(t).Holds })
			if got := next.look(t).Phones; got != phones {
				t.Fatalf("%s knows %d phones, want %d", next.Name, got, phones)
			}
		}
		lose(edges[0], edges[1], 2)
		lossCheck(t, alice.Register(ctx, 0))
		lossCheck(t, carol.Register(ctx, 600))
		if st := edges[1].look(t); st.Phones != 2 {
			t.Fatalf("the second edge knows %d phones", st.Phones)
		}
		lose(edges[1], edges[2], 2)
		if got := groundTry(t, ctx, carol, bob); got != "200 OK" {
			t.Errorf("a call between two phones that the edge has never heard: %s", got)
		}
		if got := groundTry(t, ctx, alice, bob); got != "403 Forbidden (register first)" {
			t.Errorf("a call from the phone that had deregistered: %s", got)
		}
	})
	for _, tc := range []struct {
		name string
		role groundRole
	}{{"a call", groundRole{Policy: "n5"}}, {"a call, with IPsec", groundRole{Policy: "rx", IPsec: true}}} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGround(t)
			policy := g.policy(t, tc.role.Policy)
			edges, core := g.threeEdges(t, tc.role)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
			for _, p := range []*lossMobile{alice, bob} {
				if tc.role.IPsec {
					g.protect(t, p)
				}
				lossCheck(t, p.Register(ctx, 600))
			}
			id := alice.call(t, ctx, bob).CallID
			eventuallyApp(t, "the call at both standbys", func() bool {
				b, c := edges[1].look(t), edges[2].look(t)
				return b.Legs == 2 && b.Copies == 2 && c.Legs == 2 && c.Copies == 2 && len(policy.voice()) == 2
			})
			began := edges[0].look(t).legTimes(id)
			for i := range 2 {
				groundLose(t, "killed", edges[i], edges[i+1], &alice.lossEnd, &bob.lossEnd, phonesFindings)
				for _, p := range [][2]*lossMobile{{alice, bob}, {bob, alice}} {
					if got := p[0].changes(t, ctx, id, p[1]); got != "all of it" {
						t.Errorf("at %s: %s", edges[i+1].Name, got)
					}
				}
			}
			if bye, told := groundHangUp(t, ctx, id, bob, &alice.lossEnd); bye != "200 OK" || !told {
				t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
			}
			eventuallyApp(t, "the call closed at the core and the edge", func() bool {
				st := edges[2].look(t)
				return core.look(t).answered("scscf", id) == 0 && st.answered("pcscf", id) == 0 && st.Relays == 0
			})
			if got := edges[2].look(t).kept(id, began); got != "each leg once, from its start" {
				t.Errorf("the records at the third edge: %s", got)
			}
			policy.settled(t, 2, "")
		})
	}
}

// threeEdges adds three edges that share an address, and two cores: with one the
// last edge would be in no majority.
func (g *lossGround) threeEdges(t *testing.T, role groundRole) (edges []*lossNode, core *lossNode) {
	t.Helper()
	role.Kind, role.Site, role.Float, role.Phones = "edge", "a", groundEdgeVIP, true
	edges = []*lossNode{g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 150, role), g.add(t, "edge-c", 100, role)}
	core = g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	g.add(t, "core-b", 0, groundRole{Kind: "core", Site: "b"})
	g.ready(t, edges[0])
	return edges, core
}

// TestSiteLossEdgeReturn uses the isolated runner documented on
// TestSiteLossProtectedMedia. A preferred edge starts while a call goes on, and
// takes the address from the one that has it, which goes on beside it. The phones
// go along: they are known at the one edge, and are copies at the other. So does
// the call: nothing of it ends, is released or is recorded on the way. Then the
// preferred edge is stopped on purpose, and the first has it all again.
//
// The policy server takes what is said of a bearer only from the edge that asked
// for it, which has not got the address for a while.
func TestSiteLossEdgeReturn(t *testing.T) {
	requireLossNamespace(t)
	for _, secure := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "with IPsec"}[secure], func(t *testing.T) {
			g := newLossGround(t)
			policy := g.policy(t, "rx")
			policy.strict = true
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: secure, Policy: "rx"}
			first := g.add(t, "edge-b", 100, role)
			core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, first)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob, carol := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP), g.phone(t, 3, groundEdgeVIP)
			for _, p := range []*lossMobile{alice, bob, carol} {
				if secure {
					g.protect(t, p)
				}
			}
			for _, p := range []*lossMobile{alice, bob} {
				lossCheck(t, p.Register(ctx, 600))
			}
			ids := []string{alice.call(t, ctx, bob).CallID}
			eventuallyApp(t, "the call's bearers", func() bool { return len(policy.voice()) == 2 })
			began := map[string]map[string]calls.Call{ids[0]: first.look(t).legTimes(ids[0])}
			change := func(at string) {
				t.Helper()
				for _, p := range [][2]*lossMobile{{alice, bob}, {bob, alice}} {
					if got := p[0].changes(t, ctx, ids[0], p[1]); got != "all of it" {
						t.Errorf("at the %s edge: %s", at, got)
					}
				}
			}
			talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
			if !talk.both(0, 50, 10*time.Second) {
				t.Fatal("no audio")
			}
			talk.lose()
			role.Preempt = true
			second := g.add(t, "edge-a", 200, role)
			eventuallyApp(t, "the address at the preferred edge", func() bool { return second.look(t).Holds })
			if !talk.end(t, 2*time.Second) {
				t.Error("the audio did not go on")
			}
			var was, is groundStatus
			eventuallyApp(t, "the call's legs at the preferred edge", func() bool {
				was, is = first.look(t), second.look(t)
				return is.answered("pcscf", ids[0]) == 2
			})
			if was.Holds || was.Phones != 0 || was.Kept != 2 || was.Legs != 2 || len(was.Live) != 0 || len(was.Recent) != 0 {
				t.Errorf("the first edge has the address %v, %d phones, %d copies of phones and %d of legs, %d legs and %d records", was.Holds, was.Phones, was.Kept, was.Legs, len(was.Live), len(was.Recent))
			}
			if is.Phones != 2 || is.Kept != 0 || is.Legs != 0 || len(is.Recent) != 0 {
				t.Errorf("the preferred edge has %d phones, %d copies of phones and %d of legs, %d records", is.Phones, is.Kept, is.Legs, len(is.Recent))
			}
			change("preferred")
			eventuallyApp(t, "the bearers changed with the audio", policy.followed)

			// A call of its own, which ends there, and then it stops.
			if ended, rest := policy.released(); len(ended)+len(rest) > 0 || alice.told() || bob.told() {
				t.Errorf("on the way %q were released, the policy server was told %q, and a phone was told that the call is over", ended, rest)
			}
			lossCheck(t, carol.Register(ctx, 600))
			eventuallyApp(t, "a phone that registers with the preferred edge known to the first", func() bool { return first.look(t).Kept == 3 })
			talk = startLossTalk(&alice.lossEnd, &bob.lossEnd)
			if !talk.both(0, 50, 10*time.Second) {
				t.Fatal("no audio at the preferred edge")
			}
			talk.lose()
			second.killed = true
			second.stop()
			eventuallyApp(t, "the address at the first edge again", func() bool { return first.look(t).Holds })
			if !talk.end(t, 2*time.Second) {
				t.Error("the audio did not go on")
			}
			change("first")
			if bye, told := groundHangUp(t, ctx, ids[0], alice, &bob.lossEnd); bye != "200 OK" || !told {
				t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
			}
			eventuallyApp(t, "the call closed at the core and the edge", func() bool {
				st := first.look(t)
				return core.look(t).answered("scscf", ids[0]) == 0 && st.answered("pcscf", ids[0]) == 0 && st.Relays == 0
			})
			if got := first.look(t).kept(ids[0], began[ids[0]]); got != "each leg once, from its start" {
				t.Errorf("the records at the first edge: %s", got)
			}
			policy.settled(t, 2, "pcscf-edge-b")
			if got := groundTry(t, ctx, carol, alice); got != "200 OK" {
				t.Errorf("a new call: %s", got)
			}
		})
	}
}

// crowdOf is how many phones a trial has at once: a tenth of n with the race
// detector, or the copies would take longer than a node waits for them.
func crowdOf(n int) int {
	if raceDetector {
		return n / 10
	}
	return n
}

// TestSiteLossEdgeBehind uses the isolated runner documented on
// TestSiteLossProtectedMedia. A preferred edge has just started, and does not have
// all of the phones yet, when the edge at the address is killed. A third one that has
// them all takes the address, though it ranks last. The preferred one gets it when it
// has caught up as well.
func TestSiteLossEdgeBehind(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct {
		name  string
		crowd int
		ipsec bool
	}{{"plain", crowdOf(20000), false}, {"with IPsec", 2000, true}} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGround(t)
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: tc.ipsec}
			with := role
			with.Crowd = tc.crowd
			holder, ready := g.add(t, "edge-b", 150, with), g.add(t, "edge-c", 100, role)
			for _, site := range []string{"a", "b"} {
				g.add(t, "core-"+site, 0, groundRole{Kind: "core", Site: site})
			}
			wait := func(what string, f func() bool) {
				t.Helper()
				for until := time.Now().Add(40 * time.Second); !f(); time.Sleep(10 * time.Millisecond) {
					if time.Now().After(until) {
						t.Fatalf("timed out waiting for %s", what)
					}
				}
			}
			wait("the phones at the edge that stands by", func() bool { return holder.look(t).Phones == tc.crowd && ready.look(t).Kept == tc.crowd })
			g.settled(t)
			role.Preempt = true
			back := g.add(t, "edge-a", 200, role)
			wait("the first phones at the preferred edge", func() bool { return back.look(t).Kept > 0 })
			time.Sleep(lossDeadAfter()) // it could take the address by now
			had := back.look(t).Kept
			at := time.Now()
			holder.kill(t)
			var now *lossNode
			wait("the address at the next edge", func() bool {
				for _, n := range []*lossNode{ready, back} {
					if n.look(t).Holds {
						now = n
					}
				}
				return now != nil
			})
			knows := now.look(t).Phones
			t.Logf("SEEN %s: %s has the address after %v and knows %d of %d phones; the preferred edge had %d", t.Name(), now.Name, time.Since(at).Round(time.Millisecond), knows, tc.crowd, had)
			if knows != tc.crowd {
				t.Errorf("%s has the address and knows %d of %d phones", now.Name, knows, tc.crowd)
			}
			wait("all phones at the preferred edge", func() bool { st := back.look(t); return st.Holds && st.Phones == tc.crowd })
		})
	}
}

// TestSiteLossEdgeRestarts uses the isolated runner documented on
// TestSiteLossProtectedMedia. Two edges start one after the other, and only the second
// one, which takes the address, has the phones on its disk. It is stopped on purpose as
// soon as the first one is linked with it. It goes on serving the phones until the
// first one has all of them, and one more that registers meanwhile. Or the first one is
// preferred: it asks for the address when it has all of them, though the other has not
// told it yet how many there are.
func TestSiteLossEdgeRestarts(t *testing.T) {
	requireLossNamespace(t)
	crowd := crowdOf(20000)
	begin := func(t *testing.T, preempt bool) (g *lossGround, first, second *lossNode) {
		g = newLossGround(t)
		role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true}
		with := role
		with.Crowd = crowd
		second = g.add(t, "edge-b", 150, with)
		g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
		eventuallyApp(t, "the phones at the edge with the address", func() bool { return second.look(t).Phones == crowd })
		role.Preempt = preempt
		first = g.add(t, "edge-a", 200, role)
		eventuallyApp(t, "the first edge linked with the others", func() bool { return len(first.look(t).Alive) == 3 && len(second.look(t).Alive) == 3 })
		return g, first, second
	}
	knows := func(t *testing.T, first *lossNode, had, want int) {
		var now groundStatus
		eventuallyApp(t, "the address at the first edge", func() bool { now = first.look(t); return now.Holds })
		t.Logf("SEEN %s: the first edge had %d phones when it was linked, and has the address with %d of %d", t.Name(), had, now.Phones, want)
		if now.Phones != want {
			t.Errorf("the first edge has the address with %d phones, want %d", now.Phones, want)
		}
	}
	t.Run("the second one is stopped", func(t *testing.T) {
		g, first, second := begin(t, false)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		alice := g.phone(t, 1, groundEdgeVIP)
		had := first.look(t).Kept
		second.killed = true
		stopped := make(chan struct{})
		go func() { defer close(stopped); second.stop() }()
		time.Sleep(200 * time.Millisecond)
		lossCheck(t, alice.Register(ctx, 600))
		groundNext(t, ctx, stopped, "end of the second edge")
		knows(t, first, had, crowd+1)
	})
	t.Run("the first one is preferred", func(t *testing.T) {
		_, first, _ := begin(t, true)
		knows(t, first, first.look(t).Kept, crowd)
	})
}

// TestSiteLossEdgeStopped uses the isolated runner documented on
// TestSiteLossProtectedMedia. The edge that has set a call up is stopped on
// purpose. The next one has the call without a bearer released, a record written
// or a phone told, also if the policy server answers only then for the call's
// bearers. The policy server goes by names, and the one that asked for the bearers
// is gone when the call ends: it releases them when it is back.
func TestSiteLossEdgeStopped(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct {
		name, policy string
		how          string
	}{{"stopped, N5", "n5", "stopped"}, {"stopped, Rx", "rx", "stopped"}, {"stopped, N5 answers late", "n5", "too soon"}, {"killed, Rx", "rx", "killed"}} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGround(t)
			policy := g.policy(t, tc.policy)
			policy.strict = true
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Policy: tc.policy}
			holder, spare := g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
			core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
			for _, p := range []*lossMobile{alice, bob} {
				lossCheck(t, p.Register(ctx, 600))
			}
			late, answer := tc.how == "too soon", func() {}
			if late {
				eventuallyApp(t, "the phones' sessions", func() bool { return policy.signalling() == 2 })
				policy.mu.Lock()
				answer = sync.OnceFunc(policy.mu.Unlock)
				defer answer()
			}
			id := alice.call(t, ctx, bob).CallID
			eventuallyApp(t, "the call at the standby", func() bool {
				st := spare.look(t)
				return st.Legs == 2 && st.Copies == 2 && (late || len(policy.voice()) == 2)
			})
			began := holder.look(t).legTimes(id)
			talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
			if !talk.both(0, 50, 10*time.Second) {
				t.Fatal("no audio")
			}
			at := talk.lose()
			if tc.how == "killed" {
				holder.kill(t)
			} else {
				holder.killed = true
				time.AfterFunc(time.Second, answer)
				holder.stop()
			}
			if !talk.end(t, 2*time.Second) {
				t.Error("the audio did not go on")
			}
			t.Logf("takeover: %s", spare.takeover(t, holder.Name, at))
			if ended, rest := policy.released(); len(ended)+len(rest) > 0 || alice.told() || bob.told() {
				t.Errorf("on the way %q were released, the policy server was told %q, and a phone was told that the call is over", ended, rest)
			}
			if got := alice.changes(t, ctx, id, bob); got != "all of it" {
				t.Error(got)
			}
			if bye, told := groundHangUp(t, ctx, id, bob, &alice.lossEnd); bye != "200 OK" || !told {
				t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
			}
			eventuallyApp(t, "the call closed at the core and the edge", func() bool {
				st := spare.look(t)
				return core.look(t).answered("scscf", id) == 0 && st.answered("pcscf", id) == 0 && st.Relays == 0 && len(st.Recent) == 2
			})
			if got := spare.look(t).kept(id, began); got != "each leg once, from its start" {
				t.Errorf("the records at the next edge: %s", got)
			}
			if tc.policy == "n5" {
				policy.settled(t, 2, spare.IP)
				return
			}
			if n := len(policy.voice()); n != 2 {
				t.Errorf("%d bearers left at a policy server that goes by names", n)
			}
			policy.released()
			g.again(t, holder)
			policy.settled(t, 2, "pcscf-edge-a")
		})
	}
}

// again starts a node anew that was killed or stopped, with what it has on its
// disk.
func (g *lossGround) again(t *testing.T, n *lossNode) *lossNode {
	t.Helper()
	n.stop()
	unwire(n.Name)
	back := &lossNode{lossSpec: n.lossSpec}
	launchLossNode(t, g.bridge, back)
	g.nodes[slices.Index(g.nodes, n)] = back
	return back
}

// TestSiteLossEdgeEnds uses the isolated runner documented on
// TestSiteLossProtectedMedia. After a takeover the next edge ends a call that has
// fallen silent, and one whose bearer the network has lost, as the edge before it
// would have: both phones are told once, and the call is recorded.
func TestSiteLossEdgeEnds(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct{ name, policy, how, by string }{
		{"silent, edge killed", "n5", "killed", "media"},
		{"bearer lost, N5, edge killed", "n5", "killed", "pcrf"},
		{"bearer lost, Rx, address taken back", "rx", "", "pcrf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGround(t)
			policy := g.policy(t, tc.policy)
			policy.strict = true
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Policy: tc.policy}
			if tc.by == "media" {
				role.Silence = 10 * time.Second // the shortest that may be set
			}
			var holder, spare *lossNode
			if tc.how == "" {
				holder = g.add(t, "edge-b", 100, role) // the preferred one comes later
			} else {
				holder, spare = g.add(t, "edge-a", 200, role), g.add(t, "edge-b", 100, role)
			}
			core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
			for _, p := range []*lossMobile{alice, bob} {
				lossCheck(t, p.Register(ctx, 600))
			}
			id := alice.call(t, ctx, bob).CallID
			eventuallyApp(t, "the call's bearers", func() bool { return len(policy.voice()) == 2 })
			began := holder.look(t).legTimes(id)
			talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
			if !talk.both(0, 50, 10*time.Second) {
				t.Fatal("no audio")
			}
			if tc.how == "killed" {
				eventuallyApp(t, "the call at the standby", func() bool { st := spare.look(t); return st.Legs == 2 && st.Copies == 2 })
				talk.lose()
				holder.kill(t)
			} else {
				talk.lose()
				role.Preempt = true
				spare = g.add(t, "edge-a", 200, role)
			}
			eventuallyApp(t, "the call at the next edge", func() bool { st := spare.look(t); return st.Holds && st.answered("pcscf", id) == 2 })
			talk.end(t, 2*time.Second)
			if tc.by == "pcrf" {
				policy.lose(t, ctx, alice.T.Local().Addr().String())
			}
			at := time.Now()
			var ended groundStatus
			for ended.recorded("pcscf", id) != 2 && time.Since(at) < 25*time.Second {
				time.Sleep(20 * time.Millisecond)
				ended = spare.look(t)
			}
			t.Logf("ended after %v", time.Since(at).Round(time.Millisecond))
			if !alice.told() || !bob.told() {
				t.Error("a phone was not told")
			}
			if alice.told() || bob.told() {
				t.Error("a phone was told twice")
			}
			if got := ended.kept(id, began); got != "each leg once, from its start" {
				t.Errorf("the records: %s", got)
			}
			if !slices.ContainsFunc(ended.Recent, func(c calls.Call) bool { return c.EndedBy == tc.by }) {
				t.Errorf("not ended by %s: %+v", tc.by, ended.Recent)
			}
			eventuallyApp(t, "the call closed at the core", func() bool { return core.look(t).answered("scscf", id) == 0 })
			switch {
			case tc.by == "media":
				policy.settled(t, 2, "")
			case tc.policy == "n5":
				policy.settled(t, 1, "") // the other one has gone by itself
			default: // the name that asked for them says of both that they are over
				policy.settled(t, 2, "pcscf-edge-b")
			}
			if n := holder.killed || len(holder.look(t).Recent) == 0; !n {
				t.Error("the edge that gave the address up has a record as well")
			}
		})
	}
}

// TestSiteLossEdgeCrowd uses the isolated runner documented on
// TestSiteLossProtectedMedia, with HYPERION_LOSS_PHONES set to how many phones
// an edge has, and HYPERION_LOSS_IPSEC to 1 if they have registered with IPsec (up
// to 2000). It measures the copy of all of them to a node that has just started,
// while a call goes on, and a takeover with them.
func TestSiteLossEdgeCrowd(t *testing.T) {
	requireLossNamespace(t)
	crowd, _ := strconv.Atoi(os.Getenv("HYPERION_LOSS_PHONES"))
	if crowd <= 0 {
		t.Skip("set HYPERION_LOSS_PHONES to a number of phones")
	}
	g := newLossGround(t)
	role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: true, Crowd: crowd, IPsec: os.Getenv("HYPERION_LOSS_IPSEC") == "1"}
	holder := g.add(t, "edge-a", 200, role)
	core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	within := func(what string, f func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for !f() {
			if time.Since(start) > time.Minute {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(start)
	}
	within("the address", func() bool { return holder.look(t).Holds })
	told := within("the records at the holder", func() bool { return holder.look(t).Records == crowd })
	before := holder.tell(t, groundAsk{Weigh: true}).Heap
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		lossCheck(t, p.Register(ctx, 600))
	}
	id := alice.call(t, ctx, bob).CallID
	talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)

	role.Crowd = 0
	spare := g.add(t, "edge-b", 100, role)
	spare.look(t) // it runs
	slowest := map[string]time.Duration{}
	copied := within("the copies", func() bool {
		for _, n := range g.nodes {
			for of, d := range n.look(t).Answer {
				slowest[n.Name+" of "+of] = max(slowest[n.Name+" of "+of], d)
			}
		}
		return spare.look(t).Kept == crowd+2
	})
	eventuallyApp(t, "the call at the standby", func() bool { return spare.look(t).Copies == 2 })
	t.Logf("CROWD of %d phones: records made in %v; copied to a node that has just started in %v; slowest answers to heartbeats %v", crowd,
		told.Round(time.Millisecond), copied.Round(time.Millisecond), slowest)
	t.Logf("CROWD memory in use: holder %d MB, standby %d MB, core %d MB", before>>20, spare.tell(t, groundAsk{Weigh: true}).Heap>>20, core.tell(t, groundAsk{Weigh: true}).Heap>>20)
	time.Sleep(lossDeadAfter())
	talk.lose()
	at := time.Now()
	holder.kill(t)
	if !talk.end(t, 2*time.Second) {
		t.Error("the audio did not go on")
	}
	t.Logf("CROWD takeover: %s", spare.takeover(t, holder.Name, at))
	if st := spare.look(t); st.Phones != crowd+2 || role.IPsec && st.Protected != crowd {
		t.Errorf("%d phones known, %d with IPsec", st.Phones, st.Protected)
	}
	if bye, told := groundHangUp(t, ctx, id, alice, &bob.lossEnd); bye != "200 OK" || !told {
		t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
	}
	for _, n := range []*lossNode{spare, core, holder} {
		for line := range strings.Lines(n.nodeEvents(t)) {
			if at := strings.Index(line, "time="); at >= 0 && (strings.Contains(line, "state=dead") || strings.Contains(line, "given up")) && !strings.Contains(line, "node=edge-a ") {
				t.Errorf("%s: %s", n.Name, line)
			}
		}
	}
}

// TestSiteLossEdgeCost uses the isolated runner documented on
// TestSiteLossProtectedMedia, with HYPERION_LOSS_COST set to how many
// registrations to count. It measures the processor time of an edge for each,
// with and without other nodes that keep its phones.
func TestSiteLossEdgeCost(t *testing.T) {
	requireLossNamespace(t)
	count, _ := strconv.Atoi(os.Getenv("HYPERION_LOSS_COST"))
	if count <= 0 {
		t.Skip("set HYPERION_LOSS_COST to a number of registrations")
	}
	for _, tc := range []struct {
		phones   bool
		standbys int
		ipsec    bool
	}{{false, 0, false}, {true, 0, false}, {true, 1, false}, {true, 2, false}, {false, 2, false}, {false, 1, true}, {true, 1, true}} {
		t.Run(fmt.Sprintf("phones shared %v, %d standing by, IPsec %v", tc.phones, tc.standbys, tc.ipsec), func(t *testing.T) {
			g := newLossGround(t)
			role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Phones: tc.phones, Hurry: true, IPsec: tc.ipsec}
			holder := g.add(t, "edge-a", 200, role)
			g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a", Hurry: true})
			for i := range tc.standbys {
				g.add(t, fmt.Sprintf("edge-%c", 'b'+i), 100-i, role)
			}
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
			defer cancel()
			phones := []*lossMobile{g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP), g.phone(t, 3, groundEdgeVIP)}
			for _, p := range phones {
				if tc.ipsec {
					g.protect(t, p)
				}
				lossCheck(t, p.Register(ctx, 600))
			}
			before, start := holder.look(t).CPU, time.Now()
			var all sync.WaitGroup
			for _, p := range phones {
				all.Go(func() {
					for range count / len(phones) {
						if err := p.Register(ctx, 600); err != nil {
							t.Error(err)
							return
						}
					}
				})
			}
			all.Wait()
			took := time.Since(start)
			n := count / len(phones) * len(phones)
			t.Logf("COST %s: %v of processor time for each of %d registrations, %.0f a second", t.Name(), ((holder.look(t).CPU - before) / time.Duration(n)).Round(time.Microsecond), n, float64(n)/took.Seconds())
		})
	}
}

func runEdgeLoss(t *testing.T, tc edgeLoss, findings lossFindings) {
	runEdgeWithPath(t, tc, findings, nil)
}

func runEdgeWithPath(t *testing.T, tc edgeLoss, findings lossFindings, prepare func(*lossNode)) {
	g := newLossGround(t)
	var policy *lossPolicy
	if tc.policy != "" {
		policy = g.policy(t, tc.policy)
	}
	kind := "edge"
	if tc.cores == 0 {
		kind = "full"
	}
	edge := func(site string, priority int) *lossNode {
		return g.add(t, kind+"-"+site, priority, groundRole{Kind: kind, Site: site, Float: groundEdgeVIP, Phones: tc.phones, IPsec: tc.ipsec, Policy: tc.policy, Dual: tc.ipv6 != 0})
	}
	holder, spare := edge("a", 200), edge("b", 100)
	core := holder // the one that sets the call up, at the edge's own site
	if tc.cores == 0 {
		edge("c", 50)
	} else {
		core = g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	}
	if tc.cores > 1 {
		g.add(t, "core-b", 0, groundRole{Kind: "core", Site: "b"})
	}
	far, legs := groundEdgeVIP, 2 // the called phone's edge, and the call's legs at the one that is lost
	if tc.apart {
		far, legs = g.add(t, "edge-far", 0, groundRole{Kind: "edge", Site: "a", Policy: tc.policy}).IP, 1
	}
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	near := groundEdgeVIP
	switch tc.ipv6 {
	case 1:
		near = groundEdgeVIP6
	case 2:
		far = groundEdgeVIP6
	}
	alice, bob, carol := g.phone(t, 1, near), g.phone(t, 2, far), g.phone(t, 3, groundEdgeVIP)
	if tc.ipsec {
		for _, p := range []*lossMobile{alice, bob, carol} {
			g.protect(t, p)
		}
	}
	for _, p := range []*lossMobile{alice, bob} {
		lossCheck(t, p.Register(ctx, 600))
	}
	alice.withheld = tc.hides
	id := alice.call(t, ctx, bob).CallID
	if tc.ipv6 != 0 {
		checkDualEdge(t, holder, spare, tc, id, alice, bob)
	}
	eventuallyApp(t, "the call's legs, and its media and phones copied to the standby", func() bool {
		st := spare.look(t)
		return holder.look(t).answered("pcscf", id) == legs && core.look(t).answered("scscf", id) == 2 && st.Copies == legs && st.Phones == 0 &&
			(st.Kept == legs) == tc.phones && (st.Legs == legs) == tc.phones && (policy == nil || len(policy.voice()) == 2)
	})
	if tc.held {
		if got := statusOf(alice.hold(t, ctx, alice.Dialog(id))); got != "200 OK" {
			t.Fatalf("the hold before the loss: %s", got)
		}
	}
	if prepare != nil {
		prepare(spare)
	}
	began := holder.look(t).legTimes(id)
	now, see := groundLose(t, tc.how, holder, spare, &alice.lossEnd, &bob.lossEnd, findings)
	see("phones the edge knows", now.look(t).Phones)
	if n := now.look(t).Protected; tc.ipsec && n != 2 {
		t.Errorf("the edge knows %d phones with IPsec", n)
	}
	if core.killed {
		core = now
	}
	if tc.phones {
		see("what the caller changes in the call", alice.changes(t, ctx, id, bob))
		see("what the callee changes in the call", bob.changes(t, ctx, id, alice))
		if tc.ipv6 != 0 {
			checkDualEdge(t, now, spare, tc, id, alice, bob)
		}
		talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
		see("the audio goes on after the changes", talk.both(0, 50, 5*time.Second))
		talk.end(t, 2*time.Second)
	}
	if policy != nil {
		see("voice bearers of the call", func() any { return len(policy.voice()) })
		see("they follow the changes", func() any { return policy.followed() })
	}

	if tc.ends == "network" {
		st := core.tell(t, groundAsk{End: calls.Key("scscf", id, "orig")})
		if st.Refused != "" {
			t.Fatal(st.Refused)
		}
		see("the network's BYE, answers of caller and callee", st.Answers)
		see("caller and callee hear of the network's BYE", []bool{alice.told(), bob.told()})
	} else {
		from, far := alice, bob
		if tc.ends == "callee" {
			from, far = bob, alice
		}
		bye, told := groundHangUp(t, ctx, id, from, &far.lossEnd)
		see("a phone's BYE", bye)
		see("the other phone hears of it", told)
		if core != now {
			see("legs of the ended call at the core", func() any { return core.look(t).answered("scscf", id) })
		}
		see("legs of the ended call in the cluster's records", func() any { return core.look(t).Shared })
	}
	see("media sessions of the ended call at the edge", func() any { return now.look(t).Relays })
	see("the edge's records of the call", func() any { return now.look(t).recorded("pcscf", id) })
	if tc.phones {
		see("what they say", now.look(t).kept(id, began))
	}
	if tc.hides {
		see("the called phone sees a number that was withheld", bob.shown(alice.number))
	}
	if policy != nil {
		var ended, rest []string
		see("voice bearers released", func() any {
			e, r := policy.released()
			ended, rest = append(ended, e...), append(rest, r...)
			return len(ended)
		})
		see("voice bearers left, and what else the policy server was told", fmt.Sprint(len(policy.voice()), " ", rest))
		see("signalling sessions left", policy.signalling())
	}

	// A phone that registers only now is served in any case, and can say
	// whether the others can be reached.
	lossCheck(t, carol.Register(ctx, 600))
	for _, p := range []*lossMobile{alice, bob} {
		see("a new call to a phone", groundTry(t, ctx, carol, p))
	}
	see("a new call from a phone", groundTry(t, ctx, alice, carol))
	if tc.phones {
		see("a new call from a phone", groundTry(t, ctx, bob, carol))
	}
	for _, p := range []*lossMobile{alice, bob} {
		lossCheck(t, p.Register(ctx, 600))
	}
	see("a new call once both phones have registered again", groundTry(t, ctx, alice, bob))
	if !tc.phones {
		return
	}
	lossCheck(t, alice.Register(ctx, 0))
	see("phones the edge knows once one has deregistered", func() any { return now.look(t).Phones + 2 - legs })
	see("a new call to the phone that has deregistered", groundTry(t, ctx, carol, alice))
}

// groundTry has a phone call another one, and says what it got. If they were
// connected it hangs up.
func groundTry(t *testing.T, ctx context.Context, from, to *lossMobile) string {
	t.Helper()
	d, res, err := from.Call(ctx, "tel:+"+to.number)
	if err != nil {
		return statusOf(res)
	}
	if id := groundNext(t, ctx, to.calls, "INVITE").CallID(); id != d.CallID {
		t.Error("another call reached the phone")
	}
	if bye, _ := groundHangUp(t, ctx, d.CallID, from, &to.lossEnd); bye != "200 OK" {
		t.Errorf("hanging up a new call: %s", bye)
	}
	return statusOf(res)
}

// carrierFindings is what becomes of a mobile phone's call to a carrier when
// the core that holds the trunk's address is lost and another core that lists
// the address takes it.
var carrierFindings = lossFindings{
	{"the audio goes on, on the same ports", "true", "true", ""},
	{"the phone's BYE", "200 OK", "200 OK", ""},
	{"the carrier hears of it", "true", "true", ""},
	{"the carrier's BYE", "200 OK", "200 OK", ""},
	{"the phone hears of it", "true", "true", ""},
	{"legs of the ended call at the cores", "0", "0", ""},
	{"the cores' records of the call", "1", "1", ""},
	{"legs of the ended call at the edge", "0", "0", ""},
	{"media sessions of the ended call at the core", "0", "0", ""},
	// The phone puts the call on hold and takes it back (holdTwice).
	{"the phone's hold", "200 OK", "200 OK", ""},
	{"the phone takes the call back", "200 OK", "200 OK", ""},
	{"the carrier sends to, from then on", "the core's relay", "the core's relay", ""},
	{"the carrier gets the ACK of its answer", "true", "true", ""},
	{"both hear each other again", "true", "true", ""},
	// The core is drained, and the phone's requests still go to it.
	{"a new call", "200 OK", "503 Service Unavailable", "it takes none"},
	// The phone's requests reach a core that only stands by for the trunk's
	// address, and cannot send from it.
	{"the phone's BYE through a standby core", "200 OK", "200 OK", "it stays so"},
	{"the carrier hears of that one", "true", "true", "it stays so"},
	{"a new call through a standby core", "200 OK", "200 OK", ""},
	{"the phone's BYE in the new call", "200 OK", "200 OK", ""},
	{"the carrier hears of the end of the new call", "true", "true", ""},
}

type carrierLoss struct {
	name    string
	how     string // the core is killed or drained, or nothing happens
	ends    string // who ends the call: phone or carrier
	holds   bool   // the phone puts it on hold and takes it back first, twice
	standby bool   // its requests reach a core that does not get the trunk's address
	tight   bool   // the call must have the relay, and is recorded
	serving bool   // the core killed is the one that serves the caller (TestSiteLossCarrierExit)
}

// TestSiteLossCarrierControl uses the isolated runner documented on
// TestSiteLossProtectedMedia. A phone talks to a carrier, which asked for
// credentials, through the core that holds the trunk's floating address with
// the trunk's listener and the S-CSCF's relay on it. That core is killed, and
// a standby takes the address. The phone's next requests reach that core or,
// with three cores, one that only stands by.
func TestSiteLossCarrierControl(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []carrierLoss{
		{name: "nothing lost, phone hangs up", ends: "phone"},
		{name: "nothing lost, carrier hangs up", ends: "carrier"},
		{name: "nothing lost, phone holds", ends: "phone", holds: true},
		{name: "nothing lost, phone hangs up through a standby core", ends: "phone", standby: true},
		{name: "core killed, phone hangs up", how: "killed", ends: "phone"},
		{name: "core killed, carrier hangs up", how: "killed", ends: "carrier"},
		{name: "core killed, phone holds", how: "killed", ends: "phone", holds: true},
		{name: "core killed, phone hangs up through a standby core", how: "killed", ends: "phone", standby: true},
		{name: "core killed, phone holds through a standby core", how: "killed", ends: "phone", holds: true, standby: true},
		{name: "core killed, relay required, phone holds", how: "killed", ends: "phone", holds: true, tight: true},
		{name: "core killed, relay required, phone holds through a standby core", how: "killed", ends: "phone", holds: true, standby: true, tight: true},
		{name: "core drained, relay required, phone holds", how: "drained", ends: "phone", holds: true, tight: true},
	} {
		t.Run(tc.name, func(t *testing.T) { runCarrierLoss(t, tc, carrierFindings) })
	}
}

func runCarrierLoss(t *testing.T, tc carrierLoss, findings lossFindings) {
	g := newLossGround(t)
	core := func(site string, priority int) *lossNode {
		return g.add(t, "core-"+site, priority, groundRole{Kind: "core", Site: site, Float: groundTrunkVIP, Trunk: true, Tight: tc.tight})
	}
	site := "a" // an edge prefers the core at its own site
	if tc.standby {
		site = "c"
	}
	edge := g.add(t, "edge", 0, groundRole{Kind: "edge", Site: site})
	cores := []*lossNode{core("a", 200)}
	holder := cores[0]
	if !tc.standby {
		cores = append(cores, core("b", 100))
	}
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, carrier := g.phone(t, 1, edge.IP), g.carrier(t)
	lossCheck(t, alice.Register(ctx, 600))
	d := alice.callCarrier(t, ctx, carrier)
	if tc.standby {
		// The edge gets a core at its own site only now: the call is to be at
		// the one that holds the address.
		cores = append(cores, core("b", 100), core("c", 50))
		g.settled(t)
	}
	eventuallyApp(t, "the call's legs, copied with its media to the standby cores", func() bool {
		for _, n := range cores[1:] {
			if st := n.look(t); st.Copies != 1 || st.Shared != 1 {
				return false
			}
		}
		st := edge.look(t)
		return len(st.Alive) == len(g.nodes) && st.answered("pcscf", d.CallID) == 1 && holder.look(t).answered("scscf", d.CallID) == 1
	})
	now, see := groundLose(t, tc.how, holder, cores[1], &alice.lossEnd, &carrier.lossEnd, findings)

	if tc.holds {
		holdTwice(t, ctx, see, alice, d, carrier)
	}
	switch {
	case tc.standby:
		bye, told := groundHangUp(t, ctx, d.CallID, alice, &carrier.lossEnd)
		see("the phone's BYE through a standby core", bye)
		see("the carrier hears of that one", told)
		nd, res, _ := alice.Call(ctx, "tel:+"+groundPSTN)
		see("a new call through a standby core", statusOf(res))
		if nd != nil {
			bye, told := groundHangUp(t, ctx, nd.CallID, alice, &carrier.lossEnd)
			see("the phone's BYE in the new call", bye)
			see("the carrier hears of the end of the new call", told)
		}
	case tc.ends == "phone":
		bye, told := groundHangUp(t, ctx, d.CallID, alice, &carrier.lossEnd)
		see("the phone's BYE", bye)
		see("the carrier hears of it", told)
	default:
		bye, told := groundHangUp(t, ctx, d.CallID, carrier, &alice.lossEnd)
		see("the carrier's BYE", bye)
		see("the phone hears of it", told)
	}
	sum := func(count func(groundStatus) int) func() any {
		return func() any {
			n := 0
			for _, c := range cores {
				if !c.killed {
					n += count(c.look(t))
				}
			}
			return n
		}
	}
	see("legs of the ended call at the cores", sum(func(st groundStatus) int { return st.answered("scscf", d.CallID) }))
	see("the cores' records of the call", sum(func(st groundStatus) int { return st.recorded("scscf", d.CallID) }))
	see("legs of the ended call at the edge", func() any { return edge.look(t).answered("pcscf", d.CallID) })
	see("media sessions of the ended call at the core", func() any { return now.look(t).Relays })
	if tc.how == "drained" {
		_, res, _ := alice.Call(ctx, "tel:+"+groundPSTN)
		see("a new call", statusOf(res))
	}
}

// holdTwice has a phone put its call to the carrier on hold and take it back,
// twice: the first request in a call can change what the cores know of it.
func holdTwice(t *testing.T, ctx context.Context, see func(what string, saw any), p *lossMobile, d *ua.Dialog, c *lossCarrier) {
	t.Helper()
	for range 2 {
		for _, dir := range []string{"sendonly", "sendrecv"} {
			see(map[string]string{"sendonly": "the phone's hold", "sendrecv": "the phone takes the call back"}[dir], statusOf(p.reoffer(t, ctx, d, dir)))
			offer := c.last(sip.MethodInvite).Body
			if !strings.Contains(string(offer), "a="+dir) {
				t.Errorf("the carrier did not get the offer (%s)", dir)
			}
			to := sdpTarget(t, offer).Addr().String()
			see("the carrier sends to, from then on", cmp.Or(map[string]string{groundTrunkVIP: "the core's relay"}[to], to+", past the core"))
			see("the carrier gets the ACK of its answer", func() any { return c.acknowledged() })
		}
		see("both hear each other again", hear(t, &p.lossEnd, &c.lossEnd))
	}
}

// exitFindings is the table of TestSiteLossCarrierExit. Two cores have the
// call: the one that serves the caller, and the one at the trunk's address.
var exitFindings = lossFindings{
	{"the audio goes on, on the same ports", "true", "true", ""},
	{"the phone's BYE", "200 OK", "200 OK", ""},
	{"the carrier hears of it", "true", "true", ""},
	{"the carrier's BYE", "200 OK", "200 OK", ""},
	{"the phone hears of it", "true", "true", ""},
	{"the phone's hold", "200 OK", "200 OK", ""},
	{"the phone takes the call back", "200 OK", "200 OK", ""},
	{"the carrier sends to, from then on", "the core's relay", "the core's relay", ""},
	{"the carrier gets the ACK of its answer", "true", "true", ""},
	{"both hear each other again", "true", "true", ""},
	{"legs of the ended call at the cores", "0", "0", ""},
	{"the serving core's records of the call", "1", "1", ""},
	{"the records of its way out", "1", "1", ""},
	{"answered serving legs in the cluster's records", "0", "0", ""},
	{"legs of the ended call at the edge", "0", "0", ""},
	{"media sessions of the ended call at the core", "0", "0", ""},
	{"recordings at the core with the audio", "1", "1", ""},
	// The core at the trunk's address is drained, and another one has it now.
	{"a new call", "200 OK", "200 OK", ""},
	{"media sessions at the drained core", "0", "0", ""},
	{"parts of the recording in the record of its way out", "0", "2", ""},
}

// TestSiteLossCarrierExit uses the isolated runner documented on
// TestSiteLossProtectedMedia. A phone calls a carrier through a core that
// cannot send from the trunk's floating address: another core places the call,
// and has the audio. Either of the two is killed, or that one is drained.
func TestSiteLossCarrierExit(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []carrierLoss{
		{name: "nothing lost, phone hangs up", ends: "phone"},
		{name: "nothing lost, carrier hangs up", ends: "carrier"},
		{name: "nothing lost, phone holds", ends: "phone", holds: true},
		{name: "core at the trunk killed, phone hangs up", how: "killed", ends: "phone"},
		{name: "core at the trunk killed, carrier hangs up", how: "killed", ends: "carrier"},
		{name: "core at the trunk killed, phone holds", how: "killed", ends: "phone", holds: true},
		{name: "core at the trunk drained, phone holds", how: "drained", ends: "phone", holds: true},
		{name: "serving core killed, phone hangs up", how: "killed", ends: "phone", serving: true},
		{name: "serving core killed, carrier hangs up", how: "killed", ends: "carrier", serving: true},
		{name: "serving core killed, phone holds", how: "killed", ends: "phone", holds: true, serving: true},
	} {
		t.Run(tc.name, func(t *testing.T) { runCarrierExit(t, tc) })
	}
}

func runCarrierExit(t *testing.T, tc carrierLoss) {
	g := newLossGround(t)
	core := func(site string, priority int) *lossNode {
		return g.add(t, "core-"+site, priority, groundRole{Kind: "core", Site: site, Float: groundTrunkVIP, Trunk: true, Calls: 1, Tight: true})
	}
	edge := g.add(t, "edge", 0, groundRole{Kind: "edge", Site: "c"})
	holder, spare, serving := core("a", 200), core("b", 100), core("c", 50)
	cores := []*lossNode{holder, spare, serving}
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, carrier := g.phone(t, 1, edge.IP), g.carrier(t)
	lossCheck(t, alice.Register(ctx, 600))
	d := alice.callCarrier(t, ctx, carrier)
	eventuallyApp(t, "both legs of the call, copied to every core", func() bool {
		for _, n := range cores {
			if n.look(t).Shared != 2 {
				return false
			}
		}
		return holder.look(t).answered("scscf", d.CallID) == 1 && serving.look(t).answered("scscf", d.CallID) == 1 && spare.look(t).Copies == 1
	})
	lost, next := holder, spare
	if tc.serving {
		lost, next = serving, nil
	}
	findings := exitFindings
	if tc.serving { // the audio stays where it is
		findings = findings.with("parts of the recording in the record of its way out", "0", "0")
	}
	now, see := groundLose(t, tc.how, lost, next, &alice.lossEnd, &carrier.lossEnd, findings)
	if tc.serving {
		now = holder
	}
	if tc.holds {
		holdTwice(t, ctx, see, alice, d, carrier)
	}
	if tc.ends == "phone" {
		bye, told := groundHangUp(t, ctx, d.CallID, alice, &carrier.lossEnd)
		see("the phone's BYE", bye)
		see("the carrier hears of it", told)
	} else {
		bye, told := groundHangUp(t, ctx, d.CallID, carrier, &alice.lossEnd)
		see("the carrier's BYE", bye)
		see("the phone hears of it", told)
	}
	carrierExitOver(t, see, cores, edge, now, d.CallID)
	var parts []media.RecordingPart
	see("parts of the recording in the record of its way out", func() any {
		for _, n := range cores { // a core that was drained writes the record itself
			if n.killed {
				continue
			}
			for _, c := range n.look(t).Recent {
				if c.CallID == d.CallID && c.Leg == "exit" && c.MediaStats != nil {
					parts = c.MediaStats.RecordingParts
				}
			}
		}
		return len(parts)
	})
	if len(parts) == 2 {
		n := 1
		if lost.killed {
			// It completes its part when it starts again, as here.
			var err error
			n, err = media.RecoverRecordings(filepath.Join(lost.Data, "recordings"), 0, "")
			lossCheck(t, err)
		}
		st, err := os.Stat(parts[0].File)
		lossCheck(t, err)
		if n != 1 || parts[0].Node != lost.Name || parts[1].Node != now.Name || st.Size() < 1000 {
			t.Errorf("%d recordings completed at the core that was killed, parts %+v, the first of %d bytes", n, parts, st.Size())
		}
	}
	if tc.how == "drained" {
		see("media sessions at the drained core", holder.look(t).Relays)
		_, res, _ := alice.Call(ctx, "tel:+"+groundPSTN)
		see("a new call", statusOf(res))
	}
}

// carrierExitOver looks for what two cores have kept of a call that has ended.
func carrierExitOver(t *testing.T, see func(what string, saw any), cores []*lossNode, edge, now *lossNode, callID string) {
	t.Helper()
	sum := func(count func(groundStatus) int) func() any {
		return func() any {
			n := 0
			for _, c := range cores {
				if !c.killed {
					n += count(c.look(t))
				}
			}
			return n
		}
	}
	records := func(leg string) func() any {
		return sum(func(st groundStatus) (n int) {
			for _, c := range st.Recent {
				if c.Function == "scscf" && c.CallID == callID && c.Leg == leg && c.State == "ended" {
					n++
				}
			}
			return n
		})
	}
	see("legs of the ended call at the cores", sum(func(st groundStatus) int { return st.answered("scscf", callID) }))
	see("the serving core's records of the call", records("orig"))
	see("the records of its way out", records("exit"))
	see("answered serving legs in the cluster's records", func() any { return now.look(t).Shared })
	see("legs of the ended call at the edge", func() any { return edge.look(t).answered("pcscf", callID) })
	see("media sessions of the ended call at the core", func() any { return now.look(t).Relays })
	see("recordings at the core with the audio", func() any {
		files, err := filepath.Glob(filepath.Join(now.Data, "recordings", "*", "*.wav"))
		lossCheck(t, err)
		return len(files)
	})
}

// TestSiteLossCarrierAnswer uses the isolated runner documented on
// TestSiteLossProtectedMedia. The core at the trunk's address is killed in the
// moment in which the phone gets the carrier's answer. The core that takes the
// address knows the call by then: the audio runs, and the phone can hold the call
// and hang up.
func TestSiteLossCarrierAnswer(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	core := func(site string, priority int) *lossNode {
		return g.add(t, "core-"+site, priority, groundRole{Kind: "core", Site: site, Float: groundTrunkVIP, Trunk: true, Tight: true})
	}
	edge := g.add(t, "edge", 0, groundRole{Kind: "edge", Site: "c"})
	cores := []*lossNode{core("a", 200), core("b", 100), core("c", 50)}
	g.ready(t, cores[0])
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, carrier := g.phone(t, 1, edge.IP), g.carrier(t)
	lossCheck(t, alice.Register(ctx, 600))
	see := func(what string, saw any) { t.Helper(); exitFindings.see(t, true, what, saw) }
	d, res, err := alice.Call(ctx, "tel:+"+groundPSTN)
	if err != nil {
		t.Fatalf("the call to the carrier: %v %s", err, statusOf(res))
	}
	time.Sleep(rand.N(3 * time.Millisecond))
	cores[0].kill(t)
	eventuallyApp(t, "the address at the next core", func() bool { return cores[1].look(t).Holds })
	alice.through(t, res.Body, netip.MustParseAddr(edge.IP))
	carrier.through(t, carrier.last(sip.MethodInvite).Body, netip.MustParseAddr(groundTrunkVIP))
	see("both hear each other again", hear(t, &alice.lossEnd, &carrier.lossEnd))
	holdTwice(t, ctx, see, alice, d, carrier)
	bye, told := groundHangUp(t, ctx, d.CallID, alice, &carrier.lossEnd)
	see("the phone's BYE", bye)
	see("the carrier hears of it", told)
	carrierExitOver(t, see, cores, edge, cores[1], d.CallID)
}

// TestSiteLossCarrierSpread uses the isolated runner documented on
// TestSiteLossProtectedMedia. An edge spreads its calls over the two cores at
// its site, of which one has the trunk's address. The trunk takes one call at a
// time, whichever core the calls come through. Texts and calls to a voicemail
// platform reach the carrier through either core too.
func TestSiteLossCarrierSpread(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	role := groundRole{Kind: "core", Site: "a", Float: groundTrunkVIP, Trunk: true, Calls: 1, Boxes: true}
	edge := g.add(t, "edge", 0, groundRole{Kind: "edge", Site: "a"})
	cores := []*lossNode{g.add(t, "core-a", 200, role), g.add(t, "core-b", 100, role)}
	g.ready(t, cores[0])
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	alice, bob, busy, carrier := g.phone(t, 1, edge.IP), g.phone(t, 2, edge.IP), g.phone(t, 3, edge.IP), g.carrier(t)
	busy.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { return 486, nil })
	for _, p := range []*lossMobile{alice, bob, busy} {
		lossCheck(t, p.Register(ctx, 600))
	}
	eventuallyApp(t, "the phones known to both cores", func() bool {
		return cores[0].look(t).Served == 3 && cores[1].look(t).Served == 3
	})
	through := map[string]int{}
	for i := range 60 {
		d := alice.callCarrier(t, ctx, carrier)
		for _, n := range cores {
			for _, c := range n.look(t).Live {
				if c.Function == "scscf" && c.CallID == d.CallID {
					through[c.Leg+" at "+n.Name]++
				}
			}
		}
		if _, res, _ := bob.Call(ctx, "tel:+"+groundPSTN); statusOf(res) != "503 Service Unavailable (no trunk available)" {
			t.Errorf("call %d: a second call at a time got %s", i, statusOf(res))
		}
		from, far := lossParty(alice), &carrier.lossEnd
		if i%2 > 0 {
			from, far = carrier, &alice.lossEnd
		}
		if bye, told := groundHangUp(t, ctx, d.CallID, from, far); bye != "200 OK" || !told {
			t.Errorf("call %d: the BYE got %s, the other end was told: %v", i, bye, told)
		}
	}
	for i := range 12 {
		text := fmt.Sprintf("text %d", i)
		if res, err := alice.SendMessage(ctx, "tel:+"+groundPSTN, text); statusOf(res) != "200 OK" {
			t.Errorf("text %d got %s (%v)", i, statusOf(res), err)
		} else if m := carrier.last(sip.MethodMessage); m == nil || string(m.Body) != text || m.Recv.Src.Addr().String() != groundTrunkVIP {
			t.Errorf("text %d: the carrier's last one is %v", i, m)
		}
		// The third phone is busy: the carrier has its voicemail.
		d, res, _ := alice.Call(ctx, "tel:+"+busy.number)
		if d == nil {
			t.Errorf("voicemail %d got %s", i, statusOf(res))
			continue
		}
		if id := groundNext(t, ctx, carrier.acks, "ACK"); id != d.CallID {
			t.Errorf("voicemail %d: an ACK of another call", i)
		}
		from, far := lossParty(alice), &carrier.lossEnd
		if i%2 > 0 {
			from, far = carrier, &alice.lossEnd
		}
		if bye, told := groundHangUp(t, ctx, d.CallID, from, far); bye != "200 OK" || !told {
			t.Errorf("voicemail %d: the BYE got %s, the other end was told: %v", i, bye, told)
		}
	}
	t.Logf("SPREAD %v", through)
	if through["orig at core-a"] == 0 || through["orig at core-b"] == 0 || through["exit at core-a"] != through["orig at core-b"] {
		t.Errorf("the calls were at %v", through)
	}
	left := func() (left []string) {
		for _, n := range append(cores, edge) {
			st := n.look(t)
			for _, c := range st.Live {
				left = append(left, fmt.Sprintf("%s: leg %s %s of %s for %s", n.Name, c.Key, c.State, cmp.Or(c.Guest, n.Name), time.Since(c.Created).Round(time.Millisecond)))
			}
			if st.Relays+st.Shared > 0 {
				left = append(left, fmt.Sprintf("%s: %d media sessions, %d legs in the cluster's records", n.Name, st.Relays, st.Shared))
			}
		}
		return left
	}
	for until := time.Now().Add(5 * time.Second); len(left()) > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("left of the calls: %q", left())
		}
	}
}

// TestSiteLossCarrierRegistration uses the isolated runner documented on
// TestSiteLossProtectedMedia. A trunk whose listener is on a floating address
// registers with its carrier and asks how it is. Only the core that holds the
// address does so, and from there. The one that takes the address over goes on
// at once, and one that stops leaves the registration in place.
func TestSiteLossCarrierRegistration(t *testing.T) {
	requireLossNamespace(t)
	for _, how := range []string{"killed", "stopped"} {
		t.Run(how, func(t *testing.T) {
			g := newLossGround(t)
			carrier := g.carrier(t)
			role := groundRole{Kind: "core", Site: "a", Float: groundTrunkVIP, Trunk: true, Joins: true}
			cores := []*lossNode{g.add(t, "core-a", 200, role), g.add(t, "core-b", 100, role)}
			g.ready(t, cores[0])
			has := func(method, notBy string) string {
				for _, j := range carrier.joined() {
					if j.method == method && j.callID != notBy && j.expires != 0 {
						return j.callID
					}
				}
				return ""
			}
			eventuallyApp(t, "the registration of the first core", func() bool {
				return has("REGISTER", "") != "" && has("OPTIONS", "") != ""
			})
			time.Sleep(2500 * time.Millisecond) // the standby would have done so by now
			// The address may have moved already: this computer stands still
			// for longer than dead_after now and then.
			first := cores[0]
			if cores[1].look(t).Holds {
				first = cores[1]
				t.Log("the second core has the address")
			}
			before := len(carrier.joined())
			known, taken := map[string]bool{}, 0
			for _, j := range carrier.joined() {
				if j.method == "REGISTER" {
					known[j.callID] = true
				}
			}
			for _, n := range cores {
				taken += strings.Count(n.nodeEvents(t), "floating address taken")
			}
			if len(known) > taken {
				t.Errorf("%d cores have registered, and the address was taken %d times: %+v", len(known), taken, carrier.joined())
			}
			at := time.Now()
			if how == "killed" {
				first.kill(t)
			} else {
				first.stop()
				first.killed = true
			}
			eventuallyApp(t, "the registration of the other core", func() bool {
				return slices.ContainsFunc(carrier.joined()[before:], func(j joinedBy) bool { return j.method == "REGISTER" && !known[j.callID] && j.expires != 0 })
			})
			t.Logf("registered again %v after the first core was %s", time.Since(at).Round(time.Millisecond), how)
			eventuallyApp(t, "a question from the second core", func() bool {
				after := carrier.joined()[before:]
				return len(after) > 0 && after[len(after)-1].method == "OPTIONS"
			})
			for _, j := range carrier.joined() {
				if j.from != groundTrunkVIP || j.expires == 0 {
					t.Errorf("the carrier got %+v", j)
				}
			}
		})
	}
}
