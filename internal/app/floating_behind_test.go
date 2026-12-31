package app

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// TestStandbyProgress: how far a node is behind the holder of an address with the
// phones that go with it, and whether it asks for the address where it is preferred.
func TestStandbyProgress(t *testing.T) {
	const dead, patience = 5 * time.Second, time.Minute
	const none, few, many = 0, failover.LacksFew, failover.LacksMany
	at := func(holder string) standbyLook { return standbyLook{holder: holder, shared: true} }
	step := func(l standbyLook, waiting, missing, ready int) standbyLook {
		l.inStep, l.waiting, l.missing, l.ready = true, waiting, missing, ready
		return l
	}
	whole, kernel, refused := step(at("b"), 0, 0, 1000), step(at("b"), 900, 900, 100), step(at("b"), 1, 1, 1000)
	own, nobody, unheard, silent := standbyLook{holds: true}, standbyLook{}, standbyLook{shared: true}, standbyLook{holder: "b"}
	begins, theirs := own, at("b") // the one that has the address has not told of its phones yet
	begins.untold, theirs.untold = true, true
	type look struct {
		after  time.Duration // of the look before
		sees   standbyLook
		behind int
		asks   bool
	}
	const second = time.Second
	for name, looks := range map[string][]look{
		"it starts, and gets the phones": {
			{0, nobody, none, false}, {second, at("b"), many, false}, {second, whole, none, true},
		},
		"it starts with all the others": {
			{0, nobody, none, false}, {time.Hour, nobody, none, false}, {second, own, none, false}, {second, at("b"), none, false},
		},
		"it starts, and only others hear the holder": {
			{0, unheard, many, false}, {time.Hour, unheard, many, false},
		},
		"it starts as the holder has just done so": {
			{0, theirs, many, false}, {second, theirs, many, false}, {second, whole, none, true},
		},
		"it has the address, and tells of its phones": {
			{0, begins, many, false}, {second, own, none, false},
		},
		"its kernel takes a while": {
			{0, kernel, many, false}, {second, kernel, many, false}, {second, whole, none, true},
		},
		"its kernel refuses a phone": {
			{0, refused, few, false}, {second, refused, few, false}, {second, whole, none, true}, {second, refused, none, true}, {dead, refused, none, true},
		},
		"its kernel refuses one of four phones": {
			{0, step(at("b"), 1, 1, 3), few, false}, {second, step(at("b"), 0, 0, 4), none, true},
		},
		"the holder changes, and a phone is refused": {
			{0, whole, none, true}, {second, step(at("c"), 1, 1, 1000), none, false}, {dead, step(at("c"), 1, 1, 1000), few, false},
		},
		"the holder fails": {
			{0, whole, none, true}, {second, nobody, none, false}, {dead - second, nobody, none, false}, {2 * second, nobody, many, false}, {second, at("c"), many, false},
		},
		"its link to the holder is new": {
			{0, whole, none, true}, {second, at("b"), none, false}, {second, whole, none, true}, {second, at("b"), none, false}, {dead + second, at("b"), many, false},
		},
		"it gives the address up": {
			{0, own, none, false}, {time.Hour, own, none, false}, {second, at("c"), none, false}, {dead, at("c"), many, false}, {second, step(at("c"), 0, 0, 1), none, true},
		},
		"the holder does not say what it has": {
			{0, at("b"), many, false}, {patience, at("b"), many, false}, {second, at("b"), none, true}, {second, nobody, many, false},
		},
		"the holder shares nothing": {
			{0, silent, none, false}, {patience, silent, none, false}, {second, silent, none, true},
		},
	} {
		now := time.Now()
		p := standbyProgress{deadAfter: dead, patience: patience, preferred: true}
		for i, l := range looks {
			now = now.Add(l.after)
			if p.look(now, l.sees); p.behind != l.behind || p.asks() != l.asks {
				t.Errorf("%s: at look %d it is %d behind and asks: %v, want %d and %v", name, i+1, p.behind, p.asks(), l.behind, l.asks)
			}
		}
	}
	p := standbyProgress{deadAfter: dead, patience: patience}
	p.look(time.Now(), at("b"))
	if p.look(time.Now().Add(patience+time.Second), at("b")); p.behind != many || !p.late {
		t.Errorf("a node that is not preferred is %d behind when it cannot tell what it lacks", p.behind)
	}
}

// TestNodeThatIsBehindComesLast: the holder has gone. A node that lacks some of what goes
// with the address leaves it to one that has all, whatever their priorities are. One that
// has caught up goes by that only once the others know: until then they may go by what it
// said before.
func TestNodeThatIsBehindComesLast(t *testing.T) {
	const none, few, many = 0, failover.LacksFew, failover.LacksMany
	(&fakeInterface{}).install(t)
	vip := netip.MustParseAddr("192.0.2.10")
	var a *App
	other := func(prio, behind int, confirmed time.Time) cluster.Member {
		m := member("n2", false, false, failover.Rank(prio, behind))
		m.Floating[0].Behind, m.Confirmed = behind, confirmed
		return m
	}
	begin := func(behind int) {
		a = floatApp(t, floatConfig("n1", 200))
		a.float.carries(vip)
		c := a.float.copies[vip]
		c.behind, c.said, c.known, c.since = behind, behind, behind, time.Now().Add(-time.Second)
	}
	takes := func(others ...cluster.Member) bool {
		a.electAmong("n1", append([]cluster.Member{member("n1", true, a.float.holds(vip), 200)}, others...))
		return a.float.holds(vip)
	}
	for _, tc := range []struct {
		name         string
		mine, theirs int
		priority     int // of the other one
		takes        bool
	}{
		{"both have everything", none, none, 100, true},
		{"it lacks many", many, none, 100, false},
		{"it lacks a few", few, none, 100, false},
		{"it lacks a few and the other many", few, many, 255, true},
		{"it lacks many and the other a few", many, few, 1, false},
		{"both lack many", many, many, 100, true},
		{"both lack many, and the other is preferred", many, many, 255, false},
	} {
		begin(tc.mine)
		if got := takes(other(tc.priority, tc.theirs, time.Now())); got != tc.takes {
			t.Errorf("%s: it takes the address: %v", tc.name, got)
		}
	}
	begin(many)
	if !takes() {
		t.Error("the only node that is left does not take the address, as it lacks some phones")
	}
	if c := a.float.claims()[0]; !c.Held || c.Behind != none || c.Priority != 200 {
		t.Errorf("with the address it claims %+v: there is nobody to be behind", c)
	}

	// It catches up. publish is what the election does with that.
	publish := func(behind int) {
		a.float.caughtUp(vip, behind, behind == none)
		c := a.float.copies[vip]
		if x := a.float.claims()[0]; x.Behind != behind || x.Priority != failover.Rank(200, behind) {
			t.Errorf("%d behind it claims %+v", behind, x)
		}
		c.said, c.since = behind, time.Now()
	}
	half := a.float.heartbeat / 2
	begin(many)
	publish(none)
	if takes(other(100, none, time.Now().Add(time.Second))) {
		t.Error("it takes the address in the moment in which the other one may do so")
	}
	time.Sleep(half + time.Millisecond)
	if takes(other(100, none, a.float.copies[vip].since)) {
		t.Error("it takes the address before the other one has heard that it has caught up")
	}
	if !takes(other(100, none, time.Now())) {
		t.Error("it does not take the address though the other one knows that it has caught up")
	}
	begin(many)
	a.float.deadAfter = 200 * time.Millisecond
	apart := other(100, none, time.Time{}) // the third node hears it, and this one does not
	apart.State, apart.HeardBy = "dead", []string{"n3"}
	publish(none)
	for at := time.Now(); !takes(apart); time.Sleep(time.Millisecond) {
		if time.Since(at) > 5*time.Second {
			t.Fatal("it waits for the word of a node that cannot answer it")
		}
	}
	if took := time.Since(a.float.copies[vip].since); took < a.float.deadAfter {
		t.Errorf("it took the address after %v, when that node may not have heard of it", took)
	}
	begin(none)
	a.float.caughtUp(vip, many, false)
	if takes(other(100, none, time.Now())) {
		t.Error("it takes the address though it has fallen behind")
	}
}
