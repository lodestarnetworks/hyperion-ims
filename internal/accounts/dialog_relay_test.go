package accounts

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// sideFunction is another function of the node, sharing its engine.
type sideFunction struct {
	proxy.Function
	name string
}

func (f sideFunction) Name() string { return f.name }

// listenerAt is a listener as the engine knows it, never opened.
func listenerAt(proto, addr string) *transport.Listener {
	return &transport.Listener{Cfg: transport.ListenerConfig{Name: proto + "-" + addr, Proto: proto, Addr: netip.MustParseAddrPort(addr)}}
}

// hostWith is a host lookup giving loopback and these addresses with their
// prefix lengths.
func hostWith(prefixes ...string) func() ([]net.Addr, error) {
	return func() ([]net.Addr, error) {
		addrs := []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
		}
		for _, p := range prefixes {
			pp := netip.MustParsePrefix(p)
			addrs = append(addrs, &net.IPNet{IP: pp.Addr().AsSlice(), Mask: net.CIDRMask(pp.Bits(), pp.Addr().BitLen())})
		}
		return addrs, nil
	}
}

// relayAccounts is the function on a node at 198.51.100.140 (not a lab:
// not all of its listeners are on loopback) whose core is
// 198.51.100.128/25, with the S-CSCF beside it on port 6060 of that
// address and of loopback, and a carrier trusted at 203.0.113.0/28 and at
// 192.0.2.50:5070 only.
func relayAccounts(t *testing.T) *Accounts {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), slog.New(slog.DiscardHandler))
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")})
	cfg := config.Default()
	cfg.Accounts.Trusted = []string{"203.0.113.0/28", "192.0.2.50:5070"}
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	env := core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, nil, table)
	a, err := New(env, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.Node = eng.NewNode(a, NodeConfig(cfg))
	a.Node.SetListeners([]*transport.Listener{listenerAt("UDP", "198.51.100.140:5060"), listenerAt("TCP", "198.51.100.140:5060")})
	eng.NewNode(sideFunction{name: "scscf"}, proxy.NodeConfig{}).SetListeners([]*transport.Listener{listenerAt("UDP", "198.51.100.140:6060"),
		listenerAt("UDP", "127.0.0.1:6060")})
	a.hostAddrs.setLookup(hostWith("198.51.100.140/25"))
	return a
}

// sentFrom is a request received from src ("memory": handed over in
// memory by a function beside this one; "": built here).
func sentFrom(src string) *sip.Message {
	m := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:far@203.0.113.50"}
	switch src {
	case "":
	case "memory":
		m.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:6060"), Loopback: true}
	default:
		m.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src)}
	}
	return m
}

func popped(t *testing.T, routes ...string) []sip.Addr {
	t.Helper()
	var out []sip.Addr
	for _, r := range routes {
		a, err := sip.ParseAddr(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

// Only this function's own Route entries name a leg, and all of them the
// same one: a request whose popped entries name none, or two, or another
// value, is in no dialog of this node.
func TestRelayLegOf(t *testing.T) {
	for _, tc := range []struct {
		routes []string
		leg    string
		ok     bool
	}{
		{nil, "", false},
		{[]string{"<sip:198.51.100.140:5060;lr>"}, "", false},
		{[]string{"<sip:198.51.100.140:5060;lr;acc=o>"}, "o", true},
		{[]string{"<sip:198.51.100.140:5060;lr;acc=t>", "<sip:198.51.100.140:5060;transport=tcp;lr;acc=t>"}, "t", true},
		{[]string{"<sip:198.51.100.140:5060;lr>", "<sip:198.51.100.140:5060;lr;acc=o>"}, "o", true},
		{[]string{"<sip:198.51.100.140:5060;lr;acc=o>", "<sip:198.51.100.140:5060;lr;acc=t>"}, "", false},
		{[]string{"<sip:198.51.100.140:5060;lr;acc=x>"}, "", false},
		{[]string{"<sip:198.51.100.140:5060;lr;acc>"}, "", false},
	} {
		leg, ok := legOf(popped(t, tc.routes...))
		if leg != tc.leg || ok != tc.ok {
			t.Errorf("%q: leg %q %v, want %q %v", tc.routes, leg, ok, tc.leg, tc.ok)
		}
	}
}

// A phone sends a dialog's requests from where it called or was reached,
// on any port (its NAT may give it another), or from where its account is
// registered; never from the core, in memory. The network side sends from
// the core, or, when a carrier delivered the call straight to this
// function, from that carrier's address, or any trusted source when it
// was one. Nobody else is a party of the dialog.
func TestRelaySenders(t *testing.T) {
	a := relayAccounts(t)
	a.binds["desk"] = []*Binding{{User: "desk", Contact: "sip:desk@192.0.2.120:5060", Received: "192.0.2.30:5070", Proto: "UDP",
		Expires: time.Now().Add(time.Hour)}}
	phone := party{phone: true, user: "desk", addr: netip.MustParseAddr("192.0.2.20")}
	coreSide := party{core: true}
	trusted := party{src: netip.MustParseAddr("203.0.113.5"), trusted: true}
	untrusted := party{src: netip.MustParseAddr("192.0.2.77")}
	for _, tc := range []struct {
		name string
		p    party
		src  string
		want bool
	}{
		{"phone, another port", phone, "192.0.2.20:6000", true},
		{"phone, where its account registered", phone, "192.0.2.30:9999", true},
		{"phone, elsewhere", phone, "203.0.113.99:5060", false},
		{"phone, from the core", phone, "198.51.100.137:5060", false},
		{"phone, in memory", phone, "memory", false},
		{"phone, built here", phone, "", false},
		{"network, the core", coreSide, "198.51.100.137:5060", true},
		{"network, in memory", coreSide, "memory", true},
		{"network, the phone's address", coreSide, "192.0.2.20:5060", false},
		{"network, the internet", coreSide, "203.0.113.99:5060", false},
		{"network, a trusted carrier not in the dialog", coreSide, "203.0.113.5:5060", false},
		{"carrier, its address", trusted, "203.0.113.5:5062", true},
		{"carrier, another trusted address", trusted, "203.0.113.9:5060", true},
		{"carrier, the trusted address and port", trusted, "192.0.2.50:5070", true},
		{"carrier, the trusted address at another port", trusted, "192.0.2.50:5071", false},
		{"carrier, the core", trusted, "198.51.100.137:5060", true},
		{"carrier, the internet", trusted, "198.51.100.20:5060", false},
		{"untrusted carrier, its address", untrusted, "192.0.2.77:5060", true},
		{"untrusted carrier, a trusted address", untrusted, "203.0.113.5:5060", false},
	} {
		if got := a.sentBy(tc.p, sentFrom(tc.src)); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A request for the network side goes along the dialog's route set as the
// record has it, whatever Route it carries, pinned to its first hop, or to
// the remote target with none; a hop the core gave must be in the core
// (or this node's S-CSCF), and no hop is loopback, this node's addresses
// outside its SIP listeners, or an address no SIP server has. A phone is
// reached on its registration as it is now, else on its flow while open.
func TestRelayNextHops(t *testing.T) {
	a := relayAccounts(t)
	const scscf = "<sip:198.51.100.140:6060;lr;term>"
	type want struct {
		code   int
		dst    string
		routes []string
		ruri   string
	}
	check := func(name string, p party, w want) {
		t.Helper()
		m := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:far@203.0.113.50",
			Headers: []sip.Header{{Name: sip.HdrRoute, Value: "<sip:127.0.0.1:5432;lr>"}, {Name: sip.HdrCallID, Value: "hop@test"}}}
		tg, code, _, why := a.hopTo(context.Background(), p, m)
		dst := ""
		if tg.Dst != nil {
			dst = tg.Dst.Proto + " " + tg.Dst.Addr.String()
		}
		if code != w.code || dst != w.dst {
			t.Errorf("%s: %d (%s) to %q, want %d to %q", name, code, why, dst, w.code, w.dst)
			return
		}
		if code != 0 {
			return
		}
		if got := m.Values(sip.HdrRoute); !slices.Equal(got, w.routes) {
			t.Errorf("%s: Route %q, want %q", name, got, w.routes)
		}
		if want := w.ruri; want == "" && m.RequestURI != "sip:far@203.0.113.50" || want != "" && m.RequestURI != want {
			t.Errorf("%s: Request-URI %q", name, m.RequestURI)
		}
	}
	cored := func(target string, routes ...string) party { return party{core: true, target: target, routes: routes} }
	carrier := func(target string, routes ...string) party {
		return party{src: netip.MustParseAddr("203.0.113.5"), trusted: true, target: target, routes: routes}
	}
	check("the S-CSCF beside it", cored("", scscf, "<sip:203.0.113.60;lr>"), want{dst: "UDP 198.51.100.140:6060", routes: []string{scscf, "<sip:203.0.113.60;lr>"}})
	check("another core node", cored("", "<sip:198.51.100.137:6060;lr>"), want{dst: "UDP 198.51.100.137:6060", routes: []string{"<sip:198.51.100.137:6060;lr>"}})
	check("the S-CSCF beside it, on loopback", cored("", "<sip:127.0.0.1:6060;lr>"), want{dst: "UDP 127.0.0.1:6060", routes: []string{"<sip:127.0.0.1:6060;lr>"}})
	check("the core's target, this node's S-CSCF", cored("sip:x@198.51.100.140:6060"), want{dst: "UDP 198.51.100.140:6060"})
	check("a route the core gave to loopback", cored("", "<sip:127.0.0.1:5432;lr>"), want{code: 403})
	check("a route the core gave to this node's database", cored("", "<sip:198.51.100.140:5432;transport=tcp;lr>"), want{code: 403})
	check("a route the core gave out of the network", cored("", "<sip:203.0.113.60;lr>"), want{code: 403})
	check("a target the core gave out of the network", cored("sip:x@203.0.113.60"), want{code: 403})
	check("a target the core gave at another host's database", cored("sip:x@198.51.100.20:3306"), want{code: 403})
	check("the carrier's route", carrier("", "<sip:203.0.113.60;lr>"), want{dst: "UDP 203.0.113.60:5060", routes: []string{"<sip:203.0.113.60;lr>"}})
	check("the carrier's target", carrier("sip:x@203.0.113.61:5080"), want{dst: "UDP 203.0.113.61:5080"})
	check("the carrier's target over TCP", carrier("sip:x@203.0.113.61:5080;transport=tcp"), want{dst: "TCP 203.0.113.61:5080"})
	check("the carrier's target at this node's S-CSCF", carrier("sip:x@198.51.100.140:6060"), want{dst: "UDP 198.51.100.140:6060"})
	for _, target := range []string{"sip:x@127.0.0.1:5432", "sip:x@[::1]:5060", "sip:x@198.51.100.140:22", "sip:x@198.51.100.140:6060;transport=tcp",
		"sip:x@0.0.0.0", "sip:x@[::]", "sip:x@224.0.0.1", "sip:x@169.254.1.1", "sip:x@[fe80::1]", "sip:x@198.51.100.255", "sip:x@255.255.255.255",
		"sip:x@[64:ff9b::7f00:1]", "sip:x@[::ffff:127.0.0.1]", "sip:x@[64:ff9b:1::1]", "tel:+441632960000", ""} {
		check("the carrier's target "+target, carrier(target), want{code: 403})
	}
	check("a route of the carrier's to loopback", carrier("sip:x@203.0.113.61", "<sip:127.0.0.1:5432;lr>"), want{code: 403})
	check("a strict router", carrier("", "<sip:203.0.113.60>", "<sip:203.0.113.62;lr>"),
		want{dst: "UDP 203.0.113.60:5060", routes: []string{"<sip:203.0.113.62;lr>", "<sip:far@203.0.113.50>"}, ruri: "sip:203.0.113.60"})

	// A phone: on its registration (which the NAT moved to another
	// port), else on its flow, while that is open.
	a.binds["desk"] = []*Binding{{User: "desk", Contact: "sip:desk@192.0.2.120:5060", Received: "192.0.2.30:5071", Proto: "UDP",
		Listener: "UDP-198.51.100.140:5060", Expires: time.Now().Add(time.Hour)}}
	registered := party{phone: true, user: "desk", bindContact: "sip:desk@192.0.2.120:5060",
		flow: transport.Target{Proto: "UDP", Addr: netip.MustParseAddrPort("192.0.2.30:5070")}, routes: []string{"<sip:192.0.2.31;lr>"}}
	check("a phone on its registration", registered, want{dst: "UDP 192.0.2.30:5071", routes: []string{"<sip:192.0.2.31;lr>"}})
	gone := registered
	gone.bindContact = "sip:desk@192.0.2.121:5060"
	check("a phone no longer registered, on its flow", gone, want{dst: "UDP 192.0.2.30:5070", routes: []string{"<sip:192.0.2.31;lr>"}})
	other := registered
	other.user = "other"
	check("another account's binding of the same Contact is not the phone's", other, want{dst: "UDP 192.0.2.30:5070", routes: []string{"<sip:192.0.2.31;lr>"}})
	check("a phone with neither", party{phone: true, user: "nobody"}, want{code: 480})
}

// The same node with all of its listeners on loopback is a lab, where
// every party runs on this host: loopback stays reachable there.
func TestRelayLabLoopback(t *testing.T) {
	a := relayAccounts(t)
	a.Node.SetListeners([]*transport.Listener{listenerAt("UDP", "127.0.0.1:5060")})
	for _, n := range a.Node.E.Nodes() {
		if n != a.Node {
			n.SetListeners([]*transport.Listener{listenerAt("UDP", "127.0.0.1:6060")})
		}
	}
	if !a.listenersAt(netip.MustParseAddrPort("127.0.0.2:5080"), "UDP").lab {
		t.Fatal("not a lab")
	}
	p := party{src: netip.MustParseAddr("127.0.0.2"), target: "sip:carrier@127.0.0.2:5080"}
	m := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:carrier@127.0.0.2:5080"}
	if tg, code, _, why := a.hopTo(context.Background(), p, m); code != 0 || tg.Dst == nil || tg.Dst.Addr.String() != "127.0.0.2:5080" {
		t.Fatalf("a lab's carrier on loopback: %d (%s)", code, why)
	}
}

// A 2xx replaces what an early answer of the same tag recorded, a later
// provisional response does not; beyond maxDialogTags only a confirmed tag
// is kept, in an early one's place.
func TestRelayAnswers(t *testing.T) {
	ds := newDialogSet("t", "answers@test", "caller", "desk", true, party{core: true})
	if !ds.answered("a", party{target: "sip:early@203.0.113.1"}) || !ds.answered("a", party{target: "sip:final@203.0.113.1", confirmed: true}) ||
		!ds.answered("a", party{target: "sip:late@203.0.113.1"}) {
		t.Fatal("an answer of a known tag was not taken")
	}
	if _, to, _, known := ds.ends("caller", "a"); !known || to.target != "sip:final@203.0.113.1" {
		t.Fatalf("the 2xx's record was replaced: %+v", to)
	}
	for i := 1; i < maxDialogTags; i++ {
		if !ds.answered(string(rune('a'+i)), party{}) {
			t.Fatalf("early tag %d not kept", i)
		}
	}
	if ds.answered("early-beyond", party{}) {
		t.Fatal("an early tag beyond the limit was kept")
	}
	if !ds.answered("confirmed-beyond", party{confirmed: true}) {
		t.Fatal("a confirmed tag beyond the limit was not kept")
	}
	if _, _, _, known := ds.ends("confirmed-beyond", "caller"); !known {
		t.Fatal("the confirmed tag is not a callee")
	}
	if _, _, _, known := ds.ends("a", "caller"); !known {
		t.Fatal("the confirmed tag kept before was dropped")
	}
	// The record's sides: the caller's requests go to the callee they name,
	// the callees' to the caller.
	if from, _, toCallee, known := ds.ends("a", "caller"); !known || toCallee || from.target != "sip:final@203.0.113.1" {
		t.Fatal("a callee's request is not from that callee")
	}
	if _, _, toCallee, known := ds.ends("caller", "nobody"); known || !toCallee {
		t.Fatal("a tag no callee answered with is a callee")
	}
}

// A network side's target refresh moves where its requests go. A phone's
// moves it only to a registration of its own account: one of another
// account, or an address it did not register, changes nothing.
func TestRelayRetarget(t *testing.T) {
	a := relayAccounts(t)
	live := time.Now().Add(time.Hour)
	a.binds["desk"] = []*Binding{
		{User: "desk", Contact: "sip:desk@192.0.2.120:5060", Received: "192.0.2.30:5070", Proto: "UDP", Listener: "UDP-198.51.100.140:5060", Expires: live},
		{User: "desk", Contact: "sip:desk@192.0.2.105:5060", Received: "198.51.100.30:6000", Proto: "UDP", Listener: "UDP-198.51.100.140:5060", Expires: live},
	}
	a.binds["other"] = []*Binding{{User: "other", Contact: "sip:other@192.0.2.106:5060", Received: "198.51.100.31:6000", Proto: "UDP",
		Listener: "UDP-198.51.100.140:5060", Expires: live}}
	ds := newDialogSet("o", "refresh@test", "phone", "desk", true, party{phone: true, user: "desk", bindContact: "sip:desk@192.0.2.120:5060",
		target: "sip:desk@192.0.2.120:5060"})
	ds.answered("far", party{core: true, target: "sip:far@198.51.100.137"})
	_, far, _, _ := ds.ends("phone", "far")
	a.refreshed(ds, false, "far", far, "sip:far@198.51.100.138")
	a.refreshed(ds, false, "unknown", far, "sip:x@203.0.113.1")
	if _, to, _, _ := ds.ends("phone", "far"); to.target != "sip:far@198.51.100.138" {
		t.Fatalf("the network's refresh: %q", to.target)
	}
	phoneAt := func() string {
		t.Helper()
		m := &sip.Message{Method: sip.MethodInfo, RequestURI: "sip:desk@192.0.2.120:5060"}
		tg, code, _, why := a.hopTo(context.Background(), ds.callerSide(), m)
		if code != 0 {
			t.Fatalf("to the phone: %d (%s)", code, why)
		}
		return tg.Dst.Addr.String()
	}
	for _, contact := range []string{"sip:other@192.0.2.106:5060", "sip:desk@203.0.113.9", "sip:desk@192.0.2.105:5061", ""} {
		a.refreshed(ds, true, "", ds.callerSide(), contact)
		if got := phoneAt(); got != "192.0.2.30:5070" {
			t.Fatalf("the phone moved to %s on a refresh to %q", got, contact)
		}
	}
	a.refreshed(ds, true, "", ds.callerSide(), "sip:desk@192.0.2.105:5060")
	if got := phoneAt(); got != "198.51.100.30:6000" {
		t.Fatalf("the phone's refresh to its other registration: at %s", got)
	}
	if p := ds.callerSide(); p.target != "sip:desk@192.0.2.120:5060" {
		t.Fatalf("a phone's target moved to %q", p.target)
	}
}

// A NOTIFY with a tag no answer showed sets up a subscription's dialog
// (RFC 6665 §4.1.2.4) only from the notifier the subscription has: the
// core when a phone subscribed, a phone of the account when the network
// did. Nothing else sets one up: a call's dialog, a request other than
// NOTIFY, a NOTIFY towards a tag no callee has.
func TestRelayNotifierFirst(t *testing.T) {
	a := relayAccounts(t)
	a.binds["desk"] = []*Binding{{User: "desk", Contact: "sip:desk@192.0.2.120:5060", Received: "192.0.2.30:5070", Proto: "UDP",
		Expires: time.Now().Add(time.Hour)}}
	notify := func(src, fromTag, toTag string) *proxy.Request {
		m := sentFrom(src)
		m.Method = sip.MethodNotify
		m.Headers = []sip.Header{{Name: sip.HdrFrom, Value: "<sip:x@test>;tag=" + fromTag}, {Name: sip.HdrTo, Value: "<sip:y@test>;tag=" + toTag},
			{Name: sip.HdrCallID, Value: "sub@test"}, {Name: sip.HdrContact, Value: "<sip:notifier@198.51.100.140:7060>"}}
		return &proxy.Request{In: m, Out: m.Clone()}
	}
	phoneSub := func() *dialogSet {
		return newDialogSet("o", "sub@test", "phone", "desk", false, party{phone: true, user: "desk", addr: netip.MustParseAddr("192.0.2.30")})
	}
	netSub := func() *dialogSet { return newDialogSet("t", "sub@test", "net", "desk", false, party{core: true}) }
	for _, tc := range []struct {
		name string
		ds   *dialogSet
		r    *proxy.Request
		ok   bool
	}{
		{"the core notifies a phone", phoneSub(), notify("memory", "tas", "phone"), true},
		{"the core notifies a phone, over the network", phoneSub(), notify("198.51.100.137:5060", "tas", "phone"), true},
		{"the internet notifies a phone", phoneSub(), notify("203.0.113.99:5060", "tas", "phone"), false},
		{"the account's phone notifies the network", netSub(), notify("192.0.2.30:5070", "desk", "net"), true},
		{"another address notifies the network", netSub(), notify("203.0.113.99:5060", "desk", "net"), false},
		{"the core notifies the network", netSub(), notify("memory", "desk", "net"), false},
	} {
		_, _, toCallee, known := tc.ds.ends(tc.r.In.FromTag(), tc.r.In.ToTag())
		if known {
			t.Fatalf("%s: known before the NOTIFY", tc.name)
		}
		p, why := a.notifier(tc.r, tc.ds, toCallee)
		if (why == "") != tc.ok {
			t.Errorf("%s: %q, want ok %v", tc.name, why, tc.ok)
			continue
		}
		if _, _, _, known := tc.ds.ends(tc.r.In.FromTag(), tc.r.In.ToTag()); known != tc.ok {
			t.Errorf("%s: recorded %v", tc.name, known)
		}
		if tc.ok && !a.sentBy(p, tc.r.In) {
			t.Errorf("%s: the notifier recorded did not send its NOTIFY", tc.name)
		}
	}
	call := newDialogSet("o", "sub@test", "phone", "desk", true, party{phone: true})
	if _, why := a.notifier(notify("memory", "tas", "phone"), call, false); why == "" {
		t.Error("a NOTIFY set up a call's dialog")
	}
	bye := notify("memory", "tas", "phone")
	bye.In.Method = sip.MethodBye
	if _, why := a.notifier(bye, phoneSub(), false); why == "" {
		t.Error("a BYE set up a subscription's dialog")
	}
	if _, why := a.notifier(notify("memory", "phone", "tas"), phoneSub(), true); why == "" {
		t.Error("a NOTIFY towards an unknown callee set up a dialog")
	}
}

// Subscriptions are kept for as long as they last, one account's up to its
// limit (the oldest goes), and forgotten once expired.
func TestRelaySubscriptions(t *testing.T) {
	var s subscriptions
	now := time.Now()
	sub := func(user, tag string, lasts time.Duration) *dialogSet {
		ds := newDialogSet("o", "subs@test", tag, user, false, party{phone: true})
		ds.setExpiry(now.Add(lasts))
		return ds
	}
	first := sub("desk", "first", time.Minute)
	if !s.add(first, now) || s.get(subKey("o", "subs@test", "first"), now) != first || !s.has(first) {
		t.Fatal("a subscription was not kept")
	}
	if s.get(subKey("t", "subs@test", "first"), now) != nil || s.get(subKey("o", "other@test", "first"), now) != nil {
		t.Fatal("a subscription was found by another leg or Call-ID")
	}
	for i := 1; i < maxAccountSubscriptions; i++ {
		if !s.add(sub("desk", "tag-"+string(rune('A'+i%26))+string(rune('a'+i/26)), time.Hour), now) {
			t.Fatal("an account's subscription was refused under its limit")
		}
	}
	if !s.add(sub("desk", "one-more", time.Hour), now) || s.has(first) || s.len() != maxAccountSubscriptions {
		t.Fatalf("an account over its limit kept %d, its oldest kept %v", s.len(), s.has(first))
	}
	other := sub("other", "x", time.Second)
	s.add(other, now)
	if s.get(subKey("o", "subs@test", "x"), now.Add(2*time.Second)) != nil || s.has(other) {
		t.Fatal("an expired subscription was kept")
	}
	s.sweep(now.Add(2 * time.Hour))
	if s.len() != 0 {
		t.Fatalf("%d subscriptions left after all expired", s.len())
	}
	// How long they last.
	for _, tc := range []struct {
		state string
		want  time.Duration
	}{
		{"active;expires=600", 600*time.Second + subGrace},
		{"pending; expires=30", 30*time.Second + subGrace},
		{"terminated;reason=timeout", subGrace},
		{"active;expires=999999", subMax + subGrace},
	} {
		ds := sub("desk", "n", time.Hour)
		m := &sip.Message{Method: sip.MethodNotify, Headers: []sip.Header{{Name: sip.HdrSubscriptionState, Value: tc.state}}}
		ds.notified(m)
		if left := time.Until(ds.expiry()); left > tc.want || left < tc.want-time.Minute {
			t.Errorf("%s: kept %v, want %v", tc.state, left, tc.want)
		}
	}
	req := &sip.Message{Method: sip.MethodSubscribe, Headers: []sip.Header{{Name: sip.HdrExpires, Value: "3600"}}}
	if got := subExpires(req, &sip.Message{StatusCode: 200, Headers: []sip.Header{{Name: sip.HdrExpires, Value: "600"}}}); got != 600 {
		t.Errorf("the 2xx's Expires: %d", got)
	}
	if got := subExpires(req, &sip.Message{StatusCode: 200}); got != 3600 {
		t.Errorf("the request's Expires: %d", got)
	}
	if subLifetime(-1) != subDefault || subLifetime(0) != 0 {
		t.Error("lifetimes")
	}
}
