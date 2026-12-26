package pcscf

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// PCSCF-R1: the window for dialogs begun before route signing opens at
// the first start with it only (no key file yet), for the registrations
// an earlier version saved, until the latest of their expiries and at
// most scscf.registration.max after the start. Later starts have none.
func TestLegacyWindowFirstStartOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pcscf-ues.json")
	expires := time.Now().Add(50 * time.Minute).UTC().Truncate(time.Second)
	earlier := time.Now().Add(-10 * time.Minute).UTC()
	// As the earlier version saved it: no reg_dialog.
	saved := []map[string]any{
		{"contact": "sip:001010000000001@192.0.2.10:5070", "source": "192.0.2.10:5070", "proto": "UDP",
			"impi": "001010000000001@ims.test", "impus": []string{"sip:001010000000001@ims.test"},
			"service_route": []string{"<sip:orig@s.test:6060;lr>"}, "expires": expires, "registered": earlier,
			"refreshed": earlier, "user_agent": "", "reg_subscription": true},
		{"contact": "sip:device@192.0.2.11:5070", "source": "192.0.2.11:5070", "proto": "UDP",
			"impi": "", "impus": []string{"sip:device@ims.test"}, "service_route": []string{"<sip:orig@s.test:6060;lr>"},
			"expires": expires.Add(-time.Minute), "registered": earlier, "refreshed": earlier, "user_agent": "", "reg_subscription": false},
	}
	b, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(path string, max int) *PCSCF {
		t.Helper()
		cfg := config.Default()
		cfg.SCSCF.Registration.Max = max
		p := &PCSCF{Env: core.NewEnv(cfg, slog.Default(), nil, events.NewBus(8), nil), ues: newTable()}
		p.restore(path)
		return p
	}
	key := filepath.Join(dir, routeKeyFile)

	first := start(path, 3600)
	w := first.legacy.Load()
	if w == nil {
		t.Fatal("no window at the first start with route signing")
	}
	if !w.until.Equal(expires) || !w.impis["001010000000001@ims.test"] || !w.contacts[contactKey("sip:device@192.0.2.11:5070")] ||
		w.contacts[contactKey("sip:001010000000001@192.0.2.10:5070")] {
		t.Fatalf("window until %v (want %v), identities %v, contacts %v", w.until, expires, w.impis, w.contacts)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("route key not saved: %v", err)
	}
	if again := start(path, 3600); again.legacy.Load() != nil {
		t.Fatal("a later start (the key is there) opened the window again")
	}

	// Capped at scscf.registration.max after the start.
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	capped := start(path, 600)
	if w := capped.legacy.Load(); w == nil || w.until.Before(before.Add(600*time.Second)) || w.until.After(time.Now().Add(600*time.Second)) {
		t.Fatalf("window not capped at scscf.registration.max: %+v", w)
	}

	// A key file there but unreadable is not a first start.
	if err := os.WriteFile(key, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if garbled := start(path, 3600); garbled.legacy.Load() != nil {
		t.Fatal("an unreadable key file opened the window")
	}

	// A new installation: nothing restored, no window.
	if fresh := start(filepath.Join(t.TempDir(), "pcscf-ues.json"), 3600); fresh.legacy.Load() != nil {
		t.Fatal("a window with no registrations restored")
	}
}

// PCSCF-R1: in the window, a handset's SUBSCRIBE, NOTIFY or BYE in a
// dialog begun before route signing passes through the security
// association or flow of a registration restored at the start; nothing
// else does, and nothing after the window.
func TestLegacyRoute(t *testing.T) {
	p := routeTestPCSCF(t)
	// The requests go to the S-CSCF's Contact, as a reg event refresh does.
	cfg := config.Default()
	cfg.SCSCF.Name = "sip:scscf.test:6060"
	p.Env = core.NewEnv(cfg, slog.Default(), nil, events.NewBus(8), nil)
	local := netip.MustParseAddr("192.0.2.1")
	ue := netip.MustParseAddr("198.51.100.7")
	sa := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4100, PortUS: 4101, PortPC: 5100, PortPS: 5101}
	expires := time.Now().Add(30 * time.Minute)
	alice := &UE{IMPI: "alice@ims.test", ContactKey: "alice@198.51.100.7:4101", Src: netip.AddrPortFrom(ue, 4100), SA: sa, Expires: expires}
	bob := &UE{IMPI: "bob@ims.test", ContactKey: "bob@198.51.100.8:5070", Src: netip.MustParseAddrPort("198.51.100.8:5070"), Expires: expires}
	carol := &UE{IMPI: "carol@ims.test", ContactKey: "carol@198.51.100.9:5070", Src: netip.MustParseAddrPort("198.51.100.9:5070"), Expires: expires}
	for _, u := range []*UE{alice, bob, carol} {
		p.ues.byIP[u.Src.Addr()] = append(p.ues.byIP[u.Src.Addr()], u)
		p.ues.byContact[u.ContactKey] = u
	}
	// Alice and Bob were restored at the start; Carol registered since.
	p.openLegacyWindow([]UE{*alice, *bob}, time.Now(), time.Hour)
	if p.legacy.Load() == nil {
		t.Fatal("no window")
	}
	routes := func(vs ...string) []sip.Addr {
		var out []sip.Addr
		for _, v := range vs {
			a, err := sip.ParseAddr(v)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, a)
		}
		return out
	}
	unsigned := routes("<sip:192.0.2.1:5101;lr;ue;orig>", "<sip:p.test:5060;lr;orig>")
	msg := func(method string, src netip.AddrPort, dport uint16) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: "sip:scscf.test:6060",
			Recv: &sip.RecvInfo{Proto: "UDP", Src: src, Local: netip.AddrPortFrom(local, dport)}}
		m.Add(sip.HdrCallID, "before-the-upgrade")
		return m
	}
	viaSA := netip.AddrPortFrom(ue, 4100)
	for _, tc := range []struct {
		what   string
		m      *sip.Message
		popped []sip.Addr
		want   bool
	}{
		{"SUBSCRIBE through the association", msg(sip.MethodSubscribe, viaSA, 5101), unsigned, true},
		{"NOTIFY through the association's other direction", msg(sip.MethodNotify, netip.AddrPortFrom(ue, 4101), 5100), unsigned, true},
		{"BYE through the association", msg(sip.MethodBye, viaSA, 5101), unsigned, true},
		{"INVITE", msg(sip.MethodInvite, viaSA, 5101), unsigned, false},
		{"INFO", msg(sip.MethodInfo, viaSA, 5101), unsigned, false},
		{"MESSAGE", msg(sip.MethodMessage, viaSA, 5101), unsigned, false},
		{"UPDATE", msg(sip.MethodUpdate, viaSA, 5101), unsigned, false},
		{"REFER", msg(sip.MethodRefer, viaSA, 5101), unsigned, false},
		{"ACK", msg(sip.MethodAck, viaSA, 5101), unsigned, false},
		{"another port of the handset", msg(sip.MethodSubscribe, netip.AddrPortFrom(ue, 5060), 5060), unsigned, false},
		{"a handset with IPsec from its address and port, outside the association", msg(sip.MethodBye, viaSA, 5060), unsigned, false},
		{"a handset without IPsec from its flow", msg(sip.MethodSubscribe, bob.Src, 5060), unsigned, true},
		{"a handset without IPsec from another port", msg(sip.MethodBye, netip.MustParseAddrPort("198.51.100.8:5071"), 5060), unsigned, false},
		{"a handset registered since the start", msg(sip.MethodSubscribe, carol.Src, 5060), unsigned, false},
		{"another host", msg(sip.MethodSubscribe, netip.MustParseAddrPort("203.0.113.66:4100"), 5101), unsigned, false},
		{"a signed entry", msg(sip.MethodSubscribe, viaSA, 5101), routes("<sip:192.0.2.1:5101;lr;ue;orig;rs=00112233445566778899aabbccddeeff>", "<sip:p.test:5060;lr;orig>"), false},
		{"a signed entry further on", msg(sip.MethodBye, viaSA, 5101), routes("<sip:192.0.2.1:5101;lr;ue;orig>", "<sip:p.test:5060;lr;orig;rs=00112233445566778899aabbccddeeff>"), false},
		{"no handset entry", msg(sip.MethodBye, viaSA, 5101), routes("<sip:p.test:5060;lr;orig>"), false},
		{"no route of ours", msg(sip.MethodBye, viaSA, 5101), nil, false},
	} {
		if got, offCore := p.legacyRoute(tc.m, tc.popped, tc.m); got != tc.want || offCore {
			t.Errorf("%s: %v (off the core %v), want %v", tc.what, got, offCore, tc.want)
		}
	}
	loop := msg(sip.MethodBye, viaSA, 5101)
	loop.Recv.Loopback = true
	if got, _ := p.legacyRoute(loop, unsigned, loop); got {
		t.Error("a request handed over in this process")
	}

	// Alice registers again with new associations and a new contact: the
	// subscriber was restored, so her new association serves too.
	next := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4200, PortUS: 4201, PortPC: 5100, PortPS: 5101}
	again := &UE{IMPI: "alice@ims.test", ContactKey: "alice@198.51.100.7:4201", Src: netip.AddrPortFrom(ue, 4200), SA: next}
	p.ues.byIP[ue] = append(p.ues.byIP[ue], again)
	if refresh := msg(sip.MethodSubscribe, netip.AddrPortFrom(ue, 4200), 5101); !letThrough(p.legacyRoute(refresh, unsigned, refresh)) {
		t.Error("the restored subscriber's new association refused")
	}

	// After the window, nothing.
	w := p.legacy.Load()
	ended := *w
	ended.until = time.Now().Add(-time.Second)
	p.legacy.Store(&ended)
	if late := msg(sip.MethodBye, viaSA, 5101); letThrough(p.legacyRoute(late, unsigned, late)) {
		t.Error("let through after the window")
	}
	if p.legacy.Load() != nil {
		t.Error("the window not closed once over")
	}
}

// letThrough is legacyRoute's verdict without the reason.
func letThrough(pass, _ bool) bool { return pass }

// otherFunction stands for another function of this node (an S-CSCF).
type otherFunction struct{}

func (otherFunction) Name() string             { return "scscf" }
func (otherFunction) OnRequest(*proxy.Request) {}
func (otherFunction) OnAck(*proxy.Ack)         {}

// EDGE-V2, R4-P1, R5-STRICT: what the window lets through goes on only to
// a node of the core, where every dialog begun before route signing
// continues: an address the engine counts as core, or a host this node
// knows for one (its own listeners, bound or advertised; the S-CSCF's name
// and aliases; the registration's Service-Route; the E-CSCF; the cluster's
// pools and peers). Names are compared, never looked up. That node follows
// the rest of the route as written, so every entry behind the next hop
// must be a node of the core too, or the carrier of a configured trunk
// (whose own Record-Route entries end the route set of a call through it).
// Every entry of the core must carry lr, as the core's own Record-Route
// entries do: a strict router's would have the Request-URI moved into the
// route and followed. A request the window covers that goes anywhere else
// is refused, and told apart from one the window does not cover.
func TestLegacyRouteCoreHop(t *testing.T) {
	p := routeTestPCSCF(t)
	cfg := config.Default()
	cfg.SCSCF.Name = "sip:scscf.test:6060"
	cfg.SCSCF.Aliases = []string{"scscf-alias.test", "[2001:db8:1::60]:6060"}
	cfg.PCSCF.Emergency = config.Emergency{Enabled: true, ECSCF: "sip:ecscf.test:5060;lr"}
	cfg.Cluster.Enabled = true
	cfg.Cluster.Pools.SCSCF = "scscf-pool.test"
	cfg.Cluster.Peers = []string{"peer.test:7946"}
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "carrier", Enabled: true, Address: "carrier.example.net", InboundIPs: []string{"198.51.100.64/28", "203.0.113.80:5080"}},
		{ID: "relay", Enabled: true, Address: "sip:203.0.113.90:5060;transport=udp"},
		{ID: "secure", Address: "[2001:db8:5::1]:5061", Transport: "tls"},
	}
	p.Env = core.NewEnv(cfg, slog.Default(), nil, events.NewBus(8), nil)
	p.Node.E.SetCore([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8::/120")})
	s := p.Node.E.NewNode(otherFunction{}, proxy.NodeConfig{})
	s.SetListeners([]*transport.Listener{
		{Cfg: transport.ListenerConfig{Proto: "UDP", Addr: netip.MustParseAddrPort("192.0.2.100:6060"), Advertise: "203.0.113.50"}},
		{Cfg: transport.ListenerConfig{Proto: "UDP", Addr: netip.MustParseAddrPort("192.0.2.101:5062"), Advertise: "edge.test"}},
		{Cfg: transport.ListenerConfig{Proto: "UDP", Addr: netip.MustParseAddrPort("0.0.0.0:5070")}},
	})
	local := netip.MustParseAddr("192.0.2.1")
	ue := netip.MustParseAddr("198.51.100.7")
	sa := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4100, PortUS: 4101, PortPC: 5100, PortPS: 5101}
	alice := &UE{IMPI: "alice@ims.test", ContactKey: "alice@198.51.100.7:4101", Src: netip.AddrPortFrom(ue, 4100), SA: sa,
		Expires: time.Now().Add(30 * time.Minute), ServiceRoute: []string{"<sip:orig@scscf-home.test:6060;lr>"}}
	p.ues.byIP[ue] = []*UE{alice}
	p.ues.byContact[alice.ContactKey] = alice
	p.openLegacyWindow([]UE{*alice}, time.Now(), time.Hour)
	unsigned, err := sip.ParseAddr("<sip:192.0.2.1:5101;lr;ue;orig>")
	if err != nil {
		t.Fatal(err)
	}
	// in is the request as it came, through the unsigned entry (a core
	// address); out as it is to leave, with what is left of its route.
	check := func(what string, src netip.AddrPort, ruri string, routes []string, wantPass, wantOffCore bool) {
		t.Helper()
		in := &sip.Message{Method: sip.MethodBye, RequestURI: ruri,
			Recv: &sip.RecvInfo{Proto: "UDP", Src: src, Local: netip.AddrPortFrom(local, 5101)}}
		out := &sip.Message{Method: sip.MethodBye, RequestURI: ruri}
		in.Add(sip.HdrRoute, "<"+unsigned.URI.String()+">")
		for _, m := range []*sip.Message{in, out} {
			m.Add(sip.HdrCallID, "before-the-upgrade")
			for _, r := range routes {
				m.Add(sip.HdrRoute, r)
			}
		}
		if pass, offCore := p.legacyRoute(in, []sip.Addr{unsigned}, out); pass != wantPass || offCore != wantOffCore {
			t.Errorf("%s: let through %v, off the core %v; want %v, %v", what, pass, offCore, wantPass, wantOffCore)
		}
	}
	viaSA := netip.AddrPortFrom(ue, 4100)
	scscf := "sip:scscf.test:6060"            // the S-CSCF's Contact in a reg event subscription
	far := "sip:+15550100@198.51.100.20:5070" // the far end's Contact in a call
	// A host outside the core in the Request-URI, written as a loose
	// router's entry, for a strict router ahead to move into the route.
	away := "sip:203.0.113.66;lr"
	for _, tc := range []struct {
		what   string
		ruri   string
		routes []string
		pass   bool
	}{
		{"a reg event refresh to the S-CSCF's Contact", scscf, nil, true},
		{"the S-CSCF's Record-Route entry at a core address", far, []string{"<sip:192.0.2.5:6060;lr;orig>"}, true},
		{"a call's route set through the core", far, []string{"<sip:192.0.2.5:6060;lr;orig>", "<sip:scscf-pool.test:6060;lr;term>",
			"<sip:192.0.2.1:5060;lr;term>", "<sip:192.0.2.1:5103;lr;ue;term>"}, true},
		{"core entries in one Route field", far, []string{"<sip:192.0.2.5:6060;lr;orig>, <sip:scscf.test:6060;lr;term>"}, true},
		{"a carrier's entry (its trunk's host) behind the S-CSCF's trunk entries", far, []string{"<sip:192.0.2.5:6060;lr;trunk=carrier>",
			"<sip:192.0.2.101:5062;lr;trunk=carrier>", "<sip:carrier.example.net;lr>"}, true},
		{"a carrier's entry in its trunk's inbound prefix", far, []string{"<sip:192.0.2.5:6060;lr;ingress=carrier>", "<sip:198.51.100.70:5060;lr>"}, true},
		{"a carrier's entry at its trunk's inbound address and port", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:203.0.113.80:5080;lr>"}, true},
		{"a carrier's entry at its trunk's address, an IP, on another port", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:203.0.113.90:5070;lr>"}, true},
		{"a carrier's name in capitals", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:CARRIER.example.net:5060;lr>"}, true},
		{"a carrier's IPv6 address spelt otherwise, of a trunk not enabled", far, []string{"<sip:192.0.2.5:6060;lr>",
			"<sip:[2001:DB8:5:0::1]:5061;transport=tls;lr>"}, true},
		{"a carrier's IPv4-mapped address", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:[::ffff:198.51.100.70];lr>"}, true},
		{"a carrier's entry in the S-CSCF's Route field", far, []string{"<sip:192.0.2.5:6060;lr>, <sip:carrier.example.net;lr>"}, true},
		{"an IPv6 core address", far, []string{"<sip:[2001:db8::5]:6060;lr>"}, true},
		{"an IPv4-mapped core address", far, []string{"<sip:[::ffff:192.0.2.5]:6060;lr>"}, true},
		{"lr with a value", far, []string{"<sip:192.0.2.5:6060;lr=on;orig>"}, true},
		{"lr in capitals", far, []string{"<sip:192.0.2.5:6060;LR;orig>", "<sip:scscf.test:6060;Lr;term>"}, true},
		{"a carrier as a strict router behind the S-CSCF's trunk entries", far, []string{"<sip:192.0.2.5:6060;lr;trunk=carrier>",
			"<sip:192.0.2.101:5062;lr;trunk=carrier>", "<sip:carrier.example.net>"}, true},
		{"the S-CSCF's pool", far, []string{"<sip:scscf-pool.test:6060;lr;orig>"}, true},
		{"an S-CSCF alias in capitals", far, []string{"<sip:SCSCF-ALIAS.test;lr>"}, true},
		{"an S-CSCF alias that is an address, spelt otherwise", far, []string{"<sip:[2001:DB8:1:0::60]:6060;lr>"}, true},
		{"the registration's Service-Route", far, []string{"<sip:scscf-home.test:6060;lr;orig>"}, true},
		{"the E-CSCF", far, []string{"<sip:ecscf.test:5060;lr>"}, true},
		{"a cluster peer", far, []string{"<sip:peer.test:5060;lr>"}, true},
		{"an address this node advertises", far, []string{"<sip:203.0.113.50:6060;lr>"}, true},
		{"a name this node advertises", far, []string{"<sip:edge.test:5062;lr>"}, true},
		{"an address this node is bound to", far, []string{"<sip:192.0.2.100:6060;lr>"}, true},
		{"sips to the S-CSCF", far, []string{"<sips:scscf.test:6061;lr>"}, true},

		{"no Route and a Request-URI elsewhere", "sip:203.0.113.66:5060", nil, false},
		{"a Route elsewhere", scscf, []string{"<sip:203.0.113.66:5060;lr>"}, false},
		{"a Route elsewhere ahead of the S-CSCF", scscf, []string{"<sip:203.0.113.66;lr>", "<sip:192.0.2.5:6060;lr>"}, false},
		{"a name this node does not know", scscf, []string{"<sip:elsewhere.example.com;lr>"}, false},
		{"a known name inside another", scscf, []string{"<sip:scscf.test.example.com;lr>"}, false},
		{"maddr naming the core", scscf, []string{"<sip:203.0.113.66;maddr=192.0.2.5;lr>"}, false},
		{"an unspecified address this node is bound to", scscf, []string{"<sip:0.0.0.0:5070;lr>"}, false},
		{"an empty host", scscf, []string{"<sip:[]:5060;lr>"}, false},
		{"a Request-URI that is no SIP URI", "tel:+15550100", nil, false},
		{"a Route that does not parse", scscf, []string{"<sip:192.0.2.5"}, false},

		// The core node at the next hop would send it on to the rest.
		{"a host outside the core behind the S-CSCF's Record-Route entry", far, []string{"<sip:192.0.2.5:6060;lr;orig>", "<sip:203.0.113.66;lr>"}, false},
		{"a host outside the core behind the S-CSCF's trunk listener entry", far, []string{"<sip:192.0.2.101:5062;lr;trunk=carrier>", "<sip:203.0.113.66;lr>"}, false},
		{"a host outside the core behind the S-CSCF's Contact", scscf, []string{"<sip:scscf.test:6060;lr>", "<sip:203.0.113.66:5060;lr>"}, false},
		{"a host outside the core in the S-CSCF's Route field", far, []string{"<sip:192.0.2.5:6060;lr>, <sip:203.0.113.66;lr>"}, false},
		{"a host outside the core between core entries", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:203.0.113.66;lr>", "<sip:192.0.2.6:6060;lr>"}, false},
		{"a host outside the core behind a carrier", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:carrier.example.net;lr>", "<sip:203.0.113.66;lr>"}, false},
		{"a strict router outside the core behind the S-CSCF", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:203.0.113.66>"}, false},
		{"a name this node does not know behind the S-CSCF", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:elsewhere.example.com;lr>"}, false},
		{"a carrier's name inside another behind the S-CSCF", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:carrier.example.net.example.org;lr>"}, false},
		{"a carrier's inbound address on another port", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:203.0.113.80;lr>"}, false},
		{"a carrier as the next hop", far, []string{"<sip:carrier.example.net;lr>"}, false},
		{"a carrier as the next hop, ahead of the S-CSCF", far, []string{"<sip:198.51.100.70;lr>", "<sip:192.0.2.5:6060;lr>"}, false},
		{"no Route and a carrier's Request-URI", "sip:+15550100@carrier.example.net", nil, false},
		{"a later Route that does not parse", far, []string{"<sip:192.0.2.5:6060;lr>", "<sip:203.0.113.66"}, false},
		{"a later Route that is no SIP URI", far, []string{"<sip:192.0.2.5:6060;lr>", "<tel:+15550100>"}, false},
		// A node of the core as a strict router (no lr): the hop before it
		// would put its entry in the Request-URI and the Request-URI at the
		// end of the route (RFC 3261 §16.6 step 6). Unless the node takes
		// that Request-URI for its own Record-Route entry (§16.4), which it
		// does not with a user part or another spelling of its address, it
		// would follow the route to the host the handset wrote.
		{"a core address as a strict router", far, []string{"<sip:192.0.2.5:6060>"}, false},
		{"a strict router at a core address with a user part", away, []string{"<sip:x@192.0.2.5:6060>"}, false},
		{"a strict router at an IPv4-mapped core address", away, []string{"<sip:[::ffff:192.0.2.5]:6060>"}, false},
		{"a strict router in the core ahead of the S-CSCF's trunk listener entry", away, []string{"<sip:x@192.0.2.5:6060>",
			"<sip:192.0.2.101:5062;lr;trunk=carrier>"}, false},
		{"a strict router in the core behind the S-CSCF", away, []string{"<sip:192.0.2.5:6060;lr>", "<sip:x@[::ffff:192.0.2.5]:6060>"}, false},
		{"the S-CSCF's name as a strict router", away, []string{"<sip:scscf.test:6060>"}, false},
		{"a strict router in the core behind a carrier", away, []string{"<sip:192.0.2.5:6060;lr>", "<sip:carrier.example.net;lr>",
			"<sip:x@192.0.2.6:6060>"}, false},
		{"a strict router in the core in the S-CSCF's Route field", away, []string{"<sip:192.0.2.5:6060;lr>, <sip:x@192.0.2.5:6060>"}, false},
		// An empty first value makes the Request-URI the next hop, and the
		// node there could take the rest for a strict router's route.
		{"an empty Route value ahead of a host outside the core", scscf, []string{", <sip:203.0.113.66;lr>"}, false},
		{"an empty Route field ahead of a host outside the core", scscf, []string{"", "<sip:203.0.113.66;lr>"}, false},
	} {
		check(tc.what, viaSA, tc.ruri, tc.routes, tc.pass, !tc.pass)
	}
	// A request from a host the window does not cover is refused as any
	// unknown dialog is, wherever it goes.
	check("a host the window does not cover", netip.MustParseAddrPort("203.0.113.9:4100"), "sip:203.0.113.66:5060", nil, false, false)

	// The cluster's pools and peers count only with the cluster on, and
	// the E-CSCF only with emergency calls routed to it.
	off := config.Default()
	off.SCSCF.Name = cfg.SCSCF.Name
	off.PCSCF.Emergency.ECSCF = cfg.PCSCF.Emergency.ECSCF
	off.Cluster.Pools, off.Cluster.Peers = cfg.Cluster.Pools, cfg.Cluster.Peers
	p.SetConfig(off)
	for _, hop := range []string{"<sip:scscf-pool.test:6060;lr>", "<sip:peer.test:5060;lr>", "<sip:ecscf.test:5060;lr>"} {
		check(hop+" when not in use", viaSA, far, []string{hop}, false, true)
	}
	check("the S-CSCF's Contact still", viaSA, scscf, nil, true, false)
}
