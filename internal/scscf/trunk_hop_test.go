package scscf

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// trunkHopHosts are the hosts table of the trunk hop tests: the protocol
// of the first two entries is not the one their trunks name.
var trunkHopHosts = []proxy.HostEntry{
	{Host: "gw-tls.example", Addresses: []string{"tcp:192.0.2.5:5061"}},
	{Host: "gw-tcp.example", Addresses: []string{"udp:192.0.2.6:5060"}},
	{Host: "gw-udp.example", Addresses: []string{"192.0.2.7"}},
	{Host: "vm.example", Addresses: []string{"192.0.2.77"}},
}

// hopTargets is where forwarding sends a request with this Request-URI as
// a target says (proxy.Node.NextHops: resolved, then held to the egress
// guard), written "PROTO address", or the error it gives.
func hopTargets(s *SCSCF, tg proxy.Target, ruri string) []string {
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: ruri, Headers: []sip.Header{{Name: sip.HdrCallID, Value: "trunk-hop"}}}
	dsts, err := s.Node.NextHops(context.Background(), m, tg)
	if err != nil {
		return []string{"error: " + err.Error()}
	}
	return targetNames(dsts)
}

func targetNames(ts []transport.Target) []string {
	var out []string
	for _, d := range ts {
		out = append(out, d.Proto+" "+d.Addr.String())
	}
	return out
}

// A call to a trunk goes to the trunk's own address (toTrunk's target:
// trunkCall), where routing resolves that address (trunkDest), and where
// the call's Request-URI led before round 8: the next hop is the
// Request-URI's host part with the trunk's transport parameter, so that a
// TCP or TLS trunk named without a port is not looked up by NAPTR (RFC
// 3263 §4.1) and keeps its transport whatever protocol a hosts entry for
// its name gives, and a UDP trunk named without a port is looked up by
// NAPTR first, as its Request-URI always was (R9-TRUNK-NEXTHOP).
func TestTrunkHop(t *testing.T) {
	s := newHopSCSCF(t)
	s.Node.E.Res.SetHosts(trunkHopHosts)
	for _, tc := range []struct {
		trunk     config.Trunk
		want      string // where the request goes
		transport string // the next hop's transport parameter
		naptr     bool   // whether the next hop is looked up by NAPTR first
	}{
		{config.Trunk{ID: "tls", Address: "gw-tls.example", Transport: "tls"}, "TLS 192.0.2.5:5061", "tls", false},
		{config.Trunk{ID: "tls-port", Address: "sip:gw-tls.example:5061", Transport: "tls"}, "TLS 192.0.2.5:5061", "tls", false},
		{config.Trunk{ID: "tcp", Address: "gw-tcp.example", Transport: "tcp"}, "TCP 192.0.2.6:5060", "tcp", false},
		{config.Trunk{ID: "udp", Address: "gw-udp.example", Transport: "udp"}, "UDP 192.0.2.7:5060", "", true},
		{config.Trunk{ID: "sips", Address: "sips:gw-tls.example", Transport: "tls"}, "TLS 192.0.2.5:5061", "tls", false},
		{config.Trunk{ID: "ip", Address: "198.51.100.77:5061", Transport: "tls"}, "TLS 198.51.100.77:5061", "tls", false},
	} {
		const number = "+442079460000"
		ruri := trunkURI(tc.trunk, number) // as toTrunk writes it
		hop := s.trunkCall(&tc.trunk, ruri)
		u, err := sip.ParseURI(hop.NextHop)
		if err != nil {
			t.Errorf("%s: next hop %q: %v", tc.trunk.ID, hop.NextHop, err)
			continue
		}
		// The URI routing resolves the trunk's address with, the same; it
		// is looked up by NAPTR first when it names neither port nor
		// transport (RFC 3263 §4.1), and the default protocol is the one
		// routing uses.
		dest, proto, _ := trunkDest(tc.trunk)
		naptr := u.Port == 0 && u.Transport() == ""
		if u.String() != dest.String() || hop.Proto != proto || u.Transport() != tc.transport || naptr != tc.naptr {
			t.Errorf("%s: next hop %s over %s (NAPTR first: %v), want %s over %s, transport %q (NAPTR first: %v)",
				tc.trunk.ID, hop.NextHop, hop.Proto, naptr, dest.String(), proto, tc.transport, tc.naptr)
		}
		if hop.URI != ruri || !hop.RecordRoute || hop.RRParams != ";trunk="+tc.trunk.ID || !hop.Vetted || !hop.ExternalDown || hop.Listener != nil {
			t.Errorf("%s: Request-URI %q, record-route %v %q, vetted %v, external %v, listener %v",
				tc.trunk.ID, hop.URI, hop.RecordRoute, hop.RRParams, hop.Vetted, hop.ExternalDown, hop.Listener)
		}
		got := hopTargets(s, hop, ruri)
		routed, err := s.Node.E.Res.ResolveKey(context.Background(), &dest, proto, "trunk-hop")
		if err != nil {
			t.Fatal(err)
		}
		// Before round 8, the Request-URI decided.
		before := hopTargets(s, proxy.Target{Proto: hop.Proto}, ruri)
		if len(got) == 0 || got[0] != tc.want || !slices.Equal(got, targetNames(routed)) || !slices.Equal(got, before) {
			t.Errorf("%s: sent to %v, want %s as routing resolves the trunk (%v) and as its Request-URI did (%v)",
				tc.trunk.ID, got, tc.want, targetNames(routed), before)
		}
	}

	// The trunk's listener is the source, of a call and of a request of
	// its dialog alike (trunkHop).
	out := &transport.Listener{Cfg: transport.ListenerConfig{Name: "carrier", Proto: "TLS", Addr: netip.MustParseAddrPort("198.51.100.140:5063")}}
	s.Node.SetListeners([]*transport.Listener{out})
	own := config.Trunk{ID: "own", Address: "gw-tls.example", Transport: "tls", Listener: "carrier"}
	var hop proxy.Target
	s.trunkHop(&hop, &own)
	if call := s.trunkCall(&own, trunkURI(own, "+442079460000")); call.Listener != out || hop.Listener != out {
		t.Errorf("a trunk's own listener: %v, %v", call.Listener, hop.Listener)
	}
}

// A call diverted to voicemail through routing.voicemail.trunk goes to
// that trunk as a call to the trunk goes (trunkHop): to its address, over
// its transport, from its listener, with this node's own address in the
// Record-Route facing it, whether routing.voicemail.uri names the platform
// or not, and a sips: address resolves. The rest is as before: Diversion
// and History-Info name the call's target, the Request-URI is the
// platform's URI or the call's own, the platform's URI alone is its own
// next hop, and a URI that is no URI, or neither URI nor trunk, sends the
// call nowhere (R9-VM-TRUNK-HOP).
func TestVoicemailTrunkHop(t *testing.T) {
	s := newHopSCSCF(t)
	s.Node.E.Res.SetHosts(trunkHopHosts)
	out := &transport.Listener{Cfg: transport.ListenerConfig{Name: "vm-out", Proto: "TLS", Addr: netip.MustParseAddrPort("198.51.100.140:5063")}}
	s.Node.SetListeners([]*transport.Listener{out})
	const orig = "sip:+447700900123@ims.example;user=phone"
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "tls", Enabled: true, Address: "198.51.100.77:5061", Transport: "tls", Listener: "vm-out"},
		{ID: "tcp", Enabled: true, Address: "vm.example", Transport: "tcp"},
		{ID: "sips", Enabled: true, Address: "sips:vm.example:5061", Transport: "tls"},
		{ID: "udp", Enabled: true, Address: "sip:vm.example", Transport: "udp"},
	}
	for _, tc := range []struct {
		trunk, want string
		listener    *transport.Listener
	}{
		{"tls", "TLS 198.51.100.77:5061", out},
		{"tcp", "TCP 192.0.2.77:5060", nil},
		{"sips", "TLS 192.0.2.77:5061", nil},
		{"udp", "UDP 192.0.2.77:5060", nil},
	} {
		for _, uri := range []string{"", "sip:vm@platform.example"} {
			name := tc.trunk + " trunk, URI " + uri
			cfg.Routing.Voicemail = config.Voicemail{Trunk: tc.trunk, URI: uri}
			tg, ok := s.voicemailTarget(cfg, orig)
			if !ok || tg.URI != uri || !tg.Vetted || !tg.ExternalDown || tg.Listener != tc.listener || !tg.RecordRoute || tg.RRParams != ";vm" {
				t.Errorf("%s: %v, Request-URI %q, vetted %v, external %v, listener %v, record-route %v %q",
					name, ok, tg.URI, tg.Vetted, tg.ExternalDown, tg.Listener, tg.RecordRoute, tg.RRParams)
			}
			if got := hopTargets(s, tg, orig); len(got) == 0 || got[0] != tc.want {
				t.Errorf("%s: sent to %v, want %s", name, got, tc.want)
			}
			m := &sip.Message{Method: sip.MethodInvite, RequestURI: orig, Headers: []sip.Header{{Name: sip.HdrRoute, Value: "<sip:192.0.2.90;lr>"}}}
			tg.Modify(m)
			if m.Has(sip.HdrRoute) || m.Get(sip.HdrDiversion) != "<"+orig+">;reason=unconditional;counter=1" || m.Get(sip.HdrHistoryInfo) != "<"+orig+">;index=1" {
				t.Errorf("%s: sent with Route %q, Diversion %q, History-Info %q", name, m.Values(sip.HdrRoute), m.Get(sip.HdrDiversion), m.Get(sip.HdrHistoryInfo))
			}
		}
	}

	// The platform's URI alone is the next hop, as written.
	cfg.Routing.Voicemail = config.Voicemail{URI: "sip:vm@vm.example;transport=tcp"}
	tg, ok := s.voicemailTarget(cfg, orig)
	if !ok || tg.URI != "sip:vm@vm.example;transport=tcp" || tg.NextHop != tg.URI || tg.ExternalDown || tg.Listener != nil || !tg.Vetted {
		t.Errorf("the platform's URI: %v %+v", ok, tg)
	}
	if got := hopTargets(s, tg, orig); len(got) == 0 || got[0] != "TCP 192.0.2.77:5060" {
		t.Errorf("the platform's URI: sent to %v", got)
	}
	// Nowhere: no URI and no trunk, a trunk not configured, a URI that is
	// no URI (even with a trunk).
	for _, vm := range []config.Voicemail{{}, {Trunk: "gone"}, {URI: "<sip:vm@", Trunk: "tls"}} {
		cfg.Routing.Voicemail = vm
		if tg, ok := s.voicemailTarget(cfg, orig); ok {
			t.Errorf("%+v: sent to %q", vm, tg.NextHop)
		}
	}
}

// A request in a dialog diverted to voicemail leaves from the interface
// that the last of this node's entries it came through faces, as one
// across a trunk does (trunkTarget): towards a platform reached through a
// trunk, from the trunk's listener, which its INVITE left from and its
// Record-Route names. Other requests leave from the listener chosen for
// their destination, as before (R9-VM-TRUNK-HOP).
func TestVoicemailRouteSource(t *testing.T) {
	s := newHopSCSCF(t)
	const core = "198.51.100.137:5060"
	vm, orig := hopRoute(t, ";vm"), hopRoute(t, ";orig")
	for _, tc := range []struct {
		name   string
		popped []sip.Addr
	}{
		{"to the platform", vm},
		{"to the platform, from a caller of this node", append(slices.Clone(orig), vm...)},
		{"across trunk a", hopRoute(t, ";trunk=a")},
		{"from trunk a", hopRoute(t, ";term;ingress=a")},
	} {
		want := tc.popped[len(tc.popped)-1].URI.String()
		for _, method := range []string{"ACK", "BYE", "INFO"} {
			m := hopRequest(method, "sip:vm@192.0.2.77:5060", "a", "b", core)
			tg, code, reason := s.dialogHop(context.Background(), m, m, tc.popped, nil)
			if code != 0 || tg.RouteSource == nil || tg.RouteSource.String() != want {
				t.Errorf("%s, %s: %d %q, source %v, want %s", tc.name, method, code, reason, tg.RouteSource, want)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		popped []sip.Addr
	}{
		{"from the platform, to a caller of this node", append(slices.Clone(vm), orig...)},
		{"to a handset", orig},
		{"to a callee of this node", hopRoute(t, ";term")},
		{"to an application server", hopRoute(t, ";as")},
		{"no entry of this node's", nil},
	} {
		if tg := trunkTarget(tc.popped); tg.RouteSource != nil {
			t.Errorf("%s: source %s", tc.name, tg.RouteSource)
		}
	}
}
