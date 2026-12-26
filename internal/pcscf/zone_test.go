package pcscf

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/metrics"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Only the core side of the P-CSCF is believed: a request from the core's
// addresses or a co-located function, never one from a handset, even a
// handset that has a core address.
func TestFromNetwork(t *testing.T) {
	e := &proxy.Engine{}
	e.SetCore([]netip.Prefix{netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("127.0.0.1/32")})
	p := &PCSCF{Node: &proxy.Node{E: e}, ues: newTable()}
	recv := func(src string, loop bool) *sip.Message {
		return &sip.Message{Method: sip.MethodInvite, Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src), Loopback: loop}}
	}
	registered := netip.MustParseAddrPort("127.0.0.1:41000")
	p.ues.byIP[registered.Addr()] = []*UE{{Src: registered}, {Src: netip.MustParseAddrPort("127.0.0.1:41010"),
		SA: &ipsec.SA{UE: registered.Addr(), PortUC: 41020, PortUS: 41021}}}
	p.ues.pending[netip.MustParseAddr("10.0.0.5")] = &registrationChallenge{SA: &ipsec.SA{PortUC: 42000, PortUS: 42001}}
	for _, tc := range []struct {
		m    *sip.Message
		want bool
		what string
	}{
		{&sip.Message{Method: sip.MethodInvite}, true, "built here"},
		{recv("10.0.0.5:6060", true), true, "handed over by a co-located function"},
		{recv("10.0.0.5:6060", false), true, "from a core node"},
		{recv("10.45.0.7:5060", false), false, "from the access network"},
		{recv("127.0.0.1:26060", false), true, "a core function on a handset's address"},
		{recv("127.0.0.1:41000", false), false, "a registered handset on a core address"},
		{recv("127.0.0.1:41020", false), false, "a handset's protected client port"},
		{recv("127.0.0.1:41021", false), false, "a handset's protected server port"},
		{recv("10.0.0.5:42000", false), false, "a handset authenticating"},
	} {
		if got := p.fromNetwork(tc.m); got != tc.want {
			t.Errorf("%s: fromNetwork = %v, want %v", tc.what, got, tc.want)
		}
	}
}

// What only the trust domain writes goes, in any spelling, with the
// configured extra headers; everything else stays in order.
// PCSCF-06: what the network sends a handset keeps nothing of the trust
// domain's, and no identity its owner withholds; what the handset needs
// stays.
func TestToHandset(t *testing.T) {
	build := func(extra ...sip.Header) *sip.Message {
		m := &sip.Message{StatusCode: 200, Reason: "OK"}
		m.Headers = append([]sip.Header{
			{Name: sip.HdrVia, Value: "SIP/2.0/UDP 10.45.0.7;branch=z9hG4bK1"},
			{Name: sip.HdrPAssertedIdentity, Value: "<sip:+447700900102@ims.test;user=phone>"},
			{Name: sip.HdrPAccessNetworkInfo, Value: "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=2341501234567890"},
			{Name: "p-profile-key", Value: "<sip:key@ims.test>"},
			{Name: sip.HdrPServedUser, Value: "<sip:bob@ims.test>"},
			{Name: sip.HdrPChargingVector, Value: "icid-value=1"},
			{Name: sip.HdrPChargingFunctionAddresses, Value: "ccf=cdf.ims.test"},
			{Name: sip.HdrPAssertedService, Value: "urn:urn-7:3gpp-service.ims.icsi.mmtel"},
			{Name: sip.HdrPVisitedNetworkID, Value: "visited"},
			{Name: "x-hyperion-account", Value: "4401;sig=00"},
			{Name: sip.HdrPCalledPartyID, Value: "<sip:+447700900102@ims.test;user=phone>"},
			{Name: sip.HdrPEarlyMedia, Value: "sendrecv"},
		}, extra...)
		return m
	}
	names := func(m *sip.Message) []string {
		var out []string
		for _, h := range m.Headers {
			out = append(out, h.Name)
		}
		return out
	}
	m := build()
	toHandset(m)
	want := []string{sip.HdrVia, sip.HdrPAssertedIdentity, sip.HdrPCalledPartyID, sip.HdrPEarlyMedia}
	if got := names(m); !slices.Equal(got, want) {
		t.Fatalf("kept %v, want %v", got, want)
	}
	m = build(sip.Header{Name: sip.HdrPrivacy, Value: "id"})
	toHandset(m)
	want = []string{sip.HdrVia, sip.HdrPCalledPartyID, sip.HdrPEarlyMedia, sip.HdrPrivacy}
	if got := names(m); !slices.Equal(got, want) {
		t.Fatalf("withheld: kept %v, want %v", got, want)
	}
}

func TestStripTrust(t *testing.T) {
	m := &sip.Message{Method: sip.MethodInvite}
	for _, h := range []sip.Header{
		{Name: sip.HdrVia, Value: "SIP/2.0/UDP 10.45.0.7;branch=z9hG4bK1"},
		{Name: sip.HdrPAssertedIdentity, Value: "<sip:+448001111111@ims.test>"},
		{Name: "p-served-user", Value: "<sip:victim@ims.test>;sescase=orig"},
		{Name: "P-PROFILE-KEY", Value: "<sip:evil@ims.test>"},
		{Name: sip.HdrPChargingVector, Value: "icid-value=1"},
		{Name: sip.HdrPChargingFunctionAddresses, Value: "ccf=evil"},
		{Name: sip.HdrPAssertedService, Value: "urn:urn-7:3gpp-service.ims.icsi.mmtel"},
		{Name: sip.HdrPVisitedNetworkID, Value: "evil"},
		{Name: "X-Hyperion-Account", Value: "4401;sig=00"},
		{Name: sip.HdrPAccessNetworkInfo, Value: "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=2341501234567890"},
		{Name: "X-Operator", Value: "drop me"},
		{Name: sip.HdrPPreferredIdentity, Value: "<sip:alice@ims.test>"},
	} {
		m.Headers = append(m.Headers, h)
	}
	stripTrust(m, []string{" x-operator "})
	var names []string
	for _, h := range m.Headers {
		names = append(names, h.Name)
	}
	want := []string{sip.HdrVia, sip.HdrPAccessNetworkInfo, sip.HdrPPreferredIdentity}
	if len(names) != len(want) {
		t.Fatalf("kept %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("kept %v, want %v", names, want)
		}
	}
}

// The protected ports take only what comes through a live security
// association, in either of its directions.
func TestAcceptProtected(t *testing.T) {
	p := &PCSCF{Env: &core.Env{Log: slog.Default()}, ues: newTable()}
	local := netip.MustParseAddr("10.0.0.1")
	ue := netip.MustParseAddr("10.45.0.7")
	sa := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4100, PortUS: 4101, PortPC: 5100, PortPS: 5101}
	next := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4200, PortUS: 4201, PortPC: 5100, PortPS: 5101}
	u := &UE{IMPI: "alice@ims.test", Src: netip.AddrPortFrom(ue, 4100), SA: sa, NextSA: next, AssociationUntil: time.Now().Add(time.Hour)}
	p.ues.byIP[ue] = []*UE{u}
	pendingUE := netip.MustParseAddr("10.45.0.8")
	p.ues.pending[pendingUE] = &registrationChallenge{SA: &ipsec.SA{UE: pendingUE, PCSCF: local, PortUC: 4300, PortUS: 4301, PortPC: 5100, PortPS: 5101}, impi: "bob@ims.test"}
	msg := func(src netip.Addr, sport, dport uint16) *sip.Message {
		return &sip.Message{Method: sip.MethodRegister, Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.AddrPortFrom(src, sport), Local: netip.AddrPortFrom(local, dport)}}
	}
	for _, tc := range []struct {
		m    *sip.Message
		want bool
		impi string
		what string
	}{
		{msg(ue, 4100, 5101), true, "alice@ims.test", "request through the association"},
		{msg(ue, 4101, 5100), true, "alice@ims.test", "response through the association"},
		{msg(ue, 4101, 5101), false, "", "the handset's server port to the P-CSCF's server port"},
		{msg(ue, 5060, 5101), false, "", "another port of the handset"},
		{msg(netip.MustParseAddr("10.45.0.9"), 4100, 5101), false, "", "another host"},
		{msg(pendingUE, 4300, 5101), true, "bob@ims.test", "a registration in progress"},
		{msg(ue, 4200, 5101), true, "alice@ims.test", "the association being taken into use"},
	} {
		impi, _, ok := p.associationOf(tc.m.Recv.Local, tc.m.Recv.Src)
		if got := p.AcceptProtected(tc.m); got != tc.want || ok != tc.want || impi != tc.impi {
			t.Errorf("%s: accepted %v (association %v, %q), want %v", tc.what, got, ok, impi, tc.want)
		}
	}
	if u.SA != next {
		t.Fatal("a request through the new association did not take it into use")
	}
	if !p.AcceptProtected(&sip.Message{Method: sip.MethodBye}) {
		t.Fatal("a message built in this process was dropped")
	}
}

// PCSCF-R3: what the protected ports drop is counted, by reason (a
// handset's association with other ports, or none at all) and kind.
func TestProtectedDropsCounted(t *testing.T) {
	p := &PCSCF{Env: &core.Env{Log: slog.Default()}, ues: newTable()}
	p.protectedDrops = metrics.NewRegistry().Vec("ims_pcscf_protected_dropped_total", "test", "reason", "kind")
	local := netip.MustParseAddr("192.0.2.1")
	ue := netip.MustParseAddr("198.51.100.7")
	sa := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4100, PortUS: 4101, PortPC: 5100, PortPS: 5101}
	p.ues.byIP[ue] = []*UE{{IMPI: "alice@ims.test", Src: netip.AddrPortFrom(ue, 4100), SA: sa}}
	pendingUE := netip.MustParseAddr("198.51.100.8")
	p.ues.pending[pendingUE] = &registrationChallenge{SA: &ipsec.SA{UE: pendingUE, PCSCF: local, PortUC: 4300, PortUS: 4301, PortPC: 5100, PortPS: 5101}}
	msg := func(src netip.Addr, sport, dport uint16, response bool) *sip.Message {
		m := &sip.Message{Method: sip.MethodRegister, Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.AddrPortFrom(src, sport), Local: netip.AddrPortFrom(local, dport)}}
		if response {
			m.Method, m.StatusCode = "", 200
		}
		return m
	}
	for _, m := range []*sip.Message{
		msg(ue, 5060, 5101, false),                                 // port_mismatch request
		msg(ue, 4100, 5100, true),                                  // port_mismatch response
		msg(pendingUE, 4301, 5101, false),                          // port_mismatch request, registration in progress
		msg(netip.MustParseAddr("203.0.113.9"), 4100, 5101, false), // no_association request
		msg(netip.MustParseAddr("203.0.113.9"), 4101, 5100, true),  // no_association response
		msg(ue, 4100, 5101, false),                                 // through the association: not counted
	} {
		p.AcceptProtected(m)
	}
	for _, tc := range []struct {
		reason, kind string
		want         uint64
	}{
		{"port_mismatch", "request", 2},
		{"port_mismatch", "response", 1},
		{"no_association", "request", 1},
		{"no_association", "response", 1},
	} {
		if got := p.protectedDrops.With(tc.reason, tc.kind).Value(); got != tc.want {
			t.Errorf("%s %s dropped: %d, want %d", tc.reason, tc.kind, got, tc.want)
		}
	}
	if (&PCSCF{Env: &core.Env{Log: slog.Default()}, ues: newTable()}).AcceptProtected(msg(ue, 5060, 5101, false)) {
		t.Fatal("with no metrics, a message outside every association was let in")
	}
}
