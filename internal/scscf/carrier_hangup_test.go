package scscf

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func TestCarrierHangupIngress(t *testing.T) {
	s := newHopSCSCF(t)
	outer := listenerAt("UDP", "192.0.2.1:6060", "")
	outer.Cfg.Name = "carrier"
	inner := listenerAt("UDP", "192.0.2.2:6060", "")
	s.Node.SetListeners([]*transport.Listener{outer, inner})
	cfg := s.Cfg().Clone()
	cfg.Trunk("a").Listener = outer.Cfg.Name
	cfg.Trunk("a").InboundIPs = []string{"198.51.100.10:5060"}
	s.SetConfig(cfg)
	key := calls.Key("scscf", "hop-call", "orig")
	start := func() *calls.Call {
		return s.Calls.Start(&calls.Call{Key: key, CallID: "hop-call", Function: "scscf", Leg: "orig", Trunk: "a", FromTag: "phone",
			Data: map[string]any{"trunk": &trunkLeg{Trunk: "a", FromTag: "phone"}}})
	}
	bye := func() *proxy.Request {
		m := hopRequest(sip.MethodBye, "sip:phone@192.0.2.41", "peer", "phone", "198.51.100.10:5060")
		m.Recv.Socket, m.Recv.Local = outer, outer.LocalAddr()
		rr := hopRoute(t, ";trunk=a")
		next := rr[0]
		next.URI.Host = "192.0.2.2"
		return &proxy.Request{Node: s.Node, In: m, Out: m.Clone(), PoppedRoutes: append(rr, next)}
	}
	owner := start()
	if s.carrierHangup(bye(), key, owner) {
		t.Fatal("a ringing leg authorised release")
	}
	s.Calls.Answer(key, "peer")
	if !s.carrierHangup(bye(), key, owner) {
		t.Fatal("refused the carrier on its original answered leg")
	}
	for _, tc := range []struct {
		name   string
		change func(*proxy.Request)
	}{
		{"other method", func(r *proxy.Request) { r.In.Method = sip.MethodInfo }},
		{"wrong sequence method", func(r *proxy.Request) { r.In.Set(sip.HdrCSeq, "1 INVITE") }},
		{"other call", func(r *proxy.Request) { r.In.Set(sip.HdrCallID, "another") }},
		{"other answer", func(r *proxy.Request) { r.In.Set(sip.HdrFrom, "<sip:a@ims.example>;tag=other") }},
		{"other caller", func(r *proxy.Request) { r.In.Set(sip.HdrTo, "<sip:b@ims.example>;tag=other") }},
		{"loopback", func(r *proxy.Request) { r.In.Recv.Loopback = true }},
		{"wrong socket", func(r *proxy.Request) { r.In.Recv.Socket = inner }},
		{"wrong local address", func(r *proxy.Request) { r.In.Recv.Local = inner.LocalAddr() }},
		{"wrong remote port", func(r *proxy.Request) { r.In.Recv.Src = netip.MustParseAddrPort("198.51.100.10:5061") }},
		{"other carrier", func(r *proxy.Request) { r.In.Recv.Src = netip.MustParseAddrPort("198.51.100.30:5060") }},
		{"no trunk", func(r *proxy.Request) { r.PoppedRoutes = nil }},
		{"conflicting trunks", func(r *proxy.Request) { r.PoppedRoutes[1].URI.Params = ";lr;trunk=b" }},
		{"other leg", func(r *proxy.Request) { r.PoppedRoutes[0].URI.Params += ";sleg=0123456789abcdef" }},
	} {
		r := bye()
		tc.change(r)
		if s.carrierHangup(r, key, owner) {
			t.Errorf("accepted %s", tc.name)
		}
	}
	s.Calls.EndOwned(key, owner, 200, "BYE", "callee")
	replacement := start()
	s.Calls.Answer(key, "peer")
	if s.carrierHangup(bye(), key, owner) || !s.carrierHangup(bye(), key, replacement) {
		t.Fatal("confused the two owners of the same key")
	}
}
