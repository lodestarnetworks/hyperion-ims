package pcscf

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// TestVouchHandsetTransfer (R11-PROOF-MOBILE): the P-CSCF gives a REFER in
// a dialog its proof that the subscriber's own handset sent it, naming
// the public identity it asserted for the handset in the dialog: the
// call's on a leg the handset called on, else the handset's own identity
// the REFER is From, else its default one. It gives it only when it knows
// the handset sent the REFER: over the handset's security association,
// or on the exact flow it registered on where the P-CSCF takes requests
// outside one. Another device at the handset's address (behind the same
// NAT) gets none, nor does a handset with security associations outside
// them, a request outside a dialog, or another method.
func TestVouchHandsetTransfer(t *testing.T) {
	const domain = "ims.example.org"
	sipID, telID := sip.IdentityKey("sip:+447700900101@"+domain), sip.IdentityKey("tel:+447700900101")
	other := sip.IdentityKey("sip:+447700900102@" + domain)
	cfg := config.Default()
	p := &PCSCF{Env: core.NewEnv(cfg, slog.New(slog.DiscardHandler), nil, nil, calls.NewTable(10, "")), ues: newTable()}
	local := netip.MustParseAddrPort("198.51.100.1:5060")
	add := func(u *UE) *UE {
		u.IMPUs = []string{sipID, telID}
		if u.Expires.IsZero() {
			u.Expires = time.Now().Add(time.Hour)
		}
		p.ues.byIP[u.Src.Addr()] = append(p.ues.byIP[u.Src.Addr()], u)
		return u
	}
	// A handset registered without IPsec over UDP, one with security
	// associations, one over TCP, and an expired registration.
	plain := add(&UE{IMPI: "plain", Src: netip.MustParseAddrPort("192.0.2.30:5070"), Proto: "UDP"})
	sa := &ipsec.SA{UE: netip.MustParseAddr("192.0.2.40"), PCSCF: local.Addr(), PortUC: 6100, PortUS: 6101, PortPC: 5100, PortPS: 5101}
	secured := add(&UE{IMPI: "secured", Src: netip.MustParseAddrPort("192.0.2.40:5060"), Proto: "UDP", SA: sa})
	c1, c2 := new(transport.Conn), new(transport.Conn)
	stream := add(&UE{IMPI: "stream", Src: netip.MustParseAddrPort("192.0.2.50:40000"), Proto: "TCP", conn: c1})
	expired := add(&UE{IMPI: "expired", Src: netip.MustParseAddrPort("192.0.2.60:5070"), Proto: "UDP", Expires: time.Now().Add(-time.Second)})
	protected := new(transport.Listener)
	p.protS = map[string][]*transport.Listener{"udp": {protected}}

	// The handset's call (orig) and a call to it (term).
	orig, term := calls.Key("pcscf", "call-o", "orig"), calls.Key("pcscf", "call-t", "term")
	p.Calls.Start(&calls.Call{Key: orig, CallID: "call-o", Leg: "orig", Caller: sipID, FromTag: "o1"})
	p.Calls.Start(&calls.Call{Key: term, CallID: "call-t", Leg: "term", FromTag: "t1"})

	type sent struct {
		proto string
		src   string
		local netip.AddrPort
		conn  *transport.Conn
		sock  *transport.Listener
	}
	request := func(method, callID, from string, how sent) *proxy.Request {
		m := &sip.Message{Method: method, RequestURI: "sip:198.51.100.7:5060"}
		m.Add(sip.HdrFrom, from)
		m.Add(sip.HdrTo, "<"+other+">;tag=b1")
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, "2 "+method)
		m.Recv = &sip.RecvInfo{Proto: how.proto, Src: netip.MustParseAddrPort(how.src), Local: how.local}
		if how.conn != nil {
			m.Recv.Conn = how.conn
		}
		if how.sock != nil {
			m.Recv.Socket = how.sock
		}
		return &proxy.Request{In: m, Out: m.Clone()}
	}
	proof := func(r *proxy.Request, key string) string {
		p.vouchTransfer(r, key)
		return p.VerifyTransfer(r.Out)
	}
	fromPlain := sent{proto: "UDP", src: plain.Src.String(), local: local}
	ownFrom := "<sip:+447700900101@" + domain + ">;tag=o1"

	for _, tc := range []struct {
		what string
		r    *proxy.Request
		key  string
		want string
	}{
		{"its call's REFER", request(sip.MethodRefer, "call-o", ownFrom, fromPlain), orig, sipID},
		{"its REFER in a call to it, From its tel identity", request(sip.MethodRefer, "call-t", "<tel:+447700900101>;tag=t2", fromPlain), term, telID},
		{"its REFER in a call to it, From another's identity", request(sip.MethodRefer, "call-t", "<"+other+">;tag=t1", fromPlain), term, sipID},
		{"over its security association", request(sip.MethodRefer, "call-o", ownFrom,
			sent{proto: "UDP", src: "192.0.2.40:6100", local: netip.AddrPortFrom(local.Addr(), 5101), sock: protected}), orig, sipID},
		{"on its connection", request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "TCP", src: stream.Src.String(), local: local, conn: c1}), orig, sipID},
	} {
		if got := proof(tc.r, tc.key); got != tc.want {
			t.Errorf("%s: proof for %q, want %q", tc.what, got, tc.want)
		}
	}

	for _, tc := range []struct {
		what string
		r    *proxy.Request
	}{
		{"another port at its address", request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "UDP", src: "192.0.2.30:5071", local: local})},
		{"its address and port over TCP", request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "TCP", src: plain.Src.String(), local: local})},
		{"another connection from its address", request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "TCP", src: stream.Src.String(), local: local, conn: c2})},
		{"another port on its security association's", request(sip.MethodRefer, "call-o", ownFrom,
			sent{proto: "UDP", src: "192.0.2.40:6102", local: netip.AddrPortFrom(local.Addr(), 5101), sock: protected})},
		{"outside its security associations", request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "UDP", src: secured.Src.String(), local: local})},
		{"an expired registration's flow", request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "UDP", src: expired.Src.String(), local: local})},
		{"in memory", func() *proxy.Request {
			r := request(sip.MethodRefer, "call-o", ownFrom, fromPlain)
			r.In.Recv.Loopback = true
			return r
		}()},
		{"outside a dialog", func() *proxy.Request {
			r := request(sip.MethodRefer, "call-o", ownFrom, fromPlain)
			r.In.Set(sip.HdrTo, "<"+other+">")
			return r
		}()},
		{"a BYE", request(sip.MethodBye, "call-o", ownFrom, fromPlain)},
	} {
		if got := proof(tc.r, orig); got != "" || tc.r.Out.Get(core.HdrAccount) != "" {
			t.Errorf("%s: proof for %q (%q), want none", tc.what, got, tc.r.Out.Get(core.HdrAccount))
		}
	}

	// Where the P-CSCF takes a handset's requests outside its security
	// associations (pcscf.unprotected: allow), the flow it registered on
	// is enough, as for a handset without them.
	allow := cfg.Clone()
	allow.PCSCF.Unprotected = "allow"
	p.Env.SetConfig(allow)
	if got := proof(request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "UDP", src: secured.Src.String(), local: local}), orig); got != sipID {
		t.Errorf("on its registered flow with pcscf.unprotected allow: proof for %q, want %q", got, sipID)
	}
	if got := proof(request(sip.MethodRefer, "call-o", ownFrom, sent{proto: "UDP", src: "192.0.2.40:5061", local: local}), orig); got != "" {
		t.Errorf("another port with pcscf.unprotected allow: proof for %q, want none", got)
	}
}
