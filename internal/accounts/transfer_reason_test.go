package accounts

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// TestBlockedReferReason (R11B-RATED-PHRASE; round 11b): a REFER in a call
// with a Home Voice account whose rated calls may not be forwarded is
// refused, once inDialog has found the party of the call it comes from
// (sentBy), with the phrase that says why (core.ForwardingUnavailable)
// only when that party is the account's own phone, sending on its own
// flow, as a caller or as a callee. From any other party of the call it
// gets a plain Forbidden, the reply a REFER refused in any account's call
// gets: from the other party (the network side), from another device
// behind the phone's NAT (the phone's address, with another port or
// transport), from another account's phone. Anyone who is no party of the
// call, or a REFER in no dialog of this function's, is refused before
// (TestProofRatedReferReason), as in any account's call.
func TestBlockedReferReason(t *testing.T) {
	a := relayAccounts(t)
	cfg := a.Cfg().Clone()
	cfg.Accounts.BlockRatedForwarding = true
	a.SetConfig(cfg)
	for _, u := range []User{
		{Username: "rated", Number: "441632960771", HA1: HA1("rated", "voice.example", "secret"), Enabled: true, Rated: true},
		{Username: "plain", Number: "441632960772", HA1: HA1("plain", "voice.example", "secret"), Enabled: true},
	} {
		if err := a.Users.Put(u); err != nil {
			t.Fatal(err)
		}
	}
	ratedAt, plainAt := netip.MustParseAddrPort("192.0.2.20:5062"), netip.MustParseAddrPort("192.0.2.21:5062")
	phone := func(user string, at netip.AddrPort) party {
		return party{phone: true, user: user, addr: at.Addr(), flow: transport.Target{Proto: "UDP", Addr: at}}
	}
	rated, plain := phone("rated", ratedAt), phone("plain", plainAt)
	network := party{core: true, confirmed: true}
	// refer is a REFER in a call, received over proto from src.
	refer := func(proto, src string) *proxy.Request {
		m := &sip.Message{Method: sip.MethodRefer, RequestURI: "sip:far@198.51.100.150:6060"}
		m.Add(sip.HdrFrom, "<sip:01632960771@voice.example>;tag=p1")
		m.Add(sip.HdrTo, "<sip:01632960773@voice.example>;tag=n1")
		m.Add(sip.HdrCallID, "rated@test")
		m.Add(sip.HdrCSeq, "7 REFER")
		m.Recv = &sip.RecvInfo{Proto: proto, Src: netip.MustParseAddrPort(src)}
		return &proxy.Request{In: m, Out: m.Clone()}
	}
	for _, tc := range []struct {
		what string
		r    *proxy.Request
		from party
		want string
	}{
		{"the rated account's phone", refer("UDP", ratedAt.String()), rated, core.ForwardingUnavailable},
		{"the other party, the network side", refer("UDP", "198.51.100.150:6060"), network, "Forbidden"},
		{"another port of the phone's address", refer("UDP", "192.0.2.20:5064"), rated, "Forbidden"},
		{"the phone's address and port over TCP", refer("TCP", ratedAt.String()), rated, "Forbidden"},
		{"another account's phone", refer("UDP", plainAt.String()), plain, "Forbidden"},
	} {
		if !a.sentBy(tc.from, tc.r.In) {
			t.Fatalf("%s: not from the party", tc.what)
		}
		if got := a.blockedReferReason(tc.r, tc.from); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.what, got, tc.want)
		}
	}
}
