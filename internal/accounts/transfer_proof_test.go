package accounts

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// TestVouchTransfer (R10-TAS-REFER-PROOF): the TAS carries out a Home
// Voice account's transfer only on this function's word that the
// account's own phone sent the REFER. A REFER in a call from a phone of
// the dialog, relayed to the core, gets the proof for the phone's
// account, bound to the REFER; nothing else does, whatever a phone wrote,
// no proof reaches a phone or a carrier, and what one node of the network
// says reaches the next as it is.
// R11-PROOF-OWN-FLOW: the proof is given only for a REFER that came on
// the phone's own flow (the exact address and port over UDP, the
// connection over TCP), as the dialog was set up or as the account's
// registration of the phone's Contact holds now; never for one from
// another port or connection of the phone's address.
func TestVouchTransfer(t *testing.T) {
	a := relayAccounts(t)
	for _, u := range []User{{Username: "desk", Number: "441632960771", HA1: HA1("desk", "voice.example", "secret"), Enabled: true},
		{Username: "off", Number: "441632960774", HA1: HA1("off", "voice.example", "secret")}} {
		if err := a.Users.Put(u); err != nil {
			t.Fatal(err)
		}
	}
	phoneAt := netip.MustParseAddrPort("192.0.2.20:5062")
	phone := party{phone: true, user: "desk", addr: phoneAt.Addr(), flow: transport.Target{Proto: "UDP", Addr: phoneAt}}
	coreSide := party{core: true}
	carrier := party{src: netip.MustParseAddr("203.0.113.5"), trusted: true}
	call := newDialogSet("o", "c1@192.0.2.20", "a1", "desk", true, phone)
	sub := newDialogSet("o", "c1@192.0.2.20", "a1", "desk", false, phone)
	request := func(method, account string) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: "sip:198.51.100.137:6060"}
		m.Add(sip.HdrFrom, "<sip:01632960772@voice.example>;tag=a1")
		m.Add(sip.HdrTo, "<sip:01632960772@voice.example>;tag=b1")
		m.Add(sip.HdrCallID, "c1@192.0.2.20")
		m.Add(sip.HdrCSeq, "4 "+method)
		if account != "" {
			m.Add(core.HdrAccount, account)
		}
		return m
	}
	// sent marks where a request came from: over a datagram transport
	// from src (conn nil), else on conn.
	sent := func(m *sip.Message, proto, src string, conn *transport.Conn) *sip.Message {
		m.Recv = &sip.RecvInfo{Proto: proto, Src: netip.MustParseAddrPort(src)}
		if conn != nil {
			m.Recv.Conn = conn
		}
		return m
	}
	fromPhone := func(m *sip.Message) *sip.Message { return sent(m, "UDP", phoneAt.String(), nil) }
	// The phone's own REFER to the core: the proof names its account.
	m := fromPhone(request(sip.MethodRefer, "441632960779;transfer=00112233445566778899aabbccddeeff"))
	a.vouchTransfer(m, call, phone, coreSide)
	if got := a.VerifyTransfer(m); got != "441632960771" {
		t.Fatalf("the account's phone's REFER: vouched for %q (%q)", got, m.GetAll(core.HdrAccount))
	}
	if n := len(m.GetAll(core.HdrAccount)); n != 1 {
		t.Fatalf("%d account headers", n)
	}

	// A phone that reached this function over TCP, and phones that
	// registered again from a new port or a new connection since the
	// call was set up (the registration of the phone's Contact).
	c1, c2, c3 := new(transport.Conn), new(transport.Conn), new(transport.Conn)
	tcpPhone := party{phone: true, user: "desk", addr: phoneAt.Addr(),
		flow: transport.Target{Proto: "TCP", Addr: netip.MustParseAddrPort("192.0.2.20:40001"), Conn: c1, ExactConn: true}}
	moved := phone
	moved.bindContact = "sip:desk@192.0.2.105:5060"
	reconnected := tcpPhone
	reconnected.bindContact = "sip:desk@192.0.2.106:5060;transport=tcp"
	gone := phone
	gone.bindContact = "sip:desk@192.0.2.107:5060"
	a.mu.Lock()
	a.binds["desk"] = []*Binding{
		{User: "desk", Contact: moved.bindContact, Received: "192.0.2.20:6010", Proto: "UDP", Expires: time.Now().Add(time.Hour)},
		{User: "desk", Contact: reconnected.bindContact, Received: "192.0.2.20:40003", Proto: "TCP", Expires: time.Now().Add(time.Hour), flow: c3},
		{User: "desk", Contact: gone.bindContact, Received: "192.0.2.20:6020", Proto: "UDP", Expires: time.Now().Add(-time.Minute)},
	}
	a.mu.Unlock()
	for _, tc := range []struct {
		name string
		m    *sip.Message
		p    party
	}{
		{"over TCP on the call's connection", sent(request(sip.MethodRefer, ""), "TCP", "192.0.2.20:40001", c1), tcpPhone},
		{"from the port the phone registered from since", sent(request(sip.MethodRefer, ""), "UDP", "192.0.2.20:6010", nil), moved},
		{"on the connection the phone registered on since", sent(request(sip.MethodRefer, ""), "TCP", "192.0.2.20:40003", c3), reconnected},
		{"from the call's port after the phone registered again", fromPhone(request(sip.MethodRefer, "")), moved},
	} {
		a.vouchTransfer(tc.m, call, tc.p, coreSide)
		if got := a.VerifyTransfer(tc.m); got != "441632960771" {
			t.Errorf("%s: vouched for %q (%q)", tc.name, got, tc.m.GetAll(core.HdrAccount))
		}
	}

	for _, tc := range []struct {
		name     string
		m        *sip.Message
		ds       *dialogSet
		from, to party
		want     string // what the header holds after
	}{
		{"another request from the phone", fromPhone(request(sip.MethodInfo, "441632960771")), call, phone, coreSide, ""},
		{"a BYE from the phone", fromPhone(request(sip.MethodBye, "441632960771;transfer=00")), call, phone, coreSide, ""},
		{"a REFER in a subscription's dialog", fromPhone(request(sip.MethodRefer, "441632960771")), sub, phone, coreSide, ""},
		{"a REFER to a carrier straight from here", fromPhone(request(sip.MethodRefer, "441632960771")), call, phone, carrier, ""},
		{"a REFER from a disabled account's phone", fromPhone(request(sip.MethodRefer, "")), call, party{phone: true, user: "off", flow: phone.flow}, coreSide, ""},
		{"a REFER from an unknown account's phone", fromPhone(request(sip.MethodRefer, "")), call, party{phone: true, user: "gone", flow: phone.flow}, coreSide, ""},
		{"a REFER from the core to a phone", request(sip.MethodRefer, "441632960771;transfer=00"), call, coreSide, phone, ""},
		{"a request from a carrier to a phone", sent(request(sip.MethodInfo, "441632960771;sig=00"), "UDP", "203.0.113.5:5060", nil), call, carrier, phone, ""},
		// Another device behind the phone's NAT: its address, not its
		// flow.
		{"a REFER from another port of the phone's address", sent(request(sip.MethodRefer, ""), "UDP", "192.0.2.20:5064", nil), call, phone, coreSide, ""},
		{"a REFER from the phone's port over another transport", sent(request(sip.MethodRefer, ""), "TCP", phoneAt.String(), c2), call, phone, coreSide, ""},
		{"a REFER on another connection", sent(request(sip.MethodRefer, ""), "TCP", "192.0.2.20:40001", c2), call, tcpPhone, coreSide, ""},
		{"a datagram from the call's connection's address", sent(request(sip.MethodRefer, ""), "UDP", "192.0.2.20:40001", nil), call, tcpPhone, coreSide, ""},
		{"a REFER from another port than the phone registered from", sent(request(sip.MethodRefer, ""), "UDP", "192.0.2.20:6012", nil), call, moved, coreSide, ""},
		{"a REFER from where an expired registration was", sent(request(sip.MethodRefer, ""), "UDP", "192.0.2.20:6020", nil), call, gone, coreSide, ""},
		{"a REFER without where it came from", request(sip.MethodRefer, ""), call, phone, coreSide, ""},
		// What a carrier writes stays out of the core, and what the core
		// says goes to no carrier.
		{"a REFER from a carrier to the core", sent(request(sip.MethodRefer, "441632960771;transfer=0011"), "UDP", "203.0.113.5:5060", nil), call, carrier, coreSide, ""},
		{"a REFER from the core to a carrier", request(sip.MethodRefer, "441632960771;transfer=0011"), call, coreSide, carrier, ""},
		// Between the network's own nodes: a remote fork's phone is
		// vouched for by the node it is registered at.
		{"a REFER between nodes of the network", request(sip.MethodRefer, "441632960771;transfer=0011"), call, coreSide, coreSide, "441632960771;transfer=0011"},
	} {
		a.vouchTransfer(tc.m, tc.ds, tc.from, tc.to)
		if got := tc.m.Get(core.HdrAccount); got != tc.want {
			t.Errorf("%s: %s %q, want %q", tc.name, core.HdrAccount, got, tc.want)
		}
	}
}
