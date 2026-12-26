package pcscf

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// transferCalledRig is a P-CSCF with one handset registered without IPsec
// over UDP whose subscription has two numbers, +447700900101 (its default
// identity) and +447700900111, and whose temporary identity the S-CSCF
// listed with them (an HSS that leaves it out of the profile). refer is
// the handset's REFER in a call (callID), From from, on its flow.
func transferCalledRig(t *testing.T) (*PCSCF, *UE, func(callID, from string) *proxy.Request) {
	t.Helper()
	p := &PCSCF{Env: core.NewEnv(config.Default(), slog.New(slog.DiscardHandler), nil, nil, calls.NewTable(10, "")), ues: newTable()}
	t.Cleanup(p.Calls.Close)
	u := &UE{IMPI: "001010000000001@ims.example.org", Src: netip.MustParseAddrPort("192.0.2.30:5070"), Proto: "UDP", Expires: time.Now().Add(time.Hour),
		IMPUs: publicAORs([]string{"sip:+447700900101@ims.example.org;user=phone", "tel:+447700900101",
			"sip:+447700900111@ims.example.org;user=phone", "tel:+447700900111", "sip:001010000000001@ims.example.org"})}
	p.ues.byIP[u.Src.Addr()] = append(p.ues.byIP[u.Src.Addr()], u)
	refer := func(callID, from string) *proxy.Request {
		m := &sip.Message{Method: sip.MethodRefer, RequestURI: "sip:198.51.100.7:5060"}
		m.Add(sip.HdrFrom, from)
		m.Add(sip.HdrTo, "<sip:+447700900102@ims.example.org>;tag=far")
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, "2 REFER")
		m.Recv = &sip.RecvInfo{Proto: "UDP", Src: u.Src, Local: netip.MustParseAddrPort("198.51.100.1:5060")}
		return &proxy.Request{In: m, Out: m.Clone()}
	}
	return p, u, refer
}

// TestTransferCalledIdentity (R11B-TERM-IDENTITY): on a leg a handset was
// called on, its REFER's proof names the identity the network called it
// at, as the S-CSCF named it in P-Called-Party-ID (any spelling of the
// number), which is the served user the TAS checks the proof against:
// a subscriber with two numbers called at the second transfers as the
// second, whatever the caller wrote in To (a carrier writes its own host
// there), and called at the first as the first. A leg with no identity
// recorded (no P-Called-Party-ID, or one naming no identity of the
// handset's) falls back as before: the handset's own identity the REFER
// is From, else its default one. The temporary identity is never
// recorded, nor proved.
func TestTransferCalledIdentity(t *testing.T) {
	p, u, refer := transferCalledRig(t)
	first, second := "sip:+447700900101@ims.example.org", "sip:+447700900111@ims.example.org"
	invite := func(called string) *sip.Message {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:handset@192.0.2.30:5070"}
		if called != "" {
			m.Add(sip.HdrPCalledPartyID, called)
		}
		return m
	}
	for _, tc := range []struct{ called, want string }{
		{"<" + second + ";user=phone>", second},
		{"<sip:447700900111@ims.example.org;user=phone>", second},
		{"<tel:+447700900111>", "tel:+447700900111"},
		{"<sip:+447700900111@carrier.example;user=phone>", second},
		{"<sip:+447700900111@IMS.example.org;user=phone;gr=urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>", second},
		{"<" + first + ";user=phone>", first},
		{"<sip:+447700900199@ims.example.org;user=phone>", ""},
		{"<sip:001010000000001@ims.example.org>", ""},
		{"<sip:001010000000001@IMS.example.org;transport=udp>", ""},
		{"not an address", ""},
		{"", ""},
	} {
		if got := u.calledIdentity(invite(tc.called)); got != tc.want {
			t.Errorf("P-Called-Party-ID %q: called at %q, want %q", tc.called, got, tc.want)
		}
	}

	// leg records a call to the handset as the P-CSCF does (terminating).
	leg := func(callID string, called string) string {
		key := calls.Key("pcscf", callID, "term")
		c := &calls.Call{Key: key, CallID: callID, Function: "pcscf", Leg: "term", Caller: "sip:+447700900102@ims.example.org",
			Callee: u.Default(), FromTag: "far", Data: map[string]any{}}
		if id := u.calledIdentity(invite(called)); id != "" {
			c.Data[dataCalled] = id
		}
		p.Calls.Start(c)
		return key
	}
	proof := func(r *proxy.Request, key string) string {
		p.vouchTransfer(r, key)
		return p.VerifyTransfer(r.Out)
	}
	for _, tc := range []struct {
		what, called, from, want string
	}{
		{"called at the second number, To as a carrier writes it", "<" + second + ";user=phone>",
			"<sip:+447700900111@carrier.example;user=phone>;tag=t1", second},
		{"called at the second number, To naming the first", "<tel:+447700900111>", "<" + first + ">;tag=t1", "tel:+447700900111"},
		{"called at the second number, To anonymous", "<" + second + ";user=phone>", "<sip:anonymous@anonymous.invalid>;tag=t1", second},
		{"called at the first number, To naming the second", "<" + first + ";user=phone>", "<" + second + ">;tag=t1", first},
		// As before: nothing recorded.
		{"no P-Called-Party-ID, From the second number", "", "<tel:+447700900111>;tag=t1", "tel:+447700900111"},
		{"no P-Called-Party-ID, From as a carrier writes it", "", "<sip:+447700900111@carrier.example;user=phone>;tag=t1", first},
		{"P-Called-Party-ID of another, From the second number", "<sip:+447700900199@ims.example.org;user=phone>", "<" + second + ">;tag=t1", second},
		{"called at the temporary identity", "<sip:001010000000001@ims.example.org>", "<sip:+447700900199@ims.example.org>;tag=t1", first},
		{"no P-Called-Party-ID, From the temporary identity", "", "<sip:001010000000001@ims.example.org>;tag=t1", ""},
	} {
		callID := "t-" + tc.what
		if got := proof(refer(callID, tc.from), leg(callID, tc.called)); got != tc.want {
			t.Errorf("%s: proof for %q, want %q", tc.what, got, tc.want)
		}
	}
}

// TestTransferAssertedIdentity (R11B-TERM-IDENTITY): on the leg of a call
// a handset made, its REFER's proof names the identity the P-CSCF
// asserted for the call, the served user there, whatever the REFER is
// From: an anonymous From (a caller withholding the number, RFC 3323) as
// well. The call record keeps a number identity in its user=phone
// spelling. The temporary identity is never proved, even where the P-CSCF
// asserted it.
func TestTransferAssertedIdentity(t *testing.T) {
	p, _, refer := transferCalledRig(t)
	anonymous := "<sip:anonymous@anonymous.invalid>;tag=o1"
	for _, tc := range []struct{ what, asserted, from, want string }{
		{"the second number asserted, From anonymous", "sip:+447700900111@ims.example.org", anonymous, "sip:+447700900111@ims.example.org"},
		{"the second number's tel identity asserted, From anonymous", "tel:+447700900111", anonymous, "tel:+447700900111"},
		{"the second number asserted, From the first", "sip:+447700900111@ims.example.org", "<sip:+447700900101@ims.example.org>;tag=o1", "sip:+447700900111@ims.example.org"},
		{"the first number asserted, From anonymous", "sip:+447700900101@ims.example.org", anonymous, "sip:+447700900101@ims.example.org"},
		{"the temporary identity asserted", "sip:001010000000001@ims.example.org", "<sip:001010000000001@ims.example.org>;tag=o1", ""},
	} {
		callID := "o-" + tc.what
		key := calls.Key("pcscf", callID, "orig")
		p.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "pcscf", Leg: "orig", Caller: tc.asserted, FromTag: "o1"})
		r := refer(callID, tc.from)
		p.vouchTransfer(r, key)
		if got := p.VerifyTransfer(r.Out); got != tc.want {
			t.Errorf("%s: proof for %q, want %q", tc.what, got, tc.want)
		}
	}
}
