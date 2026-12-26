package scscf

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A carrier's in-dialog request refused for going to a host of the core's
// networks that is not the core's is counted apart (lan_refused), by Route
// and by Request-URI alike, and noted at most once a minute with the
// address, port and transport refused and what to do when that is another
// node of the core; noting it does not hold back the note of another
// refusal. A request refused for another reason (loopback, an address no
// SIP server has) is counted target_refused, as before (R9-LAN-COUNT).
func TestLANRefusalCounted(t *testing.T) {
	s := newLANSCSCF(t)
	var logged bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&logged, nil))
	lan := s.M.Sessions.With("scscf", "dialog", "lan_refused")
	other := s.M.Sessions.With("scscf", "dialog", "target_refused")
	const carrier = "198.51.100.10:5060"
	const hint = "list that node's SIP address in sip_guard.trusted"
	const noted = "in-dialog request not relayed to its Request-URI"
	// ack is the carrier's ACK through this node's entry route names, to
	// ruri, with Route left as given.
	ack := func(route, ruri string, left ...string) {
		t.Helper()
		m := hopRequest("ACK", ruri, "c", "t", carrier)
		for _, r := range left {
			m.Add(sip.HdrRoute, r)
		}
		s.OnAck(&proxy.Ack{Node: s.Node, In: m, Out: m, PoppedRoutes: hopRoute(t, route)})
	}
	lan0, other0 := lan.Value(), other.Value()
	check := func(what string, wantLAN, wantOther uint64) {
		t.Helper()
		if got, gotOther := lan.Value()-lan0, other.Value()-other0; got != wantLAN || gotOther != wantOther {
			t.Errorf("%s: lan_refused %d, target_refused %d, want %d and %d", what, got, gotOther, wantLAN, wantOther)
		}
	}

	ack(";trunk=a", "sip:x@198.51.100.10:5060", "<sip:10.0.0.2:5060;lr>")
	check("a private address the Route names", 1, 0)
	out := logged.String()
	if !strings.Contains(out, hint) || !strings.Contains(out, "address=10.0.0.2 port=5060 transport=UDP") ||
		!strings.Contains(out, "method=ACK source="+carrier) || strings.Contains(out, noted) {
		t.Errorf("logged:\n%s\nwant the address refused and the hint, once", out)
	}
	// By Request-URI, from the carrier's side, within the minute: counted,
	// not logged again.
	ack(";term;ingress=a", "sip:x@[fd00::2]:5070;transport=tcp")
	check("a unique local address the Request-URI names", 2, 0)
	if n := strings.Count(logged.String(), hint); n != 1 {
		t.Errorf("logged %d times within a minute, want once:\n%s", n, logged.String())
	}
	// A minute later, it is logged again.
	s.lanWarned.Store(0)
	ack(";term;ingress=a", "sip:x@[fd00::2]:5070;transport=tcp")
	check("a unique local address, a minute later", 3, 0)
	if out := logged.String(); strings.Count(out, hint) != 2 || !strings.Contains(out, "address=fd00::2 port=5070 transport=TCP") || strings.Contains(out, noted) {
		t.Errorf("logged:\n%s\nwant the second address refused, and no other note", out)
	}

	// Refused for another reason: counted and noted as before.
	ack(";trunk=a", "sip:x@198.51.100.10:5060", "<sip:127.0.0.1:5432;lr>")
	check("loopback", 3, 1)
	if !strings.Contains(logged.String(), noted) {
		t.Errorf("logged:\n%s\nwant the refusal noted", logged.String())
	}
	ack(";trunk=a", "sip:x@198.51.100.10:5060", "<sip:0.0.0.0:9;lr>")
	check("no SIP server's address", 3, 2)
	if n := strings.Count(logged.String(), hint); n != 2 {
		t.Errorf("logged the hint %d times, want 2:\n%s", n, logged.String())
	}
}
