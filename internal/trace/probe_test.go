package trace

import (
	"net/netip"
	"strings"
	"testing"
)

// TestProbesNotTraced: the node's own liveness probes, and their answers,
// are not kept, whichever of its addresses they use. A message from
// elsewhere is kept even with a probe's Call-ID, and one with a Call-ID
// that merely looks like one is kept too.
func TestProbesNotTraced(t *testing.T) {
	probe := func(callID string) []byte {
		return []byte("OPTIONS sip:192.0.2.10:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:40000;branch=z9hG4bK1;rport\r\n" +
			"Call-ID: " + callID + "\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
	}
	id := ProbeCallID()
	if !IsProbe(id) || IsProbe("x"+id) || ProbeCallID() == id {
		t.Fatalf("probe Call-IDs: %q", id)
	}
	if IsProbe(strings.Repeat("0", 32) + "." + id[33:]) {
		t.Fatal("a Call-ID of the probes' shape is taken for one")
	}
	node, lo := netip.MustParseAddrPort("192.0.2.10:5060"), netip.MustParseAddrPort("127.0.0.1:5060")
	b := NewBuffer(16, false)
	b.Capture(false, "UDP", node, netip.MustParseAddrPort("192.0.2.10:40000"), probe(id))
	b.Capture(true, "UDP", node, netip.MustParseAddrPort("192.0.2.10:40000"), probe(id))
	b.Capture(false, "UDP", lo, netip.MustParseAddrPort("127.0.0.1:40000"), probe(id))
	b.Capture(false, "UDP", netip.MustParseAddrPort("[::ffff:192.0.2.10]:5060"), netip.MustParseAddrPort("192.0.2.10:40000"), probe(id))
	if es := b.Recent(Filter{Limit: 16}); len(es) != 0 {
		t.Fatalf("%d probe messages traced", len(es))
	}
	b.Capture(false, "UDP", node, netip.MustParseAddrPort("198.51.100.7:5060"), probe(id))
	b.Capture(false, "UDP", node, netip.MustParseAddrPort("127.0.0.1:40000"), probe("liveness-1"))
	if es := b.Recent(Filter{Limit: 16}); len(es) != 2 {
		t.Fatalf("%d messages traced, want the one from elsewhere and the one that is not a probe", len(es))
	}
}
