package proxy

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func ocResponse(via string) *sip.Message {
	m := &sip.Message{StatusCode: 200}
	m.Add(sip.HdrVia, via)
	m.Add(sip.HdrVia, "SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKclient")
	return m
}

// TestOverloadControl (RFC 7339): what a next hop asks for in our Via is
// kept for that next hop and obeyed for new requests only; a newer word
// replaces an older one and an older one arriving late is ignored; and
// this node asks a server that takes part for less when it has too much
// in hand, but never a sender it does not know to be a server.
func TestOverloadControl(t *testing.T) {
	o := &Overload{}
	hop := hopKey(transport.Target{Proto: "UDP", Addr: netip.MustParseAddrPort("198.51.100.7:5060")})
	other := hopKey(transport.Target{Proto: "UDP", Addr: netip.MustParseAddrPort("198.51.100.8:5060")})
	invite := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:+442079460000@carrier.example"}
	invite.Add(sip.HdrTo, "<sip:+442079460000@carrier.example>")
	held := func(h string, m *sip.Message) int {
		n := 0
		for i := 0; i < 2000; i++ {
			if o.hold(h, m) {
				n++
			}
		}
		return n
	}
	if held(hop, invite) != 0 {
		t.Fatal("requests were held back before anyone asked")
	}
	o.learn(hop, ocResponse(`SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKx;oc=40;oc-algo="loss";oc-validity=60000;oc-seq=100`))
	if n := held(hop, invite); n < 650 || n > 950 {
		t.Fatalf("asked to hold back 40%%: held %d of 2000", n)
	}
	if held(other, invite) != 0 {
		t.Fatal("one next hop's request for less was applied to another")
	}
	// Inside a call, and to the emergency services: always sent.
	bye := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:x@carrier.example"}
	reinvite := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:x@carrier.example"}
	reinvite.Add(sip.HdrTo, "<sip:x@carrier.example>;tag=abc")
	sos := &sip.Message{Method: sip.MethodInvite, RequestURI: "urn:service:sos"}
	sos.Add(sip.HdrTo, "<urn:service:sos>")
	if held(hop, bye)+held(hop, reinvite)+held(hop, sos) != 0 {
		t.Fatal("a request that must always go was held back")
	}
	// An older word arriving late changes nothing; a newer one does.
	o.learn(hop, ocResponse(`SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKx;oc=100;oc-algo="loss";oc-validity=60000;oc-seq=50`))
	if n := held(hop, invite); n > 950 {
		t.Fatalf("an older word was obeyed: held %d of 2000", n)
	}
	o.learn(hop, ocResponse(`SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKx;oc=0;oc-algo="loss";oc-validity=0;oc-seq=200`))
	if held(hop, invite) != 0 {
		t.Fatal("the next hop said it was well again and requests were still held back")
	}
	// A rate stands only as long as it says.
	o.learn(hop, ocResponse(`SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKx;oc=100;oc-validity=30;oc-seq=300`))
	time.Sleep(60 * time.Millisecond)
	if held(hop, invite) != 0 {
		t.Fatal("a rate outlived its validity")
	}
	// An algorithm this node does not run is not guessed at.
	o.learn(hop, ocResponse(`SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKx;oc=100;oc-algo="rate";oc-validity=60000;oc-seq=400`))
	if held(hop, invite) != 0 {
		t.Fatal("a rate of another algorithm was applied as a loss rate")
	}
	if shed, _ := o.Stats(); shed == 0 {
		t.Fatal("held requests were not counted")
	}

	// Asking for less.
	active := int64(50)
	srv := &Overload{MaxActive: 100, Active: func() int64 { return active }, Validity: 3 * time.Second,
		Peer: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("198.51.100.7") }}
	req := func(src, via string) *sip.Message {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:x@ims.example", Recv: &sip.RecvInfo{Src: netip.MustParseAddrPort(src)}}
		m.Add(sip.HdrVia, via)
		return m
	}
	const clientVia = "SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bKc;oc"
	ask := func(src, via string) string {
		r := req(src, via)
		resp := ocResponse(via)
		srv.ask(r, resp)
		return resp.First(sip.HdrVia)
	}
	if v := ask("198.51.100.7:5060", clientVia); v != clientVia {
		t.Fatalf("with little in hand nothing is asked: %q", v)
	}
	active = 400
	v := ask("198.51.100.7:5060", clientVia)
	if !strings.Contains(v, ";oc=75;") || !strings.Contains(v, `oc-algo="loss"`) || !strings.Contains(v, "oc-validity=3000") ||
		!strings.Contains(v, "oc-seq=") || !strings.Contains(v, "branch=z9hG4bKc") || strings.Count(v, ";oc;")+strings.Count(v, ";oc=") != 1 {
		t.Fatalf("with 400 in hand against 100: %q", v)
	}
	if v := ask("198.51.100.7:5060", "SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bKc"); strings.Contains(v, "oc") {
		t.Fatalf("a sender that does not take part was asked: %q", v)
	}
	if v := ask("203.0.113.50:5060", clientVia); v != clientVia {
		t.Fatalf("a sender that is not a known server was asked: %q", v)
	}
	if _, asked := srv.Stats(); asked != 1 {
		t.Fatalf("asked %d times, want 1", asked)
	}
}
