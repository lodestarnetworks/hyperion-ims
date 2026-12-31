package scscf

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

const relayOffer = "v=0\r\no=- 1 1 IN IP4 192.0.2.12\r\ns=-\r\nc=IN IP4 192.0.2.12\r\nt=0 0\r\nm=audio 41234 RTP/AVP 8\r\n"

func TestRelayBodyShape(t *testing.T) {
	plain := func(ct, body string) *sip.Message {
		m := new(sip.Message)
		m.SetBody(ct, []byte(body))
		return m
	}
	mixed := func(parts ...sip.Part) *sip.Message {
		m := new(sip.Message)
		m.SetParts(parts)
		return m
	}
	sdp := sip.Part{Type: "application/sdp", Body: []byte(relayOffer)}
	xml := sip.Part{Type: "application/vnd.3gpp.ims+xml", Body: []byte("<ims/>")}
	inner := mixed(sdp, xml)
	double := plain("application/sdp", relayOffer)
	double.Add(sip.HdrContentType, "application/sdp")
	broken := inner.Clone()
	broken.Body = broken.Body[:len(broken.Body)-6]
	multiType := sdp
	multiType.Headers = []sip.Header{{Name: "Content-Type", Value: "application/xml"}}
	encoded := sdp
	encoded.Headers = []sip.Header{{Name: "Content-Transfer-Encoding", Value: "base64"}}
	for _, tc := range []struct {
		name string
		m    *sip.Message
		want bool
	}{
		{"empty", new(sip.Message), true},
		{"plain", plain("Application/SDP; charset=UTF-8", relayOffer), true},
		{"mixed", inner, true},
		{"xml-first", mixed(xml, sdp), true},
		{"duplicate", mixed(sdp, sdp), false},
		{"double-content-type", double, false},
		{"ambiguous-part", mixed(xml, multiType), false},
		{"encoded", mixed(xml, encoded), false},
		{"nested", mixed(sdp, sip.Part{Type: inner.Get(sip.HdrContentType), Body: inner.Body}), false},
		{"xml-only", mixed(xml, xml), false},
		{"malformed", broken, false},
		{"empty-sdp-part", mixed(xml, sip.Part{Type: "application/sdp"}), false},
		{"missing-type", plain("", relayOffer), false},
		{"bad-sdp", plain("application/sdp", "not an offer"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validRelayBody(tc.m); got != tc.want {
				t.Fatalf("validRelayBody = %v, want %v", got, tc.want)
			}
			if tc.want && len(tc.m.Body) > 0 && string(tc.m.SDP()) != relayOffer {
				t.Fatal("accepted SDP cannot be extracted by the SIP layer")
			}
		})
	}
}

// A backup with no requirement in its own configuration inherited it
// from another trunk on the route. Carry the decision across a replica,
// including across a JSON round-trip. No local anchor exists on adoption.
func TestRequiredRelayReplica(t *testing.T) {
	s := newHopSCSCF(t)
	key := calls.Key("scscf", "hop-call", "orig")
	data, err := json.Marshal(&TrunkLeg{Trunk: "c", FromTag: "caller", RequireRelay: true})
	if err != nil {
		t.Fatal(err)
	}
	var tl TrunkLeg
	if err := json.Unmarshal(data, &tl); err != nil {
		t.Fatal(err)
	}
	s.ReplicaDialog = func(k string) (SharedLeg, bool) {
		return SharedLeg{Trunk: &tl, Call: calls.Call{Key: key, CallID: "hop-call", Function: "scscf", Leg: "orig", FromTag: "caller",
			ToTag: "peer", State: "answered", Trunk: "c"}}, k == key
	}
	makeMsg := func(method string) *sip.Message {
		return hopRequest(method, "sip:bob@198.51.100.30", "caller", "peer", "198.51.100.137:5060")
	}
	ack := makeMsg(sip.MethodAck)
	ack.SetBody("application/sdp", []byte(relayOffer))
	a := &proxy.Ack{Node: s.Node, In: ack, Out: ack.Clone(), PoppedRoutes: hopRoute(t, ";trunk=c")}
	if leg := s.ackForTrunk(a); leg == nil || leg.key != key {
		t.Fatal("dialog not adopted")
	}
	if body := string(a.Out.SDP()); !strings.Contains(body, "m=audio 0 ") || strings.Contains(body, "192.0.2.12") {
		t.Fatalf("unbound ACK media was not declined: %s", body)
	}
	if string(ack.SDP()) != relayOffer {
		t.Fatal("incoming ACK mutated")
	}
	leg, ok := s.Calls.Get(key)
	if !ok || s.MediaLegOf(key) != nil {
		t.Fatal("expected adopted leg without a media binding")
	}
	// The bodyless session refresh can still pass, but a provisional
	// response to it must not introduce a new direct media path.
	update := makeMsg(sip.MethodUpdate)
	r := &proxy.Request{In: update, Out: update.Clone(), Node: s.Node, Ctx: context.Background(), PoppedRoutes: a.PoppedRoutes}
	if !s.trunkDialogMedia(r, leg, key, true) {
		t.Fatal("bodyless UPDATE rejected")
	}
	early := sip.NewResponse(update, 183, "Session Progress", "peer")
	early.SetBody("application/sdp", []byte(relayOffer))
	if r.OnReply(nil, early) {
		t.Fatal("unbound response SDP was passed on")
	}
	for _, method := range []string{sip.MethodInvite, sip.MethodUpdate, sip.MethodPrack} {
		m := makeMsg(method)
		m.SetBody("application/sdp", []byte(relayOffer))
		if s.reanchorMessage(r.Ctx, nil, true, true, m, netip.Addr{}) {
			t.Errorf("unbound %s offer was accepted", method)
		}
		if !s.reanchorMessage(r.Ctx, nil, false, true, m, netip.Addr{}) {
			t.Errorf("legacy %s behaviour changed", method)
		}
	}
	if s.reanchorMessage(r.Ctx, nil, true, true, makeMsg(sip.MethodInvite), netip.Addr{}) {
		t.Fatal("offerless re-INVITE could solicit an unanchored answer")
	}
	bye := makeMsg(sip.MethodBye)
	bye.SetBody("application/sdp", []byte(relayOffer))
	failure := sip.NewResponse(update, 488, "Not Acceptable Here", "peer")
	failure.SetBody("application/sdp", []byte(relayOffer))
	for _, m := range []*sip.Message{bye, failure} {
		if !s.reanchorMessage(r.Ctx, nil, true, true, m, netip.Addr{}) || len(m.Body) != 0 {
			t.Fatal("BYE or failure must pass without SDP")
		}
	}
	info := makeMsg(sip.MethodInfo)
	info.SetBody("application/dtmf-relay", []byte("Signal=1\r\nDuration=160\r\n"))
	if !s.reanchorMessage(r.Ctx, nil, true, true, info, netip.Addr{}) || len(info.Body) == 0 {
		t.Fatal("DTMF INFO changed")
	}
	if got := s.M.RelayRejected.With("dialog", "unavailable").Value(); got != 6 {
		t.Fatalf("unavailable rejection count %v, want 6", got)
	}
	if live, ok := s.Calls.Get(key); !ok || live != leg {
		t.Fatal("failed media change ended the established dialog")
	}
}

func TestRequiredRelayUntracked(t *testing.T) {
	s := newHopSCSCF(t)
	cfg := s.Cfg()
	cfg.Trunk("c").RequireMediaRelay = true
	for _, tc := range []struct {
		route   string
		decline bool
	}{
		{";trunk=c", true},
		{";trunk=a", false},
		{";ingress=c", false},
	} {
		ack := hopRequest(sip.MethodAck, "sip:bob@198.51.100.30", "caller", "peer", "198.51.100.137:5060")
		ack.SetBody("application/sdp", []byte(relayOffer))
		a := &proxy.Ack{Node: s.Node, In: ack, Out: ack.Clone(), PoppedRoutes: hopRoute(t, tc.route)}
		if s.ackForTrunk(a) != nil {
			t.Fatal("untracked ACK created a call")
		}
		if declined := strings.Contains(string(a.Out.SDP()), "m=audio 0 "); declined != tc.decline {
			t.Errorf("%s: declined %v, want %v", tc.route, declined, tc.decline)
		}
	}
}

// FuzzRelayBody keeps the envelope validator and the SIP rewriter in
// agreement about which media body will be forwarded to the relay.
func FuzzRelayBody(f *testing.F) {
	f.Add("application/sdp", relayOffer)
	f.Add("multipart/mixed;boundary=m", "--m\r\nContent-Type: application/sdp\r\n\r\n"+relayOffer+"\r\n--m--\r\n")
	f.Add("multipart/mixed;boundary=m", "--m\r\nContent-Type: application/sdp\r\n\r\n")
	f.Fuzz(func(t *testing.T, ct, body string) {
		if len(body) > 65536 || len(ct) > 1024 {
			return
		}
		m := &sip.Message{Method: sip.MethodInvite}
		m.SetBody(ct, []byte(body))
		if len(body) > 0 && validRelayBody(m) && len(m.SDP()) == 0 {
			t.Fatal("accepted a body without extractable media")
		}
	})
}
