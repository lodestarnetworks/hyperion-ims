package scscf

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A fork went out through trunk a. Its caller withheld their identity, the
// carrier challenged once, and the 200 gave a Contact on a separate server.
// No live leg or media binding remains when the caller acknowledges it.
func TestLateTrunkAck(t *testing.T) {
	const (
		sender    = "198.51.100.137:5060"
		contact   = "sip:answer@192.0.2.44:5070"
		anonymous = "Anonymous <sip:anonymous@anonymous.invalid>;tag=caller"
		id        = "0123456789abcdef"
		route     = ";trunk=a;sleg=" + id
	)
	key := calls.Key("scscf", "hop-call", "orig-"+id)
	remember := func(s *SCSCF, target string, routes ...string) {
		in := hopRequest(sip.MethodInvite, "sip:bob@other.example", "caller", "", sender)
		in.Set(sip.HdrTo, "<sip:bob@other.example>")
		in.Set(sip.HdrPrivacy, "id")
		sent := in.Clone()
		sent.RequestURI = "sip:bob@198.51.100.10:5060"
		sent.Set(sip.HdrCSeq, "3 INVITE")
		sent.Set(sip.HdrFrom, anonymous)
		resp := sip.NewResponse(sent, 200, "OK", "peer")
		resp.Set(sip.HdrContact, "<"+target+">")
		resp.SetBody("application/sdp", []byte(relayOffer))
		for _, rr := range routes {
			resp.Add(sip.HdrRecordRoute, rr)
		}
		tl := &trunkLeg{Trunk: "a", FromTag: in.FromTag(), OrigFrom: in.Get(sip.HdrFrom), TrunkFrom: anonymous, CSeqOffset: 1, RequireRelay: true}
		s.rememberTrunkAck(key, in, sent, resp, tl, s.Cfg().Trunk("a"))
	}
	ack := func(s *SCSCF, target string) *proxy.Ack {
		m := hopRequest(sip.MethodAck, target, "caller", "peer", sender)
		m.Set(sip.HdrPServedUser, "<sip:alice@ims.example>")
		return &proxy.Ack{Node: s.Node, In: m, Out: m.Clone(), PoppedRoutes: hopRoute(t, route)}
	}

	s := newHopSCSCF(t)
	remember(s, contact)
	for _, tc := range []struct {
		name   string
		change func(*proxy.Ack)
	}{
		{"wrong From tag", func(a *proxy.Ack) { a.In.Set(sip.HdrFrom, "<sip:alice@ims.example>;tag=other") }},
		{"wrong To tag", func(a *proxy.Ack) { a.In.Set(sip.HdrTo, "<sip:bob@other.example>;tag=other") }},
		{"wrong Call-ID", func(a *proxy.Ack) { a.In.Set(sip.HdrCallID, "another-call") }},
		{"carrier sequence", func(a *proxy.Ack) { a.In.Set(sip.HdrCSeq, "3 ACK") }},
		{"outside the core", func(a *proxy.Ack) { a.In.Recv.Src = netip.MustParseAddrPort("192.0.2.80:5060") }},
		{"from the carrier", func(a *proxy.Ack) { a.In.Recv.Src = netip.MustParseAddrPort("198.51.100.10:5060") }},
		{"no local route", func(a *proxy.Ack) { a.PoppedRoutes = nil }},
		{"unnumbered leg", func(a *proxy.Ack) { a.PoppedRoutes = hopRoute(t, ";trunk=a") }},
		{"other leg", func(a *proxy.Ack) { a.PoppedRoutes = hopRoute(t, ";trunk=a;sleg=0123456789abcdee") }},
		{"other trunk", func(a *proxy.Ack) { a.PoppedRoutes = hopRoute(t, ";trunk=b;sleg="+id) }},
		{"extra Route", func(a *proxy.Ack) { a.In.Add(sip.HdrRoute, "<sip:192.0.2.67;lr>") }},
		{"other Contact", func(a *proxy.Ack) { a.In.RequestURI = "sip:answer@192.0.2.45:5070" }},
		{"other port", func(a *proxy.Ack) { a.In.RequestURI = "sip:answer@192.0.2.44:5071" }},
		{"other transport", func(a *proxy.Ack) { a.In.RequestURI += ";transport=tcp" }},
	} {
		a := ack(s, contact)
		tc.change(a)
		a.Out = a.In.Clone()
		if leg := s.lateTrunkAck(a); leg != nil || a.Out.Get(sip.HdrFrom) != a.In.Get(sip.HdrFrom) || a.Out.Get(sip.HdrCSeq) != a.In.Get(sip.HdrCSeq) {
			t.Errorf("%s: applied the old dialog's translation", tc.name)
		}
	}

	// A core takeover can change the address of the trusted previous hop.
	// Both ACKs need the same translation, even after the mismatches above.
	for _, src := range []string{sender, "198.51.100.138:5060"} {
		a := ack(s, contact)
		a.In.Recv.Src = netip.MustParseAddrPort(src)
		a.In.SetBody("application/sdp", []byte(relayOffer))
		a.Out = a.In.Clone()
		leg := s.lateTrunkAck(a)
		if leg == nil {
			t.Fatalf("missed the ACK from %s", src)
		}
		if a.Out.Get(sip.HdrCSeq) != "3 ACK" || a.Out.Get(sip.HdrFrom) != anonymous || strings.Contains(string(a.Out.Bytes()), "alice@ims.example") {
			t.Error("ACK lost the authenticated INVITE's CSeq or revealed the caller")
		}
		if body := string(a.Out.SDP()); !strings.Contains(body, "m=audio 0 ") || strings.Contains(body, "192.0.2.12") {
			t.Error("late ACK offered media after the required relay was released")
		}
		if a.In.Get(sip.HdrCSeq) != "2 ACK" || a.In.FromTag() != "caller" || string(a.In.SDP()) != relayOffer {
			t.Error("incoming ACK changed")
		}
		tg, code, reason := s.dialogHop(t.Context(), a.In, a.Out, a.PoppedRoutes, leg)
		if code != 0 || tg.Dst == nil || tg.Dst.Addr.String() != "192.0.2.44:5070" || tg.NextHop != "" {
			t.Errorf("ACK missed the carrier's Contact: %d %q dst %v next hop %q", code, reason, tg.Dst, tg.NextHop)
		}
		if _, live := s.Calls.Get(key); live {
			t.Fatal("late ACK reopened the call")
		}
	}

	s.Calls.Start(&calls.Call{Data: map[string]any{
		"trunk":             &trunkLeg{Trunk: "a", TrunkFrom: anonymous, CSeqOffset: 1, FromTag: "caller"},
		peerCallee + "peer": peerSide{Targets: []string{targetKey(contact)}},
	}, Key: key, CallID: "hop-call", Function: "scscf", Leg: "orig", FromTag: "caller", ToTag: "peer", Trunk: "a"})
	if s.lateTrunkAck(ack(s, contact)) != nil {
		t.Error("remembered translation took precedence over a live leg")
	}

	// Let a hang-up land between translation and next-hop resolution.
	crossing := ack(s, contact)
	live := s.ackForTrunk(crossing)
	s.Calls.End(key, 200, "OK", "caller")
	dest, status, _ := s.dialogHop(t.Context(), crossing.In, crossing.Out, crossing.PoppedRoutes, live)
	if status != 0 || dest.Dst == nil || dest.Dst.Addr.String() != "192.0.2.44:5070" || crossing.Out.Get(sip.HdrCSeq) != "3 ACK" {
		t.Error("hang-up lost the destination of an ACK already in flight")
	}

	// Reversing the carrier's response route set puts the nearest proxy first.
	s = newHopSCSCF(t)
	const near = "<sip:192.0.2.67;lr>"
	const far = "<sip:192.0.2.68;lr>"
	remember(s, contact, far, near)
	routed := ack(s, contact)
	if s.lateTrunkAck(routed) != nil {
		t.Error("accepted a missing carrier route")
	}
	routed.Out.Add(sip.HdrRoute, far)
	if s.lateTrunkAck(routed) != nil {
		t.Error("accepted the wrong next proxy")
	}
	routed.Out.Prepend(sip.HdrRoute, near)
	routedLeg := s.lateTrunkAck(routed)
	if routedLeg == nil {
		t.Fatal("missed carrier route set")
	}
	if s.peerTarget(routedLeg, routed.In, contact) {
		t.Error("routed Contact treated as a direct destination")
	}
	cfg := *s.Cfg()
	cfg.Routing.Trunks = append([]config.Trunk(nil), cfg.Routing.Trunks...)
	s.SetConfig(&cfg)
	if _, code, _ := s.dialogHop(t.Context(), routed.In, routed.Out, routed.PoppedRoutes, routedLeg); code != 403 {
		t.Error("translated ACK survived replacement of its trunk")
	}
	if s.lateTrunkAck(routed) != nil {
		t.Error("reused an answer from a previous configuration")
	}

	// Even a remembered Contact goes through the ordinary destination checks.
	const forbidden = "sip:answer@169.254.0.1:5070"
	s = newHopSCSCF(t)
	remember(s, forbidden)
	a := ack(s, forbidden)
	leg := s.lateTrunkAck(a)
	tg, code, reason := s.dialogHop(t.Context(), a.In, a.Out, a.PoppedRoutes, leg)
	if code != 0 || tg.Dst != nil || tg.NextHop != "sip:198.51.100.10:5060" {
		t.Errorf("link-local Contact: %d %q dst %v next hop %q, want the configured trunk", code, reason, tg.Dst, tg.NextHop)
	}
}

func TestLateAckLimits(t *testing.T) {
	cfg := config.Default()
	raw, err := cfg.Marshal()
	if err != nil || strings.Contains(string(raw), "max_late_acks") {
		t.Error("default configuration would require the new key on rollback")
	}
	cfg.SCSCF.MaxLateAcks = -1
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "max_late_acks") {
		t.Error("negative answer limit accepted")
	}

	var book lateAckBook
	now := time.Unix(1000, 0)
	first := lateAnswer{key: lateAckKey{to: "a"}, contact: "a", until: now.Add(time.Second)}
	second, third := first, first
	second.key.to = "b"
	third.key.to = "c"
	duplicate := first
	duplicate.contact = "other"
	duplicate.until = now.Add(time.Minute)
	if book.put(first, now, 2) || book.put(duplicate, now, 2) || book.put(second, now, 2) {
		t.Fatal("unexpected eviction")
	}
	if a := book.get(first.key, now); a == nil || a.contact != "a" || a.until != first.until {
		t.Fatal("duplicate replaced the original answer")
	}
	if !book.put(third, now, 2) || book.get(first.key, now) != nil || book.get(second.key, now) == nil || book.get(third.key, now) == nil {
		t.Fatal("wrong answer evicted")
	}
	if book.get(second.key, first.until) != nil {
		t.Error("expired entry returned before sweep")
	}
	book.sweep(first.until)
	if len(book.answers) != 0 || book.order.Len() != 0 {
		t.Error("expired entries retained")
	}
}
