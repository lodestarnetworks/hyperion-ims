package accounts

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func sdpPCMU(ip string, port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n"+
		"a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n", ip, ip, port))
}

// sdpMediaAddr is where an SDP has its media sent.
func sdpMediaAddr(t *testing.T, body []byte) netip.AddrPort {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		t.Fatalf("bad SDP %v:\n%s", err, body)
	}
	a, _ := s.Addr(s.Media[0])
	return netip.AddrPortFrom(a, uint16(s.Media[0].Port))
}

func rtpConn(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// rtpOneWay sends an RTP packet with ssrc from one socket to the relay
// and reports whether the other socket receives it.
func rtpOneWay(t *testing.T, from, to *net.UDPConn, relay netip.AddrPort, ssrc uint32, seq uint16) bool {
	t.Helper()
	p := make([]byte, 12+160)
	p[0] = 0x80 // version 2, PCMU
	binary.BigEndian.PutUint16(p[2:], seq)
	binary.BigEndian.PutUint32(p[4:], uint32(seq)*160)
	binary.BigEndian.PutUint32(p[8:], ssrc)
	if _, err := from.WriteToUDPAddrPort(p, relay); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = to.SetReadDeadline(time.Now().Add(time.Second))
	n, err := to.Read(buf)
	return err == nil && n >= 12 && binary.BigEndian.Uint32(buf[8:]) == ssrc
}

// TestAckAnswerFromPhoneBehindNAT: a phone behind NAT that called with no
// offer answers the far end's offer in its ACK, with its private address
// (192.168.1.20:4000), and sends its RTP from where its SIP comes from
// (127.0.0.3 here). The ACK pops two Record-Route entries of the call's
// leg (doubled across two listeners): the leg takes the answer once, with
// the phone's signalling address, and the call has audio both ways.
func TestAckAnswerFromPhoneBehindNAT(t *testing.T) {
	relay, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 44200, 44299, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range relay.Sessions() {
			_, _ = relay.Delete(context.Background(), s.Key)
		}
	})
	cfg := &config.Config{}
	cfg.ApplyDefaults()
	eng := &proxy.Engine{}
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	env := core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, nil, calls.NewTable(10, ""))
	env.SetAnchors(map[string]media.Anchor{"builtin": relay})
	a, err := New(env, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	phone, far := rtpConn(t, "127.0.0.3"), rtpConn(t, "127.0.0.1")
	const callID = "late-offer@test"
	key := calls.Key("accounts", callID, "o")
	a.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "orig", FromTag: "phone-tag"})
	ml := a.AnchorLeg("builtin", key, callID, "phone-tag", core.MediaOptions{})
	if ml == nil {
		t.Fatal("the call's media was not anchored")
	}
	// The far end's offer, in the 200 to the phone's INVITE with no SDP,
	// handed over by the core.
	toPhone, err := ml.PassFrom(context.Background(), core.SDPOffer, false, "far-tag", sdpPCMU("127.0.0.1", far.LocalAddr().(*net.UDPAddr).Port), netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	ack := &sip.Message{Method: sip.MethodAck, RequestURI: "sip:far@127.0.0.1",
		Headers: []sip.Header{{Name: sip.HdrFrom, Value: "<sip:desk@voice.example>;tag=phone-tag"}, {Name: sip.HdrTo, Value: "<sip:far@voice.example>;tag=far-tag"},
			{Name: sip.HdrCallID, Value: callID}, {Name: sip.HdrCSeq, Value: "1 ACK"}},
		Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.3:5062")}}
	ack.SetBody("application/sdp", sdpPCMU("192.168.1.20", 4000))
	var popped []sip.Addr
	for _, rr := range []string{"<sip:192.0.2.4:5060;lr;acc=o>", "<sip:127.0.0.1:5060;lr;acc=o>"} {
		p, err := sip.ParseAddr(rr)
		if err != nil {
			t.Fatal(err)
		}
		popped = append(popped, p)
	}
	pa := &proxy.Ack{In: ack, Out: ack.Clone(), PoppedRoutes: popped}
	a.ackAnswer(pa)
	toFar := pa.Out.SDP()
	if got := sdpMediaAddr(t, toFar); got.Addr() != netip.MustParseAddr("127.0.0.1") || got.Port() < 44200 || got.Port() > 44299 {
		t.Fatalf("the answer to the far end does not name the relay:\n%s", toFar)
	}
	// The phone speaks first: until it does, the relay knows only its
	// private address to send to.
	for i := range 3 {
		if !rtpOneWay(t, phone, far, sdpMediaAddr(t, toPhone), 0xA, uint16(i)) {
			t.Fatalf("packet %d from the phone behind NAT did not reach the far end", i)
		}
		if !rtpOneWay(t, far, phone, sdpMediaAddr(t, toFar), 0xB, uint16(i)) {
			t.Fatalf("packet %d from the far end did not reach the phone behind NAT", i)
		}
	}
}
