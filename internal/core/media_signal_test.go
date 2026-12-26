package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestSignalOf: only a message that came straight from a party says where
// that party is; one built here or handed over by the core does not.
func TestSignalOf(t *testing.T) {
	eng := &proxy.Engine{}
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")})
	e := &Env{Engine: eng}
	from := func(src string, loopback bool) *sip.Message {
		return &sip.Message{Method: sip.MethodInvite, Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src), Loopback: loopback}}
	}
	for _, tc := range []struct {
		name string
		m    *sip.Message
		want string // "" for the zero address
	}{
		{"no message", nil, ""},
		{"built here", &sip.Message{Method: sip.MethodInvite}, ""},
		{"handed over in memory", from("198.51.100.9:5060", true), ""},
		{"from a node of the core", from("192.0.2.2:6060", false), ""},
		{"from a phone behind NAT", from("203.0.113.7:51234", false), "203.0.113.7"},
		{"v4-mapped on a dual-stack socket", from("[::ffff:203.0.113.7]:51234", false), "203.0.113.7"},
		{"from a handset on IPv6", from("[2001:db8::7]:5060", false), "2001:db8::7"},
	} {
		got := e.SignalOf(tc.m)
		if tc.want == "" && got.IsValid() || tc.want != "" && got != netip.MustParseAddr(tc.want) {
			t.Errorf("%s: SignalOf = %v, want %q", tc.name, got, tc.want)
		}
	}
	if got := (&Env{}).SignalOf(from("203.0.113.7:51234", false)); got.IsValid() {
		t.Errorf("with no SIP engine to tell the core apart, SignalOf = %v", got)
	}
}

// relayEnv is an Env with the built-in relay on loopback, under the
// default media policy (learn: sdp), as a lab or a test reaches it.
func relayEnv(t *testing.T) *Env {
	t.Helper()
	r, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 44100, 44199, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range r.Sessions() {
			_, _ = r.Delete(context.Background(), s.Key)
		}
	})
	eng := &proxy.Engine{}
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	e := &Env{Engine: eng, M: NewMetrics(), Calls: calls.NewTable(10, ""), Log: slog.New(slog.DiscardHandler)}
	e.cfg.Store(&config.Config{})
	e.SetAnchors(map[string]media.Anchor{"builtin": r})
	return e
}

// leg starts a call and anchors its media.
func leg(t *testing.T, e *Env, key, callID string) *MediaLeg {
	t.Helper()
	e.Calls.Start(&calls.Call{Key: key, CallID: callID, FromTag: "caller-tag"})
	ml := e.AnchorLeg("builtin", key, callID, "caller-tag", MediaOptions{})
	if ml == nil {
		t.Fatal("the call's media was not anchored")
	}
	return ml
}

func audioSDP(ip string, port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n"+
		"a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n", ip, ip, port))
}

// relayAt is where an SDP the relay wrote has its party send.
func relayAt(t *testing.T, body []byte) netip.AddrPort {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		t.Fatalf("bad SDP %v:\n%s", err, body)
	}
	a, _ := s.Addr(s.Media[0])
	return netip.AddrPortFrom(a, uint16(s.Media[0].Port))
}

// rtpPeer is an RTP socket: a phone, a far end, or a third host.
type rtpPeer struct {
	conn *net.UDPConn
	ssrc uint32
	seq  uint16
}

func newRTPPeer(t *testing.T, ip string, ssrc uint32) *rtpPeer {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	return &rtpPeer{conn: c, ssrc: ssrc}
}

func (p *rtpPeer) port() int { return p.conn.LocalAddr().(*net.UDPAddr).Port }

func (p *rtpPeer) send(t *testing.T, to netip.AddrPort) {
	t.Helper()
	pkt := make([]byte, 12+160)
	pkt[0] = 0x80 // RTP version 2, PCMU
	p.seq++
	binary.BigEndian.PutUint16(pkt[2:], p.seq)
	binary.BigEndian.PutUint32(pkt[4:], uint32(p.seq)*160)
	binary.BigEndian.PutUint32(pkt[8:], p.ssrc)
	if _, err := p.conn.WriteToUDPAddrPort(pkt, to); err != nil {
		t.Fatal(err)
	}
}

// recv is the SSRC of the next packet to reach the peer and where it came from.
func (p *rtpPeer) recv(wait time.Duration) (uint32, netip.AddrPort, bool) {
	buf := make([]byte, 2048)
	_ = p.conn.SetReadDeadline(time.Now().Add(wait))
	n, from, err := p.conn.ReadFromUDPAddrPort(buf)
	if err != nil || n < 12 {
		return 0, netip.AddrPort{}, false
	}
	return binary.BigEndian.Uint32(buf[8:]), from, true
}

// TestPassFromPhoneBehindNAT: a phone behind a home router writes its
// private address in its SDP (192.168.1.20:4000) and sends its SIP and its
// RTP from the router's public address, from other ports (127.0.0.3 here).
// Under the default policy the relay takes its media from where its SIP
// came from: two-way audio. A third host that reaches the phone's relay
// port first is neither relayed nor learnt. Told nothing of where the
// phone signals from, the relay keeps refusing what does not come from the
// SDP's address (RTP Bleed).
func TestPassFromPhoneBehindNAT(t *testing.T) {
	e := relayEnv(t)
	ctx := context.Background()
	// The phone's INVITE came from its router; the far end's answer was
	// handed over by another function of the core.
	invite := &sip.Message{Method: sip.MethodInvite, Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.3:51234")}}
	ok := &sip.Message{StatusCode: 200, Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:26060"), Loopback: true}}
	natted := audioSDP("192.168.1.20", 4000)

	t.Run("signalling address known", func(t *testing.T) {
		phone, far, stranger := newRTPPeer(t, "127.0.0.3", 0xA), newRTPPeer(t, "127.0.0.1", 0xB), newRTPPeer(t, "127.0.0.4", 0xE)
		ml := leg(t, e, calls.Key("accounts", "nat-1", "o"), "nat-1")
		offer, err := ml.PassFrom(ctx, SDPOffer, true, "caller-tag", natted, e.SignalOf(invite))
		if err != nil {
			t.Fatal(err)
		}
		answer, err := ml.PassFrom(ctx, SDPAnswer, false, "callee-tag", audioSDP("127.0.0.1", far.port()), e.SignalOf(ok))
		if err != nil {
			t.Fatal(err)
		}
		farSendsTo, phoneSendsTo := relayAt(t, offer), relayAt(t, answer)
		for range 3 {
			stranger.send(t, phoneSendsTo)
		}
		if ssrc, _, got := far.recv(200 * time.Millisecond); got {
			t.Fatalf("a third host's packet (ssrc %x) was relayed before the phone spoke", ssrc)
		}
		for i := range 3 {
			phone.send(t, phoneSendsTo)
			if ssrc, _, got := far.recv(time.Second); !got || ssrc != phone.ssrc {
				t.Fatalf("packet %d from the phone behind NAT did not reach the far end (ssrc %x, %v)", i, ssrc, got)
			}
			far.send(t, farSendsTo)
			if ssrc, src, got := phone.recv(time.Second); !got || ssrc != far.ssrc || src != phoneSendsTo {
				t.Fatalf("packet %d from the far end did not reach the phone behind NAT (ssrc %x from %v, %v)", i, ssrc, src, got)
			}
		}
		stranger.send(t, phoneSendsTo)
		if ssrc, _, got := far.recv(200 * time.Millisecond); got {
			t.Fatalf("a third host's packet (ssrc %x) was relayed once the phone was learnt", ssrc)
		}
		if _, _, got := stranger.recv(200 * time.Millisecond); got {
			t.Fatal("the third host received the call's media")
		}
	})

	t.Run("signalling address not known", func(t *testing.T) {
		phone, far := newRTPPeer(t, "127.0.0.3", 0xA), newRTPPeer(t, "127.0.0.1", 0xB)
		ml := leg(t, e, calls.Key("accounts", "nat-2", "o"), "nat-2")
		if _, err := ml.Pass(ctx, SDPOffer, true, "caller-tag", natted); err != nil {
			t.Fatal(err)
		}
		answer, err := ml.PassFrom(ctx, SDPAnswer, false, "callee-tag", audioSDP("127.0.0.1", far.port()), e.SignalOf(ok))
		if err != nil {
			t.Fatal(err)
		}
		// The far end stays silent: what it sent would go to the
		// phone's private address.
		phone.send(t, relayAt(t, answer))
		if ssrc, _, got := far.recv(300 * time.Millisecond); got {
			t.Fatalf("a packet (ssrc %x) from neither the SDP's address nor a known signalling address was relayed", ssrc)
		}
	})
}

// manyStreams is an offer with n audio streams.
func manyStreams(n int) []byte {
	var b strings.Builder
	b.WriteString("v=0\r\no=- 1 1 IN IP4 198.51.100.20\r\ns=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\n")
	for i := range n {
		fmt.Fprintf(&b, "m=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n", 40000+2*i)
	}
	return []byte(b.String())
}

// TestTooLarge: an offer with more streams than the relay carries for a
// call, or beyond the SDP parser's limits, is refused as too large and
// gets no relay ports; failures of the relay itself are not that.
func TestTooLarge(t *testing.T) {
	e := relayEnv(t)
	ctx := context.Background()
	ml := leg(t, e, calls.Key("pcscf", "big", "orig"), "big")
	for _, n := range []int{9, sdp.MaxMedia + 1} {
		if _, err := ml.PassFrom(ctx, SDPOffer, true, "caller-tag", manyStreams(n), netip.Addr{}); !TooLarge(err) {
			t.Errorf("an offer with %d streams: %v, want it refused as too large", n, err)
		}
	}
	for _, s := range e.Anchor("builtin").Sessions() {
		if s.Key == calls.Key("pcscf", "big", "orig") && s.Streams > 0 {
			t.Errorf("a refused offer holds relay ports: %+v", s)
		}
	}
	if _, err := ml.PassFrom(ctx, SDPOffer, true, "caller-tag", manyStreams(2), netip.Addr{}); err != nil {
		t.Fatalf("an offer with two streams after the refusals: %v", err)
	}
	if !TooLarge(fmt.Errorf("anchoring: %w", sdp.ErrLimit)) {
		t.Error("a wrapped parser limit is not too large")
	}
	for _, err := range []error{nil, media.ErrNoPorts, media.ErrNoCodec, sdp.ErrSDP, errors.New("rtpengine: timeout")} {
		if TooLarge(err) {
			t.Errorf("%v taken as too large", err)
		}
	}
}

// TestUnanchoredOncePerLeg: media that goes on without the relay because
// anchoring failed is counted and logged once per call leg, including the
// leg's in-dialog offers.
func TestUnanchoredOncePerLeg(t *testing.T) {
	e := relayEnv(t)
	var logs bytes.Buffer
	e.Log = slog.New(slog.NewTextHandler(&logs, nil))
	ml := leg(t, e, calls.Key("accounts", "open", "t"), "open")
	ml.Unanchored(nil)
	ml.Unanchored(fmt.Errorf("allocate: %w", media.ErrNoPorts))
	ml.Unanchored(errors.New("again"))
	reinvite := &sip.Message{Method: sip.MethodInvite}
	reinvite.SetBody("application/sdp", audioSDP("198.51.100.20", 40000))
	tx := ml.ForDialog(&proxy.Request{In: reinvite, Out: reinvite.Clone()})
	if tx == ml {
		t.Fatal("a re-INVITE with an offer got no negotiation of its own")
	}
	tx.Unanchored(sdp.ErrSDP)
	other := leg(t, e, calls.Key("scscf", "open", "trunk"), "open")
	other.Unanchored(errors.New("rtpengine: timeout"))

	var b strings.Builder
	e.M.Reg.WriteProm(&b)
	text := b.String()
	for _, want := range []string{
		`ims_media_unanchored_total{function="accounts",reason="no_ports"} 1`,
		`ims_media_unanchored_total{function="scscf",reason="error"} 1`,
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(text, `function="accounts",reason="error"`) || strings.Contains(text, `reason="sdp"`) {
		t.Errorf("a leg was counted twice:\n%s", text)
	}
	if n := strings.Count(logs.String(), "media anchoring failed"); n != 2 {
		t.Errorf("%d log lines for two legs:\n%s", n, logs.String())
	}
}
