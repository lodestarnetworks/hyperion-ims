package media

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// withMedia is a party's SDP with more media sections after its audio.
func withMedia(p *party, lines ...string) []byte {
	return append(p.sdp("sendrecv"), strings.Join(lines, "")...)
}

func ports(t *testing.T, body []byte) []int {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, m := range s.Media {
		out = append(out, m.Port)
	}
	return out
}

// An SDP with more streams than a call uses is refused before any port is
// taken.
func TestRelayRefusesTooManyStreams(t *testing.T) {
	r := relay(t)
	free := r.FreePorts()
	caller := newParty(t, "127.0.0.1", 0xA)
	var extra []string
	for i := range maxStreams {
		extra = append(extra, fmt.Sprintf("m=audio %d RTP/AVP 0\r\n", 20000+2*i))
	}
	_, err := r.Offer(context.Background(), SDP{Key: "k", FromCaller: true, Body: withMedia(caller, extra...)})
	if !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("%d streams: %v", maxStreams+1, err)
	}
	if r.FreePorts() != free {
		t.Fatalf("%d port pairs taken by a refused SDP", free-r.FreePorts())
	}
}

// Media the relay does not carry (MSRP, BFCP, data channels) is passed on
// unanchored, as the party wrote it, at the party's own address, and
// takes no relay ports; a stream it replaces ends like a refused one.
func TestRelayPassesOtherMedia(t *testing.T) {
	r := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.1"), Advertise: netip.MustParseAddr("198.51.100.7")})
	ctx := context.Background()
	free := r.FreePorts()
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	other := []string{"m=application 5070 UDP/BFCP *\r\na=floorctrl:c-s\r\n", "m=message 2855 TCP/MSRP *\r\na=path:msrp://127.0.0.1:2855/abc;tcp\r\n"}
	offer, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: withMedia(caller, append(other, "m=image 4000 udptl t38\r\n")...)})
	if err != nil {
		t.Fatal(err)
	}
	if got := ports(t, offer); len(got) != 4 || got[0] == 0 || got[1] != 5070 || got[2] != 2855 || got[3] == 0 || got[3] == 4000 {
		t.Fatalf("ports offered on: %v\n%s", got, offer)
	}
	if n := free - r.FreePorts(); n != 4 {
		t.Fatalf("%d port pairs for two streams", n)
	}
	s, err := sdp.Parse(offer)
	if err != nil {
		t.Fatal(err)
	}
	relayAddr, callerAddr := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("127.0.0.1")
	for i, want := range []netip.Addr{relayAddr, callerAddr, callerAddr, relayAddr} {
		if a, _ := s.Addr(s.Media[i]); a != want {
			t.Errorf("stream %d is at %v, want %v\n%s", i, a, want, offer)
		}
	}
	if !strings.Contains(string(offer), "a=path:msrp://127.0.0.1:2855/abc;tcp") || !strings.Contains(string(offer), "a=floorctrl:c-s") {
		t.Fatalf("lines passed on were changed:\n%s", offer)
	}
	// The answer takes MSRP and BFCP and refuses fax, which gives its
	// ports back.
	answer, err := r.Answer(ctx, SDP{Key: "k", Body: withMedia(callee, "m=application 5072 UDP/BFCP *\r\n", "m=message 2856 TCP/MSRP *\r\n", "m=image 0 udptl t38\r\n")})
	if err != nil {
		t.Fatal(err)
	}
	if got := ports(t, answer); len(got) != 4 || got[1] != 5072 || got[2] != 2856 || got[3] != 0 {
		t.Fatalf("ports answered on: %v\n%s", got, answer)
	}
	if n := free - r.FreePorts(); n != 2 {
		t.Fatalf("%d port pairs held after fax was refused, want 2", n)
	}
	// An audio stream that a later answer replaces with MSRP ends.
	if _, err := r.Offer(ctx, SDP{Key: "k2", FromCaller: true, Body: caller.sdp("sendrecv")}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Answer(ctx, SDP{Key: "k2", Body: []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=message 2856 TCP/MSRP *\r\n")}); err != nil {
		t.Fatal(err)
	}
	if n := free - r.FreePorts(); n != 2 {
		t.Fatalf("%d port pairs held, want the first call's 2", n)
	}
	// Lines passed on do not count towards the streams a call may have.
	var many []string
	for i := range maxStreams + 2 {
		many = append(many, fmt.Sprintf("m=message %d TCP/MSRP *\r\n", 2900+i))
	}
	if _, err := r.Offer(ctx, SDP{Key: "k3", FromCaller: true, Body: withMedia(caller, many...)}); err != nil {
		t.Fatalf("an offer with %d MSRP lines: %v", len(many), err)
	}
}

// A datagram that is not media neither is relayed nor teaches the relay
// where a party is: one from the party's address but another port (a
// SIP request, a DNS query) used to take the party's media until the
// party spoke.
func TestRelayNonMediaDoesNotLatch(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	other := newParty(t, "127.0.0.1", 0xC)
	toCallee, toCaller := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	other.write(t, toCallee, []byte("OPTIONS sip:a@example.com SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n\r\n"))
	deadline := time.Now().Add(2 * time.Second)
	for nonMediaDrops(r) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	exchange(t, caller, callee, toCallee, toCaller, 3)
	if !quiet(other, 200*time.Millisecond) {
		t.Fatal("the sender of a datagram that is not media got the call's media")
	}
	var src, non uint64
	for _, p := range r.Traffic() {
		src += p.SourceDrops
		non += p.NonMediaDrops
	}
	if src != 0 || non != 1 {
		t.Fatalf("%d source drops and %d not media, want 0 and 1", src, non)
	}
}

// A stream the final answer refuses (port 0) gives its ports back; one a
// provisional answer refuses waits for the final answer.
func TestRelayReleasesRefusedStream(t *testing.T) {
	r := relay(t)
	ctx := context.Background()
	free := r.FreePorts()
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	if _, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: withMedia(caller, "m=video 20000 RTP/AVP 96\r\n")}); err != nil {
		t.Fatal(err)
	}
	refused := withMedia(callee, "m=video 0 RTP/AVP 96\r\n")
	if _, err := r.Answer(ctx, SDP{Key: "k", Body: refused, Provisional: true}); err != nil {
		t.Fatal(err)
	}
	if n := free - r.FreePorts(); n != 4 {
		t.Fatalf("a provisional answer released ports: %d pairs held", n)
	}
	answer, err := r.Answer(ctx, SDP{Key: "k", Body: refused})
	if err != nil {
		t.Fatal(err)
	}
	if n := free - r.FreePorts(); n != 2 {
		t.Fatalf("%d port pairs held after video was refused, want 2", n)
	}
	// The audio stream goes on; the video line keeps its place.
	if got := ports(t, answer); len(got) != 2 || got[1] != 0 {
		t.Fatalf("answer ports %v", got)
	}
	toCallee := target(t, answer)
	caller.send(toCallee, false)
	if ssrc, _, ok := callee.recv(); !ok || ssrc != 0xA {
		t.Fatal("audio stopped with the refused video")
	}
	// Video offered again on the same line is a new stream.
	p := new(Reoffer)
	defer p.Finish(false)
	if _, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Reoffer: p, Body: withMedia(caller, "m=video 20000 RTP/AVP 96\r\n")}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Answer(ctx, SDP{Key: "k", Reoffer: p, Body: withMedia(callee, "m=video 20100 RTP/AVP 96\r\n")}); err != nil {
		t.Fatal(err)
	}
	p.Finish(true)
	if n := free - r.FreePorts(); n != 4 {
		t.Fatalf("%d port pairs held with video back, want 4", n)
	}
	// A re-offer's accepted answer refusing it ends it again.
	p2 := new(Reoffer)
	defer p2.Finish(false)
	if _, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Reoffer: p2, Body: withMedia(caller, "m=video 20000 RTP/AVP 96\r\n")}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Answer(ctx, SDP{Key: "k", Reoffer: p2, Body: refused}); err != nil {
		t.Fatal(err)
	}
	p2.Finish(true)
	if n := free - r.FreePorts(); n != 2 {
		t.Fatalf("%d port pairs held after the re-offer refused video, want 2", n)
	}
	r.mu.Lock()
	lines := len(r.sessions["k"].streams)
	r.mu.Unlock()
	if lines != 1 {
		t.Fatalf("%d streams, want the audio alone", lines)
	}
}

// An SDP refused part way (here a WebRTC section without its certificate)
// leaves none of the streams it made.
func TestRelayRefusedSDPLeavesNoStreams(t *testing.T) {
	r := relay(t)
	free := r.FreePorts()
	caller := newParty(t, "127.0.0.1", 0xA)
	_, err := r.Offer(context.Background(), SDP{Key: "k", FromCaller: true, Body: withMedia(caller,
		"m=video 20000 RTP/AVP 96\r\n", "m=video 20002 UDP/TLS/RTP/SAVPF 96\r\n")})
	if err == nil {
		t.Fatal("a WebRTC section without a fingerprint was taken")
	}
	if r.FreePorts() != free {
		t.Fatalf("a refused SDP kept %d port pairs", free-r.FreePorts())
	}
}

// Only media is relayed: RTP, RTCP and ZRTP, and anything on a fax
// (UDPTL) stream, whose packets have no header.
func TestRelayRelaysOnlyMedia(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	toCallee, _ := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	caller.send(toCallee, false) // the caller is learnt
	if _, _, ok := callee.recv(); !ok {
		t.Fatal("no RTP")
	}
	sip := []byte("OPTIONS sip:victim@example.com SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n\r\n")
	dns := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	for _, b := range [][]byte{sip, dns, {0x00, 0x01, 0x00, 0x00}} {
		if _, err := caller.conn.WriteToUDPAddrPort(b, toCallee); err != nil {
			t.Fatal(err)
		}
	}
	if !quiet(callee, 300*time.Millisecond) {
		t.Fatal("a datagram that is not media was relayed")
	}
	zrtp := make([]byte, 28)
	zrtp[0] = 0x10
	binary.BigEndian.PutUint32(zrtp[4:], 0x5a525450)
	copy(zrtp[12:], "Hello   ")
	if _, err := caller.conn.WriteToUDPAddrPort(zrtp, toCallee); err != nil {
		t.Fatal(err)
	}
	got := callee.recvRaw(time.Second)
	if !bytes.Equal(got, zrtp) {
		t.Fatalf("ZRTP not relayed: %x", got)
	}

	// T.38: the m-line becomes fax in a re-offer.
	fax := func(p *party) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=image %d udptl t38\r\na=T38FaxVersion:0\r\n", p.port()))
	}
	re := new(Reoffer)
	defer re.Finish(false)
	if _, err := r.Offer(context.Background(), SDP{Key: "k", FromCaller: true, Reoffer: re, Body: fax(caller)}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Answer(context.Background(), SDP{Key: "k", Reoffer: re, Body: fax(callee)}); err != nil {
		t.Fatal(err)
	}
	re.Finish(true)
	udptl := []byte{0x00, 0x05, 0x03, 0xc0, 0x01, 0x80, 0x00, 0x00}
	if _, err := caller.conn.WriteToUDPAddrPort(udptl, toCallee); err != nil {
		t.Fatal(err)
	}
	if got := callee.recvRaw(time.Second); !bytes.Equal(got, udptl) {
		t.Fatalf("UDPTL not relayed on a fax stream: %x", got)
	}
}

// An SDP naming this node's own services is not sent to.
func TestRelayRefusesOwnServices(t *testing.T) {
	r := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.1"), Advertise: netip.MustParseAddr("198.51.100.7")})
	if _, err := r.Offer(context.Background(), SDP{Key: "k", FromCaller: true, Body: sdpAt(netip.MustParseAddr("198.51.100.7"), 5060)}); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	if p := st.a[0].peer.Load(); p != nil {
		t.Fatalf("media would go to %v, this node's SIP port", p)
	}
	if p := st.a[1].peer.Load(); p != nil {
		t.Fatalf("RTCP would go to %v", p)
	}
}
