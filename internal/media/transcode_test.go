package media

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

func init() {
	if d := os.Getenv("HYPERION_CODEC_DIR"); d != "" {
		codec.SetLibraryDirs(strings.Split(d, ":"))
	}
}

// endpoint is a handset or trunk with one codec.
type endpoint struct {
	t     *testing.T
	conn  *net.UDPConn
	name  string // codec
	pt    int
	clock int
	fmtp  string
	tePT  int // telephone-event payload type (0: none)
	teClk int
	c     codec.Codec
	seq   uint16
	ts    uint32
}

func newEndpoint(t *testing.T, name string, pt, clock int, fmtp string, tePT, teClk int) *endpoint {
	t.Helper()
	if _, ok := codec.Lookup(name); !ok {
		t.Skipf("%s not available here", name)
	}
	c, err := codec.New(codec.Format{Name: name, ClockRate: clock, Fmtp: fmtp})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &endpoint{t: t, conn: conn, name: name, pt: pt, clock: clock, fmtp: fmtp, tePT: tePT, teClk: teClk, c: c, seq: 100, ts: 1000}
}

func (e *endpoint) sdp() []byte {
	port := e.conn.LocalAddr().(*net.UDPAddr).Port
	formats := fmt.Sprint(e.pt)
	lines := fmt.Sprintf("a=rtpmap:%d %s/%d\r\n", e.pt, rtpName(e.name), e.clock)
	if e.name == "OPUS" {
		lines = fmt.Sprintf("a=rtpmap:%d opus/48000/2\r\n", e.pt)
	}
	if e.fmtp != "" {
		lines += fmt.Sprintf("a=fmtp:%d %s\r\n", e.pt, e.fmtp)
	}
	if e.tePT != 0 {
		formats += fmt.Sprint(" ", e.tePT)
		lines += fmt.Sprintf("a=rtpmap:%d telephone-event/%d\r\na=fmtp:%d 0-15\r\n", e.tePT, e.teClk, e.tePT)
	}
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP %s\r\n%sa=ptime:20\r\na=sendrecv\r\n",
		port, formats, lines))
}

// sendTone sends n packets of 20 ms of a tone.
func (e *endpoint) sendTone(to netip.AddrPort, hz, packets int) {
	rate := e.c.SampleRate()
	per := rate / 50
	for i := 0; i < packets; i++ {
		pcm := make([]int16, per)
		for j := range pcm {
			pcm[j] = int16(8000 * math.Sin(2*math.Pi*float64(hz)*float64(i*per+j)/float64(rate)))
		}
		payload, err := e.c.Encode(pcm)
		if err != nil {
			e.t.Fatal(err)
		}
		e.send(to, uint8(e.pt), payload, false)
		e.ts += uint32(per * e.clock / rate)
	}
}

func (e *endpoint) send(to netip.AddrPort, pt uint8, payload []byte, marker bool) {
	p := make([]byte, 12+len(payload))
	p[0], p[1] = 0x80, pt
	if marker {
		p[1] |= 0x80
	}
	binary.BigEndian.PutUint16(p[2:], e.seq)
	binary.BigEndian.PutUint32(p[4:], e.ts)
	binary.BigEndian.PutUint32(p[8:], 0xC0DE)
	copy(p[12:], payload)
	e.seq++
	if _, err := e.conn.WriteToUDPAddrPort(p, to); err != nil {
		e.t.Fatal(err)
	}
}

// receive collects packets for a while: decoded audio of its own codec and
// any DTMF events.
func (e *endpoint) receive(wait time.Duration) (pcm []int16, pts map[int]int, events [][]byte, raw [][]byte) {
	pts = map[int]int{}
	buf := make([]byte, 2048)
	deadline := time.Now().Add(wait)
	for {
		_ = e.conn.SetReadDeadline(deadline)
		n, _, err := e.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		p := append([]byte(nil), buf[:n]...)
		raw = append(raw, p)
		pt := int(p[1] & 0x7F)
		pts[pt]++
		switch pt {
		case e.pt:
			pcm, _ = e.c.Decode(p[12:], pcm)
		case e.tePT:
			events = append(events, p)
		}
	}
}

func share(s []int16, rate, hz int) float64 {
	k := 2 * math.Cos(2*math.Pi*float64(hz)/float64(rate))
	var s1, s2, total float64
	for _, v := range s {
		x := float64(v)
		s0 := x + k*s1 - s2
		s2, s1 = s1, s0
		total += x * x
	}
	if total == 0 {
		return 0
	}
	return 2 * (s1*s1 + s2*s2 - k*s1*s2) / (float64(len(s)) * total)
}

// call sets up a transcoding anchoring between two endpoints and returns
// where each sends its media: the caller to the address in the answer it
// received, the callee to the one in the offer.
func call(t *testing.T, r *Relay, caller, callee *endpoint, d SDP) (callerSendsTo, calleeSendsTo netip.AddrPort, offer, answer []byte) {
	t.Helper()
	ctx := context.Background()
	d.Key, d.FromCaller, d.Body = "t", true, caller.sdp()
	offer, err := r.Offer(ctx, d)
	if err != nil {
		t.Fatalf("offer: %v", err)
	}
	d.FromCaller, d.Body = false, callee.sdp()
	answer, err = r.Answer(ctx, d)
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	return target(t, answer), target(t, offer), offer, answer
}

func formatsOf(t *testing.T, body []byte) []string {
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		t.Fatalf("bad SDP: %v", err)
	}
	var out []string
	for _, c := range s.Media[0].Codecs() {
		out = append(out, strings.ToUpper(c.Name))
	}
	return out
}

// TestTranscodeVoLTEToTrunk: a VoLTE handset with AMR-WB only calls a
// carrier that takes G.711 only.
func TestTranscodeVoLTEToTrunk(t *testing.T) {
	r := relay(t)
	phone := newEndpoint(t, "AMR-WB", 104, 16000, "mode-change-capability=2;max-red=0", 100, 16000)
	trunk := newEndpoint(t, "PCMA", 8, 8000, "", 101, 8000)
	fromPhone, fromTrunk, offer, answer := call(t, r, phone, trunk, SDP{CalleeCodecs: []string{"PCMA", "PCMU"}})
	if f := formatsOf(t, offer); strings.Join(f, ",") != "PCMA,PCMU,TELEPHONE-EVENT" {
		t.Fatalf("the trunk must be offered G.711 only: %v\n%s", f, offer)
	}
	if f := formatsOf(t, answer); strings.Join(f, ",") != "AMR-WB,TELEPHONE-EVENT" || !strings.Contains(string(answer), "104 AMR-WB/16000") {
		t.Fatalf("the handset must be answered with its own AMR-WB: %v\n%s", f, answer)
	}
	if s := r.Sessions(); len(s) != 1 || s[0].Transcoding != "AMR-WB ↔ PCMA" {
		t.Fatalf("sessions: %+v", s)
	}
	phone.sendTone(fromPhone, 1000, 25)
	pcm, pts, _, _ := trunk.receive(300 * time.Millisecond)
	if pts[8] < 20 || share(pcm[len(pcm)/3:], 8000, 1000) < 0.8 {
		t.Fatalf("the trunk must hear the tone in PCMA: %v packets, share %.2f", pts, share(pcm, 8000, 1000))
	}
	trunk.sendTone(fromTrunk, 600, 25)
	pcm, pts, _, _ = phone.receive(300 * time.Millisecond)
	if pts[104] < 20 || share(pcm[len(pcm)/3:], 16000, 600) < 0.8 {
		t.Fatalf("the handset must hear the tone in AMR-WB: %v packets, share %.2f", pts, share(pcm, 16000, 600))
	}
	// DTMF 5 for 100 ms at 16 kHz arrives as 100 ms at 8 kHz.
	ev := []byte{5, 0x0A, 0x06, 0x40} // event 5, volume 10, duration 1600
	phone.send(fromPhone, 100, ev, true)
	_, _, events, _ := trunk.receive(150 * time.Millisecond)
	if len(events) != 1 || events[0][12] != 5 || binary.BigEndian.Uint16(events[0][14:16]) != 800 {
		t.Fatalf("DTMF must reach the trunk on its clock: %x", events)
	}
	_, _ = r.Delete(context.Background(), "t")
}

// TestTranscodeG711Laws: mu-law caller, A-law-only trunk (no library needed).
func TestTranscodeG711Laws(t *testing.T) {
	r := relay(t)
	caller := newEndpoint(t, "PCMU", 0, 8000, "", 0, 0)
	trunk := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	fromCaller, fromTrunk, offer, answer := call(t, r, caller, trunk, SDP{CalleeCodecs: []string{"PCMA"}})
	if strings.Join(formatsOf(t, offer), ",") != "PCMA" || strings.Join(formatsOf(t, answer), ",") != "PCMU" {
		t.Fatalf("offer %v answer %v", formatsOf(t, offer), formatsOf(t, answer))
	}
	caller.sendTone(fromCaller, 1000, 10)
	pcm, pts, _, _ := trunk.receive(200 * time.Millisecond)
	if pts[8] != 10 || share(pcm, 8000, 1000) < 0.9 {
		t.Fatalf("A-law side: %v, share %.2f", pts, share(pcm, 8000, 1000))
	}
	trunk.sendTone(fromTrunk, 1000, 10)
	if pcm, pts, _, _ = caller.receive(200 * time.Millisecond); pts[0] != 10 || share(pcm, 8000, 1000) < 0.9 {
		t.Fatalf("mu-law side: %v, share %.2f", pts, share(pcm, 8000, 1000))
	}
}

// TestTranscodeWideband: AMR-WB handset to a G.722 PBX keeps 16 kHz.
func TestTranscodeWideband(t *testing.T) {
	r := relay(t)
	phone := newEndpoint(t, "AMR-WB", 104, 16000, "", 0, 0)
	pbx := newEndpoint(t, "G722", 9, 8000, "", 0, 0)
	fromPhone, _, offer, _ := call(t, r, phone, pbx, SDP{Transcode: true})
	if f := formatsOf(t, offer); f[0] != "AMR-WB" || !strings.Contains(strings.Join(f, ","), "G722") {
		t.Fatalf("the offer must keep AMR-WB first and add G.722: %v", f)
	}
	phone.sendTone(fromPhone, 5000, 25) // above what narrowband can carry
	pcm, pts, _, _ := pbx.receive(300 * time.Millisecond)
	if pts[9] < 20 || share(pcm[len(pcm)/3:], 16000, 5000) < 0.7 {
		t.Fatalf("a 5 kHz tone must survive AMR-WB to G.722: %v, share %.2f", pts, share(pcm, 16000, 5000))
	}
}

// TestTranscodeOnlyWhenNeeded: both parties share a codec, so the relay
// passes the packets through untouched.
func TestTranscodeOnlyWhenNeeded(t *testing.T) {
	r := relay(t)
	a := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	b := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	fromA, _, _, answer := call(t, r, a, b, SDP{Transcode: true})
	if strings.Join(formatsOf(t, answer), ",") != "PCMA" {
		t.Fatalf("answer %v", formatsOf(t, answer))
	}
	if s := r.Sessions(); s[0].Transcoding != "" {
		t.Fatalf("no transcoding expected: %q", s[0].Transcoding)
	}
	a.sendTone(fromA, 1000, 3)
	_, _, _, raw := b.receive(150 * time.Millisecond)
	if len(raw) != 3 || binary.BigEndian.Uint32(raw[0][8:12]) != 0xC0DE || !bytes.Equal(raw[0][:2], []byte{0x80, 8}) {
		t.Fatalf("packets must pass through unchanged: %d", len(raw))
	}
}

// TestTranscodeEarlyAndFinalAnswer: carriers repeat their answer in the
// 183 and the 200 OK; both reach the caller in its own codec and the
// translation started by the first goes on.
func TestTranscodeEarlyAndFinalAnswer(t *testing.T) {
	r := relay(t)
	caller := newEndpoint(t, "PCMU", 0, 8000, "", 0, 0)
	trunk := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	fromCaller, fromTrunk, _, early := call(t, r, caller, trunk, SDP{CalleeCodecs: []string{"PCMA"}})
	x := r.sessions["t"].streams[0].xc[0].Load()
	final, err := r.Answer(context.Background(), SDP{Key: "t", FromCaller: false, Body: trunk.sdp()})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(formatsOf(t, early), ",") != "PCMU" || strings.Join(formatsOf(t, final), ",") != "PCMU" {
		t.Fatalf("early answer %v, final answer %v", formatsOf(t, early), formatsOf(t, final))
	}
	if r.sessions["t"].streams[0].xc[0].Load() != x {
		t.Fatal("the repeated answer restarted the translation")
	}
	caller.sendTone(fromCaller, 1000, 10)
	if _, pts, _, _ := trunk.receive(200 * time.Millisecond); pts[8] != 10 {
		t.Fatalf("the trunk got %v", pts)
	}
	trunk.sendTone(fromTrunk, 1000, 10)
	if _, pts, _, _ := caller.receive(200 * time.Millisecond); pts[0] != 10 {
		t.Fatalf("the caller got %v", pts)
	}
}

// A carrier can put additional codecs before the codecs configured on its
// interconnect. Only a permitted speech codec can be selected on that side,
// including when the core later sends a re-INVITE or delayed offer.
func TestIncomingTrunkCodecPolicy(t *testing.T) {
	r := relay(t)
	ctx := context.Background()
	sdpText := func(formats string) []byte {
		return []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 23000 RTP/AVP " + formats + "\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 octet-align=1\r\na=rtpmap:98 telephone-event/8000\r\na=fmtp:98 0-15\r\n")
	}
	d := SDP{Key: "incoming", FromCaller: true, CallerCodecs: []string{"PCMA", "PCMU"}, Transcode: true, Body: sdpText("96 0 8 98")}
	if _, err := r.Offer(ctx, d); err != nil {
		t.Fatal(err)
	}
	// A core-originated offer of a different codec must get the permitted
	// formats on the carrier side even when the INVITE has no initial SDP.
	d.FromCaller = false
	d.Body = sdpText("0 8 98")
	offer, err := r.Offer(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range formatsOf(t, offer) {
		if c != "PCMA" && c != "PCMU" && c != "TELEPHONE-EVENT" {
			t.Fatalf("unexpected carrier-facing codec %s", c)
		}
	}
	d.FromCaller = true
	d.Body = sdpText("96 98")
	if _, err := r.Answer(ctx, d); err != ErrNoCodec {
		t.Fatalf("disallowed carrier answer: %v", err)
	}
	if _, err := r.Offer(ctx, d); err != ErrNoCodec {
		t.Fatalf("DTMF plus an unacceptable speech codec must be refused: %v", err)
	}
	parsed, err := sdp.Parse(sdpText("96 0 8 98"))
	if err != nil {
		t.Fatal(err)
	}
	if err := keepCarrierCodecs(parsed.Media[0], d.CallerCodecs, true); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(parsed.Media[0].Formats, " "); got != "8 0 98" {
		t.Fatalf("carrier formats %q", got)
	}
}
