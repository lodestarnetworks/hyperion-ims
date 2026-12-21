package media

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// videoParty is a video endpoint with RTP and RTCP sockets on adjacent
// ports.
type videoParty struct {
	rtp, rtcp *net.UDPConn
}

func newVideoParty(t *testing.T) *videoParty {
	t.Helper()
	for tries := 0; tries < 50; tries++ {
		a, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port := a.LocalAddr().(*net.UDPAddr).Port
		b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port + 1})
		if err != nil {
			a.Close()
			continue
		}
		t.Cleanup(func() { a.Close(); b.Close() })
		return &videoParty{rtp: a, rtcp: b}
	}
	t.Fatal("no adjacent ports")
	return nil
}

func (p *videoParty) port() int { return p.rtp.LocalAddr().(*net.UDPAddr).Port }

func videoSDP(port int, pt int, name, fmtp string) []byte {
	f := ""
	if fmtp != "" {
		f = fmt.Sprintf("a=fmtp:%d %s\r\n", pt, fmtp)
	}
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nb=AS:1500\r\n"+
		"m=video %d RTP/AVP %d\r\na=rtpmap:%d %s/90000\r\n%sa=rtcp-fb:%d nack pli\r\na=sendrecv\r\n", port, pt, pt, name, f, pt))
}

func picture(w, h, i int) *video.Picture {
	p := &video.Picture{W: w, H: h, Y: make([]byte, w*h), U: make([]byte, w*h/4), V: make([]byte, w*h/4)}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			p.Y[y*w+x] = byte((x + y + i*4) % 256)
		}
	}
	for j := range p.U {
		p.U[j], p.V[j] = 128, 128
	}
	return p
}

// TestRelayVideoTranscoding: a browser offering VP8 only calls a phone
// that answers H.264 (which the relay offered). The phone receives H.264
// made from the browser's VP8; its PLI makes a keyframe; a lost packet
// from the browser brings a PLI to the browser.
func TestRelayVideoTranscoding(t *testing.T) {
	relayVideoTranscoding(t, video.H264, "profile-level-id=42e01f;packetization-mode=1", "packetization-mode=1")
}

// TestRelayVideoTranscodingH265: the same with a phone that takes H.265.
func TestRelayVideoTranscodingH265(t *testing.T) {
	relayVideoTranscoding(t, video.H265, "profile-id=1;level-id=93", "profile-id=1")
}

func relayVideoTranscoding(t *testing.T, phoneCodec, phoneFmtp, offered string) {
	for _, n := range []string{video.VP8, phoneCodec} {
		if ok, why := video.Supported(n); !ok {
			t.Skipf("%s: %s", n, why)
		}
	}
	r := relay(t)
	browser, phone := newVideoParty(t), newVideoParty(t)
	ctx := context.Background()
	offer, err := r.Offer(ctx, SDP{Key: "v", FromCaller: true, Transcode: true, Body: videoSDP(browser.port(), 100, "VP8", "")})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := sdp.Parse(offer)
	phonePT := -1
	for _, c := range s.Media[0].Codecs() {
		if strings.EqualFold(c.Name, phoneCodec) {
			phonePT, _ = strconv.Atoi(c.PT)
		}
	}
	if phonePT < 0 || !strings.Contains(string(offer), offered) {
		t.Fatalf("the phone must be offered %s too:\n%s", phoneCodec, offer)
	}
	answer, err := r.Answer(ctx, SDP{Key: "v", FromCaller: false, Transcode: true,
		Body: videoSDP(phone.port(), phonePT, phoneCodec, phoneFmtp)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(answer), "VP8/90000") || strings.Contains(string(answer), phoneCodec) {
		t.Fatalf("the browser must be answered in VP8:\n%s", answer)
	}
	if ss := r.Sessions(); len(ss) != 1 || ss[0].Transcoding != "VP8 ↔ "+phoneCodec {
		t.Fatalf("sessions %+v", ss)
	}
	toRelay := target(t, answer) // where the browser sends
	enc, err := video.NewEncoder(video.VP8, 320, 240, 1200)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	dec, err := video.NewDecoder(phoneCodec)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	dp := video.NewDepacketizer(phoneCodec)
	var seq uint16 = 1
	send := func(i int, key, dropFirst bool) {
		frame, _, err := enc.Encode(picture(320, 240, i), uint32(i*3000), key)
		if err != nil {
			t.Fatal(err)
		}
		for j, p := range video.Packetize(video.VP8, frame, uint16(i)) {
			b := make([]byte, 12+len(p))
			b[0], b[1] = 0x80, 100
			if j == len(video.Packetize(video.VP8, frame, uint16(i)))-1 {
				b[1] |= 0x80
			}
			binary.BigEndian.PutUint16(b[2:], seq)
			binary.BigEndian.PutUint32(b[4:], uint32(i*3000))
			binary.BigEndian.PutUint32(b[8:], 0xB0B)
			copy(b[12:], p)
			seq++
			if dropFirst && j == 0 {
				continue
			}
			_, _ = browser.rtp.WriteToUDPAddrPort(b, toRelay)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The phone's side: decode what arrives.
	type got struct {
		pics, keys int
		pt         int
	}
	recv := func(wait time.Duration) got {
		var g got
		buf := make([]byte, 2048)
		deadline := time.Now().Add(wait)
		for {
			_ = phone.rtp.SetReadDeadline(deadline)
			n, _, err := phone.rtp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return g
			}
			g.pt = int(buf[1] & 0x7F)
			f, key, ok := dp.Push(append([]byte(nil), buf[12:n]...), buf[1]&0x80 != 0, binary.BigEndian.Uint32(buf[4:]), false)
			if !ok {
				continue
			}
			if key {
				g.keys++
			}
			if pic, err := dec.Decode(f); err == nil && pic != nil && pic.W == 320 && pic.H == 240 {
				g.pics++
			}
		}
	}
	for i := 0; i < 10; i++ {
		send(i, i == 0, false)
	}
	g := recv(500 * time.Millisecond)
	if g.pics < 9 || g.keys != 1 || g.pt != phonePT {
		t.Fatalf("the phone got %d pictures, %d keyframes (PT %d)", g.pics, g.keys, g.pt)
	}
	// The phone asks for a keyframe on its RTCP port.
	phoneRTCP := netip.AddrPortFrom(toRelay.Addr(), uint16(target(t, offer).Port()+1))
	if _, err := phone.rtcp.WriteToUDPAddrPort(video.PLI(0x1234, 0x5678), phoneRTCP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	send(10, false, false)
	if g := recv(300 * time.Millisecond); g.keys != 1 {
		t.Fatalf("after the phone's PLI: %d keyframes", g.keys)
	}
	// A packet from the browser is lost: the relay asks it for a keyframe.
	send(11, false, true)
	send(12, false, false)
	buf := make([]byte, 1500)
	_ = browser.rtcp.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := browser.rtcp.ReadFromUDPAddrPort(buf)
	if err != nil || !video.KeyframeRequested(buf[:n]) || binary.BigEndian.Uint32(buf[n-4:n]) != 0xB0B {
		t.Fatalf("the browser was not asked for a keyframe: %v % x", err, buf[:n])
	}
	// The phone sends the browser's own codec after all (as browsers do
	// when they answer): it goes through untouched, and the browser's
	// feedback goes back to the phone.
	vp8 := make([]byte, 12+20)
	vp8[0], vp8[1] = 0x80, 100|0x80
	binary.BigEndian.PutUint32(vp8[8:], 0xFACE)
	copy(vp8[12:], []byte{0x90, 0x80, 0x80, 0x01, 1, 2, 3, 4})
	toPhoneSide := target(t, offer)
	if _, err := phone.rtp.WriteToUDPAddrPort(vp8, toPhoneSide); err != nil {
		t.Fatal(err)
	}
	_ = browser.rtp.SetReadDeadline(time.Now().Add(time.Second))
	for {
		n, _, err := browser.rtp.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("the phone's VP8 did not reach the browser: %v", err)
		}
		if n == len(vp8) && string(buf[:n]) == string(vp8) {
			break
		}
	}
	if _, err := browser.rtcp.WriteToUDPAddrPort(video.PLI(0x1111, 0xFACE), netip.AddrPortFrom(toRelay.Addr(), toRelay.Port()+1)); err != nil {
		t.Fatal(err)
	}
	_ = phone.rtcp.SetReadDeadline(time.Now().Add(time.Second))
	for {
		n, _, err := phone.rtcp.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("the browser's PLI did not reach the phone: %v", err)
		}
		if video.KeyframeRequested(buf[:n]) && binary.BigEndian.Uint32(buf[4:]) == 0x1111 {
			break
		}
	}
	_, _ = r.Delete(ctx, "v")
}
