package mrf

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

const videoOffer = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" +
	"m=audio 45796 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n" +
	"m=video 45798 RTP/AVP 99\r\na=rtpmap:99 H264/90000\r\na=fmtp:99 packetization-mode=1\r\na=sendrecv\r\n"

// TestVideoPanicEndsOnlyTheVideo: a panic while the MRF takes a party's
// video (here where its frames go) closes that video stream and nothing
// else. Closing the stream again later, as the endpoint does when the call
// ends, leaves its port to whichever stream has it by then.
func TestVideoPanicEndsOnlyTheVideo(t *testing.T) {
	s, err := NewServer("127.0.0.1", "", 45700, 45719)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Answer([]byte(videoOffer)); err != nil {
		t.Fatal(err)
	}
	// The stream as a conference has it, whether or not this host has an
	// H.264 library (the depacketizer is the package's own).
	sess, err := sdp.Parse([]byte(videoOffer))
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.newVideo()
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	v.negotiate(sess, sess.Media[1], sess.Media[1].Codecs()[0])
	v.SetHandlers(func([]byte, bool) { panic("a fault where the frames go") }, nil)
	party, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:45798")))
	if err != nil {
		t.Fatal(err)
	}
	defer party.Close()
	pkt := []byte{0x80, 0x80 | 99, 0, 1, 0, 0, 0x10, 0, 0, 0, 0, 1, 0x65, 0x88, 0x84}
	if _, err := party.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(v.Port()))); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); s.inUse(v.port); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the video stream was not closed")
		}
	}
	if e.Codec() != "PCMA" || s.Active() != 1 {
		t.Fatalf("the endpoint: codec %q, %d active", e.Codec(), s.Active())
	}
	var ports []int
	defer func() {
		for _, p := range ports {
			s.release(p)
		}
	}()
	for {
		rtp, rtcp, p, err := s.alloc()
		if err != nil {
			t.Fatal(err)
		}
		rtp.Close()
		rtcp.Close()
		ports = append(ports, p)
		if p == v.port {
			break
		}
	}
	v.close()
	if !s.inUse(v.port) {
		t.Fatal("closing the stream again freed a port another stream has")
	}
}

func (s *Server) inUse(p int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used[p]
}
