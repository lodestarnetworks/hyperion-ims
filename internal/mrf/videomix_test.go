package mrf

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

func init() {
	if d := os.Getenv("HYPERION_CODEC_DIR"); d != "" {
		codec.SetLibraryDirs(strings.Split(d, ":"))
	}
}

func flat(w, h int, y byte) *video.Picture {
	p := &video.Picture{W: w, H: h, Y: make([]byte, w*h), U: make([]byte, (w/2)*(h/2)), V: make([]byte, (w/2)*(h/2))}
	for i := range p.Y {
		p.Y[i] = y
	}
	for i := range p.U {
		p.U[i], p.V[i] = 128, 128
	}
	return p
}

func TestCompose(t *testing.T) {
	a, b, c := flat(320, 240, 50), flat(240, 320, 150), flat(160, 120, 250)
	// One wide picture: the whole width, bars above and below.
	one := Compose(640, 480, []*video.Picture{flat(320, 180, 50)})
	if one.Y[240*640+320] != 50 || one.Y[0] != 16 || one.Y[30*640+320] != 16 {
		t.Fatalf("one picture: centre %d, corner %d, top bar %d", one.Y[240*640+320], one.Y[0], one.Y[30*640+320])
	}
	// Three pictures: a 2x2 grid, each kept in shape (the portrait one has
	// bars at its sides).
	g := Compose(640, 480, []*video.Picture{a, b, c})
	at := func(x, y int) byte { return g.Y[y*640+x] }
	if at(160, 120) != 50 || at(480, 120) != 150 || at(160, 360) != 250 || at(480, 360) != 16 || at(330, 120) != 16 {
		t.Fatalf("grid: %d %d %d %d %d", at(160, 120), at(480, 120), at(160, 360), at(480, 360), at(330, 120))
	}
}

// videoParty is a phone in a conference with video: it sends pictures of
// one brightness in its codec and decodes what the conference sends it.
type videoParty struct {
	name  string
	y     byte
	conn  *net.UDPConn
	enc   video.Encoder
	dec   video.Decoder
	dp    *video.Depacketizer
	mu    sync.Mutex
	last  *video.Picture
	count int
}

func (p *videoParty) offer(pt int) []byte {
	port := p.conn.LocalAddr().(*net.UDPAddr).Port
	fmtp := video.DefaultFmtp(p.name)
	if fmtp != "" {
		fmtp = fmt.Sprintf("a=fmtp:%d %s\r\n", pt, fmtp)
	}
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nb=AS:800\r\n"+
		"m=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"+
		"m=video %d RTP/AVP %d\r\na=rtpmap:%d %s/90000\r\n%sa=rtcp-fb:%d nack pli\r\na=sendrecv\r\n"+
		"m=application 9 UDP/BFCP *\r\na=floorctrl:c-only\r\n", port+10, port, pt, pt, p.name, fmtp, pt))
}

func (p *videoParty) receive(t *testing.T) {
	buf := make([]byte, 2048)
	for {
		n, _, err := p.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		frame, _, ok := p.dp.Push(append([]byte(nil), buf[12:n]...), buf[1]&0x80 != 0, binary.BigEndian.Uint32(buf[4:]), false)
		if !ok {
			continue
		}
		if pic, err := p.dec.Decode(frame); err == nil && pic != nil {
			p.mu.Lock()
			p.last, p.count = pic, p.count+1
			p.mu.Unlock()
		}
	}
}

// TestConferenceVideo: three phones in three codecs (H.264, VP8, H.265)
// join a video mixer through endpoints that answer their audio and video
// (and refuse what else they offer). Each receives 640x480 pictures in its
// own codec showing the other two, and not itself.
func TestConferenceVideo(t *testing.T) {
	names := []string{video.H264, video.VP8, video.H265}
	for _, n := range names {
		if ok, why := video.Supported(n); !ok {
			t.Skipf("%s: %s", n, why)
		}
	}
	srv, err := NewServer("127.0.0.1", "", 47000, 47099)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetCodecs([]string{"PCMA"})
	mix := NewVideoMixer()
	defer mix.Close()
	var parties []*videoParty
	var eps []*Endpoint
	for i, n := range names {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		enc, err := video.NewEncoder(n, 320, 240, 600)
		if err != nil {
			t.Fatal(err)
		}
		defer enc.Close()
		dec, err := video.NewDecoder(n)
		if err != nil {
			t.Fatal(err)
		}
		defer dec.Close()
		p := &videoParty{name: n, y: byte(60 + 80*i), conn: c, enc: enc, dec: dec, dp: video.NewDepacketizer(n)}
		ep, err := srv.NewEndpoint()
		if err != nil {
			t.Fatal(err)
		}
		defer ep.Close()
		ep.EnableVideo()
		ans, err := ep.Answer(p.offer(100 + i))
		if err != nil {
			t.Fatal(err)
		}
		s, err := sdp.Parse(ans)
		if err != nil || len(s.Media) != 3 || s.Media[0].Type != "audio" || s.Media[1].Type != "video" || s.Media[2].Port != 0 {
			t.Fatalf("answer to %s:\n%s", n, ans)
		}
		if cs := s.Media[1].Codecs(); len(cs) != 1 || cs[0].Name != n || cs[0].PT != fmt.Sprint(100+i) {
			t.Fatalf("video answered to %s: %+v", n, cs)
		}
		if err := mix.Add(ep.Video()); err != nil {
			t.Fatal(err)
		}
		go p.receive(t)
		parties = append(parties, p)
		eps = append(eps, ep)
	}
	// Two seconds of each phone's video.
	var seq [3]uint16
	for f := 0; f < 30; f++ {
		for i, p := range parties {
			frame, _, err := p.enc.Encode(flat(320, 240, p.y), uint32(f*6000), f == 0)
			if err != nil {
				t.Fatal(err)
			}
			pkts := video.Packetize(p.name, frame, uint16(f))
			to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(eps[i].Video().Port()))
			for j, pl := range pkts {
				b := make([]byte, 12+len(pl))
				b[0], b[1] = 0x80, byte(100+i)
				if j == len(pkts)-1 {
					b[1] |= 0x80
				}
				binary.BigEndian.PutUint16(b[2:], seq[i])
				seq[i]++
				binary.BigEndian.PutUint32(b[4:], uint32(f*6000))
				binary.BigEndian.PutUint32(b[8:], uint32(0x100+i))
				copy(b[12:], pl)
				_, _ = p.conn.WriteToUDPAddrPort(b, to)
			}
		}
		time.Sleep(66 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	near := func(a, b byte) bool { return a+14 >= b && b+14 >= a }
	for i, p := range parties {
		p.mu.Lock()
		pic, count := p.last, p.count
		p.mu.Unlock()
		if pic == nil || count < 10 || pic.W != 640 || pic.H != 480 {
			t.Fatalf("%s got %d pictures, last %+v", p.name, count, pic)
		}
		// Two others: side by side, each 320x240 in a 320x480 tile.
		left, right := pic.Y[240*640+160], pic.Y[240*640+480]
		var want []byte
		for j, q := range parties {
			if j != i {
				want = append(want, q.y)
			}
		}
		if !near(left, want[0]) || !near(right, want[1]) || near(left, p.y) || near(right, p.y) {
			t.Fatalf("%s sees %d and %d, want %v (its own is %d)", p.name, left, right, want, p.y)
		}
		t.Logf("%s: %d pictures, sees %d and %d", p.name, count, left, right)
	}
}
