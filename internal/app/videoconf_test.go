package app

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// vphone is a handset's camera and screen in a video conference: it sends
// pictures of one brightness and decodes what it is sent.
type vphone struct {
	codec string
	y     byte
	conn  *net.UDPConn
	pt    int
	to    netip.AddrPort
	mu    sync.Mutex
	last  *video.Picture
	count int
}

func newVphone(t *testing.T, codecName string, y byte) *vphone {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &vphone{codec: codecName, y: y, conn: c}
}

func (v *vphone) port() int { return v.conn.LocalAddr().(*net.UDPAddr).Port }

// section is the phone's video media section with payload type pt.
func (v *vphone) section(pt int) string {
	s := fmt.Sprintf("m=video %d RTP/AVP %d\r\na=rtpmap:%d %s/90000\r\n", v.port(), pt, pt, v.codec)
	if f := video.DefaultFmtp(v.codec); f != "" {
		s += fmt.Sprintf("a=fmtp:%d %s\r\n", pt, f)
	}
	return s + fmt.Sprintf("a=rtcp-fb:%d nack pli\r\na=sendrecv\r\n", pt)
}

// learn finds the conference's video address and the payload type of the
// phone's codec in an SDP from the conference.
func (v *vphone) learn(t *testing.T, body []byte) {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range s.Media {
		if m.Type != "video" || m.Port == 0 {
			continue
		}
		for _, c := range m.Codecs() {
			if c.Name == v.codec {
				a, _ := s.Addr(m)
				v.to = netip.AddrPortFrom(a.Unmap(), uint16(m.Port))
				v.pt, _ = strconv.Atoi(c.PT)
				return
			}
		}
	}
	t.Fatalf("no %s video in:\n%s", v.codec, body)
}

func (v *vphone) run(t *testing.T, frames int, done chan<- struct{}) {
	enc, err := video.NewEncoder(v.codec, 320, 240, 600)
	if err != nil {
		t.Error(err)
		close(done)
		return
	}
	defer enc.Close()
	dec, err := video.NewDecoder(v.codec)
	if err != nil {
		t.Error(err)
		close(done)
		return
	}
	go func() {
		defer dec.Close()
		dp := video.NewDepacketizer(v.codec)
		buf := make([]byte, 2048)
		for {
			n, _, err := v.conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n < 12 || int(buf[1]&0x7F) != v.pt {
				continue
			}
			if f, _, ok := dp.Push(append([]byte(nil), buf[12:n]...), buf[1]&0x80 != 0, binary.BigEndian.Uint32(buf[4:]), false); ok {
				if pic, err := dec.Decode(f); err == nil && pic != nil {
					v.mu.Lock()
					v.last, v.count = pic, v.count+1
					v.mu.Unlock()
				}
			}
		}
	}()
	pic := &video.Picture{W: 320, H: 240, Y: make([]byte, 320*240), U: make([]byte, 160*120), V: make([]byte, 160*120)}
	for i := range pic.Y {
		pic.Y[i] = v.y
	}
	for i := range pic.U {
		pic.U[i], pic.V[i] = 128, 128
	}
	var seq uint16
	for f := 0; f < frames; f++ {
		frame, _, err := enc.Encode(pic, uint32(f*6000), f%15 == 0)
		if err != nil {
			t.Error(err)
			break
		}
		pkts := video.Packetize(v.codec, frame, uint16(f))
		for j, p := range pkts {
			b := make([]byte, 12+len(p))
			b[0], b[1] = 0x80, byte(v.pt)
			if j == len(pkts)-1 {
				b[1] |= 0x80
			}
			binary.BigEndian.PutUint16(b[2:], seq)
			seq++
			binary.BigEndian.PutUint32(b[4:], uint32(f*6000))
			binary.BigEndian.PutUint32(b[8:], uint32(v.y))
			copy(b[12:], p)
			_, _ = v.conn.WriteToUDPAddrPort(b, v.to)
		}
		time.Sleep(66 * time.Millisecond)
	}
	close(done)
}

// TestTASVideoConference: Alice starts a conference on a video call
// (H.264). Bob and Carol, called into it, are offered video too and answer
// in VP8 and H.265. Each of them receives the other two side by side, in
// its own codec.
func TestTASVideoConference(t *testing.T) {
	for _, n := range []string{video.H264, video.VP8, video.H265} {
		if ok, why := video.Supported(n); !ok {
			t.Skipf("%s: %s", n, why)
		}
	}
	_, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	va, vb, vc := newVphone(t, video.H264, 60), newVphone(t, video.VP8, 140), newVphone(t, video.H265, 220)
	audio := func(port int) string {
		return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n", port)
	}
	alice.MediaSDP = func(port int) []byte { return []byte(audio(port) + va.section(97)) }
	invited := make(chan *vphone, 2)
	for _, x := range []struct {
		u *ua.UA
		v *vphone
	}{{bob, vb}, {carol, vc}} {
		u, v := x.u, x.v
		u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
			v.learn(t, inv.Body)
			invited <- v
			return 200, []byte(audio(u.MediaPort) + v.section(v.pt))
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	conf, res, err := alice.Call(ctx, "sip:mmtel@conf-factory."+testDomain)
	if err != nil {
		t.Fatalf("conference factory: %v %+v", err, res)
	}
	if !strings.Contains(string(res.Body), "m=video") || !strings.Contains(string(res.Body), "H264/90000") {
		t.Fatalf("the conference must answer Alice's video:\n%s", res.Body)
	}
	va.learn(t, res.Body)
	done := make(chan struct{})
	go va.run(t, 45, done)
	for _, target := range []string{"<tel:+" + bobPhone + ">", "<tel:+" + carolPhone + ">"} {
		r, err := alice.Send(ctx, conf, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: target},
			sip.Header{Name: sip.HdrReferredBy, Value: "<sip:+" + alicePhone + "@" + testDomain + ">"})
		if err != nil || r.StatusCode != 202 {
			t.Fatalf("REFER %s: %v %+v", target, err, r)
		}
	}
	var dones []chan struct{}
	for i := 0; i < 2; i++ {
		select {
		case v := <-invited:
			d := make(chan struct{})
			dones = append(dones, d)
			go v.run(t, 40, d)
		case <-time.After(10 * time.Second):
			t.Fatal("the conference did not call both parties")
		}
	}
	<-done
	for _, d := range dones {
		<-d
	}
	time.Sleep(300 * time.Millisecond)
	near := func(a, b byte) bool { return a+14 >= b && b+14 >= a }
	all := []*vphone{va, vb, vc}
	for _, v := range all {
		v.mu.Lock()
		pic, count := v.last, v.count
		v.mu.Unlock()
		if pic == nil || count < 10 || pic.W != 640 || pic.H != 480 {
			t.Fatalf("%s phone got %d pictures (last %v)", v.codec, count, pic != nil)
		}
		left, right := pic.Y[240*640+160], pic.Y[240*640+480]
		var others []byte
		for _, o := range all {
			if o != v {
				others = append(others, o.y)
			}
		}
		ok := near(left, others[0]) && near(right, others[1]) || near(left, others[1]) && near(right, others[0])
		if !ok {
			t.Fatalf("the %s phone sees %d and %d, want %v", v.codec, left, right, others)
		}
		t.Logf("%s phone: %d pictures, sees %d and %d", v.codec, count, left, right)
	}
	if bye, err := alice.Hangup(ctx, conf); err != nil || bye.StatusCode != 200 {
		t.Fatalf("leaving the conference: %v %+v", err, bye)
	}
}
