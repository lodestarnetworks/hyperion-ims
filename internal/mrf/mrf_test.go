package mrf

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// level returns the share of a signal's energy at one frequency (0..1).
func level(s []int16, rate int, hz float64) float64 {
	k := 2 * math.Cos(2*math.Pi*hz/float64(rate))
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

func read(src Source, rate int, d time.Duration) []int16 {
	pcm := make([]int16, int(d*time.Duration(rate)/time.Second))
	n := src.Read(pcm, rate)
	return pcm[:n]
}

func TestTones(t *testing.T) {
	src, ok := Tone("tone:440")
	if !ok {
		t.Fatal("tone:440 not understood")
	}
	if l := level(read(src, 8000, time.Second), 8000, 440); l < 0.9 {
		t.Fatalf("440 Hz tone level %.2f", l)
	}
	rb, _ := Tone("ringback")
	pcm := read(rb, 16000, 3*time.Second)
	if len(pcm) != 48000 {
		t.Fatalf("ringback loops: got %d samples", len(pcm))
	}
	// 0.4 s on, 0.2 s off, 0.4 s on, 2 s off.
	if l := level(pcm[:6400], 16000, 400) + level(pcm[:6400], 16000, 450); l < 0.8 {
		t.Fatalf("ringback cadence on: level %.2f", l)
	}
	for _, v := range pcm[16000:47000] {
		if v != 0 {
			t.Fatal("ringback cadence: sound in the 2 s pause")
		}
	}
	beep, _ := Tone("beep")
	if n := len(read(beep, 8000, time.Second)); n != 2000 {
		t.Fatalf("beep is %d samples, want 2000 (250 ms)", n)
	}
	if _, ok := Tone("nonsense"); ok {
		t.Fatal("unknown tone accepted")
	}
}

func TestWAVAndResample(t *testing.T) {
	src, _ := Tone("tone:1000")
	a := Audio{Rate: 16000, PCM: read(src, 16000, 500*time.Millisecond)}
	b, err := ReadWAV(bytes.NewReader(a.WAV()))
	if err != nil {
		t.Fatal(err)
	}
	if b.Rate != 16000 || len(b.PCM) != len(a.PCM) || b.PCM[100] != a.PCM[100] {
		t.Fatalf("WAV round trip changed the clip: %d Hz, %d samples", b.Rate, len(b.PCM))
	}
	for _, rate := range []int{8000, 22050, 44100} {
		c := a.At(rate)
		if want := len(a.PCM) * rate / 16000; abs(len(c.PCM)-want) > 2 {
			t.Fatalf("%d Hz: %d samples, want %d", rate, len(c.PCM), want)
		}
		if l := level(c.PCM[200:len(c.PCM)-200], rate, 1000); l < 0.9 {
			t.Fatalf("resampled to %d Hz the tone level is %.2f", rate, l)
		}
	}
	// Telephony WAVs: 8-bit A-law and μ-law.
	for _, format := range []uint16{6, 7} {
		var w bytes.Buffer
		w.WriteString("RIFF")
		_ = binary.Write(&w, binary.LittleEndian, uint32(36+4))
		w.WriteString("WAVEfmt ")
		for _, v := range []any{uint32(16), format, uint16(1), uint32(8000), uint32(8000), uint16(1), uint16(8)} {
			_ = binary.Write(&w, binary.LittleEndian, v)
		}
		w.WriteString("data")
		_ = binary.Write(&w, binary.LittleEndian, uint32(4))
		w.Write([]byte{0xD5, 0x55, 0xFF, 0x7F})
		c, err := ReadWAV(&w)
		if err != nil || len(c.PCM) != 4 {
			t.Fatalf("format %d: %v (%d samples)", format, err, len(c.PCM))
		}
	}
}

// TestResampleResponse: a 24 kHz recording (what speech synthesisers give)
// keeps the telephone band on an 8 kHz call and the wideband one on a
// 16 kHz call, and what the lower rate cannot carry is removed, not folded
// back into the speech.
func TestResampleResponse(t *testing.T) {
	sine := func(rate, hz, n int) []int16 {
		out := make([]int16, n)
		for i := range out {
			out[i] = int16(10000 * math.Sin(2*math.Pi*float64(hz)*float64(i)/float64(rate)))
		}
		return out
	}
	power := func(x []int16) float64 {
		var s float64
		for _, v := range x {
			s += float64(v) * float64(v)
		}
		return math.Sqrt(s / float64(len(x)))
	}
	gain := func(from, to, hz int) float64 {
		out := Resample(sine(from, hz, from), from, to)
		edge := to / 20
		return 20 * math.Log10(power(out[edge:len(out)-edge])/(10000/math.Sqrt2)+1e-12)
	}
	for _, c := range []struct{ from, to, hz int }{
		{24000, 8000, 300}, {24000, 8000, 1000}, {24000, 8000, 3000}, {24000, 8000, 3400},
		{24000, 16000, 1000}, {24000, 16000, 5000}, {24000, 16000, 7000},
		{8000, 16000, 1000}, {8000, 16000, 3400}, {16000, 8000, 3400}, {48000, 8000, 3400}, {44100, 16000, 7000}, {8000, 24000, 3400},
	} {
		if g := gain(c.from, c.to, c.hz); math.Abs(g) > 0.5 {
			t.Errorf("%d to %d Hz changes a %d Hz tone by %.2f dB", c.from, c.to, c.hz, g)
		}
	}
	for _, c := range []struct{ from, to, hz int }{
		{24000, 8000, 4300}, {24000, 8000, 5000}, {24000, 8000, 7000}, {24000, 8000, 11000},
		{24000, 16000, 8600}, {24000, 16000, 10000}, {16000, 8000, 4400}, {16000, 8000, 6000}, {48000, 8000, 4400}, {44100, 16000, 9000},
	} {
		if g := gain(c.from, c.to, c.hz); g > -60 {
			t.Errorf("%d to %d Hz lets a %d Hz tone fold back at %.1f dB", c.from, c.to, c.hz, g)
		}
	}
	// Going up leaves no image of the tone above the old Nyquist frequency.
	up := Resample(sine(8000, 3000, 8000), 8000, 16000)
	if l := level(up[800:len(up)-800], 16000, 3000); l < 0.999 {
		t.Errorf("8 to 16 kHz: only %.4f of a 3 kHz tone's power is the tone", l)
	}
	// The length follows the rates, and a steady level stays steady.
	flat := make([]int16, 2400)
	for i := range flat {
		flat[i] = 12000
	}
	out := Resample(flat, 24000, 16000)
	if len(out) != 1600 {
		t.Fatalf("2400 samples at 24 kHz became %d at 16 kHz", len(out))
	}
	for _, v := range out[200 : len(out)-200] {
		if v < 11998 || v > 12002 {
			t.Fatalf("a steady level of 12000 became %d", v)
		}
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func newServer(t *testing.T, base int) *Server {
	t.Helper()
	s, err := NewServer("127.0.0.1", "", base, base+99)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCodecs([]string{"G722", "PCMA", "PCMU"})
	return s
}

// TestEndpoints: one endpoint offers, another answers; a tone played on
// one is recorded on the other, in G.722.
func TestEndpoints(t *testing.T) {
	s := newServer(t, 45000)
	a, err := s.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, _ := s.NewEndpoint()
	defer b.Close()
	answer, err := b.Answer(a.Offer())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(answer), "G722/8000") || !strings.Contains(string(answer), "telephone-event/8000") {
		t.Fatalf("answer did not pick G.722 with events:\n%s", answer)
	}
	if err := a.Accept(answer); err != nil {
		t.Fatal(err)
	}
	if a.Codec() != "G722" || b.Codec() != "G722" || a.Rate() != 16000 {
		t.Fatalf("codecs %s/%s at %d Hz", a.Codec(), b.Codec(), a.Rate())
	}
	rec := Record(b, 2*time.Second)
	tone, _ := Tone("tone:1200")
	<-a.Play(limit(tone, time.Second))
	time.Sleep(200 * time.Millisecond)
	got := rec.Audio()
	if got.Rate != 16000 || got.Duration() < 800*time.Millisecond {
		t.Fatalf("recorded %v at %d Hz", got.Duration(), got.Rate)
	}
	if l := level(got.PCM[1600:], 16000, 1200); l < 0.5 {
		t.Fatalf("recorded tone level %.2f", l)
	}
	if rx, tx := a.Packets(); tx < 40 || rx < 40 {
		t.Fatalf("packets: a sent %d, received %d (silence keeps the stream alive)", tx, rx)
	}
	if s.Active() != 2 {
		t.Fatalf("%d active endpoints", s.Active())
	}
}

func limit(src Source, d time.Duration) Source {
	return Sequence(&cut{src: src, left: d})
}

type cut struct {
	src  Source
	left time.Duration
}

func (c *cut) Read(pcm []int16, rate int) int {
	max := int(c.left * time.Duration(rate) / time.Second)
	if len(pcm) > max {
		pcm = pcm[:max]
	}
	n := c.src.Read(pcm, rate)
	c.left -= time.Duration(n) * time.Second / time.Duration(rate)
	return n
}

// TestDigits: RFC 4733 events become digits once each, however many
// packets carry them.
func TestDigits(t *testing.T) {
	s := newServer(t, 45200)
	e, _ := s.NewEndpoint()
	defer e.Close()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	offer := "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio " + strconv.Itoa(port) +
		" RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n"
	if _, err := e.Answer([]byte(offer)); err != nil {
		t.Fatal(err)
	}
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(e.Port()))
	send := func(seq uint16, ts uint32, event byte, end bool) {
		p := make([]byte, 16)
		p[0], p[1] = 0x80, 101
		binary.BigEndian.PutUint16(p[2:], seq)
		binary.BigEndian.PutUint32(p[4:], ts)
		binary.BigEndian.PutUint32(p[8:], 0xABCD)
		p[12] = event
		if end {
			p[13] = 0x80
		}
		binary.BigEndian.PutUint16(p[14:], 800)
		_, _ = conn.WriteToUDPAddrPort(p, to)
	}
	seq := uint16(1)
	for i, ev := range []byte{4, 2, 11} { // 4, 2, #
		ts := uint32(1000 * (i + 1))
		for k := 0; k < 5; k++ {
			send(seq, ts, ev, k >= 2)
			seq++
		}
	}
	var got []rune
	timeout := time.After(2 * time.Second)
	for len(got) < 3 {
		select {
		case d := <-e.Digits():
			got = append(got, d)
		case <-timeout:
			t.Fatalf("digits %q", string(got))
		}
	}
	if string(got) != "42#" {
		t.Fatalf("digits %q, want 42#", string(got))
	}
	select {
	case d := <-e.Digits():
		t.Fatalf("extra digit %q", d)
	case <-time.After(100 * time.Millisecond):
	}
	// The endpoint latched on to where the party sends from.
	if e.Remote().Port() != uint16(port) {
		t.Fatalf("remote %s", e.Remote())
	}
}

// TestBridge: what each party says reaches the other, across codecs.
func TestBridge(t *testing.T) {
	s := newServer(t, 45400)
	// Two calls: x (G.722) and y (PCMA), each with a far end endpoint.
	x, _ := s.NewEndpoint()
	xFar, _ := s.NewEndpoint()
	y, _ := s.NewEndpoint()
	yFar, _ := s.NewEndpoint()
	for _, e := range []*Endpoint{x, xFar, y, yFar} {
		defer e.Close()
	}
	ans, _ := x.Answer(xFar.Offer())
	_ = xFar.Accept(ans)
	s.SetCodecs([]string{"PCMA"})
	ans, _ = y.Answer(yFar.Offer())
	_ = yFar.Accept(ans)
	if x.Codec() != "G722" || y.Codec() != "PCMA" {
		t.Fatalf("codecs %s and %s", x.Codec(), y.Codec())
	}
	stop := Bridge(x, y)
	defer stop()
	rec := Record(yFar, 3*time.Second)
	tone, _ := Tone("tone:700")
	<-xFar.Play(limit(tone, time.Second))
	time.Sleep(300 * time.Millisecond)
	got := rec.Audio()
	if got.Rate != 8000 || len(got.PCM) < 4000 {
		t.Fatalf("far end of y heard %v at %d Hz", got.Duration(), got.Rate)
	}
	if l := level(got.PCM, 8000, 700); l < 0.3 {
		t.Fatalf("bridged tone level %.2f", l)
	}
}
