package sdp

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const volteOffer = "v=0\r\n" +
	"o=- 1 1 IN IP6 2001:db8::1\r\n" +
	"s=-\r\n" +
	"c=IN IP6 2001:db8::1\r\n" +
	"b=AS:41\r\n" +
	"t=0 0\r\n" +
	"m=audio 49152 RTP/AVP 116 107 118 96 111 110\r\n" +
	"b=AS:41\r\n" +
	"b=RS:0\r\n" +
	"b=RR:0\r\n" +
	"a=rtpmap:116 AMR-WB/16000/1\r\n" +
	"a=fmtp:116 mode-change-capability=2;max-red=0\r\n" +
	"a=rtpmap:107 AMR-WB/16000/1\r\n" +
	"a=fmtp:107 octet-align=1;mode-change-capability=2;max-red=0\r\n" +
	"a=rtpmap:118 AMR/8000/1\r\n" +
	"a=fmtp:118 mode-change-capability=2;max-red=0\r\n" +
	"a=rtpmap:96 AMR/8000/1\r\n" +
	"a=fmtp:96 octet-align=1;mode-change-capability=2;max-red=0\r\n" +
	"a=rtpmap:111 telephone-event/16000\r\n" +
	"a=fmtp:111 0-15\r\n" +
	"a=rtpmap:110 telephone-event/8000\r\n" +
	"a=fmtp:110 0-15\r\n" +
	"a=curr:qos local none\r\n" +
	"a=curr:qos remote none\r\n" +
	"a=des:qos mandatory local sendrecv\r\n" +
	"a=des:qos optional remote sendrecv\r\n" +
	"a=sendrecv\r\n" +
	"a=ptime:20\r\n" +
	"a=maxptime:240\r\n"

// browserOffer is the shape of a WebRTC offer: audio, video streams with
// some twenty codecs and their retransmission formats each, and a data
// channel.
func browserOffer(videos int) string {
	var b strings.Builder
	b.WriteString("v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n")
	b.WriteString("a=group:BUNDLE 0 1 2\r\na=extmap-allow-mixed\r\na=msid-semantic: WMS stream\r\n")
	section := func(kind, proto string, pts []int, lines func(pt int)) {
		b.WriteString("m=" + kind + " 9 " + proto)
		for _, pt := range pts {
			b.WriteString(" " + strconv.Itoa(pt))
		}
		b.WriteString("\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n")
		b.WriteString("a=ice-ufrag:Ab3d\r\na=ice-pwd:0123456789abcdefghijklmn\r\na=ice-options:trickle\r\n")
		b.WriteString("a=fingerprint:sha-256 " + strings.Repeat("AB:", 31) + "AB\r\na=setup:actpass\r\na=mid:0\r\n")
		for i := 1; i <= 12; i++ {
			b.WriteString("a=extmap:" + strconv.Itoa(i) + " http://www.webrtc.org/experiments/rtp-hdrext/ext-" + strconv.Itoa(i) + "\r\n")
		}
		b.WriteString("a=sendrecv\r\na=msid:stream track\r\na=rtcp-mux\r\na=rtcp-rsize\r\n")
		for _, pt := range pts {
			lines(pt)
		}
		b.WriteString("a=ssrc-group:FID 1111 2222\r\na=ssrc:1111 cname:abcdefgh\r\na=ssrc:1111 msid:stream track\r\n")
		b.WriteString("a=ssrc:2222 cname:abcdefgh\r\na=ssrc:2222 msid:stream track\r\n")
	}
	var audio []int
	for pt := 100; pt < 115; pt++ {
		audio = append(audio, pt)
	}
	section("audio", "UDP/TLS/RTP/SAVPF", audio, func(pt int) {
		b.WriteString("a=rtpmap:" + strconv.Itoa(pt) + " opus/48000/2\r\n")
		b.WriteString("a=rtcp-fb:" + strconv.Itoa(pt) + " transport-cc\r\n")
		b.WriteString("a=fmtp:" + strconv.Itoa(pt) + " minptime=10;useinbandfec=1\r\n")
	})
	for v := 0; v < videos; v++ {
		var video []int
		for pt := 35; pt < 75; pt++ {
			video = append(video, pt)
		}
		section("video", "UDP/TLS/RTP/SAVPF", video, func(pt int) {
			p := strconv.Itoa(pt)
			if pt%2 == 0 {
				b.WriteString("a=rtpmap:" + p + " rtx/90000\r\na=fmtp:" + p + " apt=" + strconv.Itoa(pt-1) + "\r\n")
				return
			}
			b.WriteString("a=rtpmap:" + p + " H264/90000\r\n")
			for _, fb := range []string{"goog-remb", "transport-cc", "ccm fir", "nack", "nack pli"} {
				b.WriteString("a=rtcp-fb:" + p + " " + fb + "\r\n")
			}
			b.WriteString("a=fmtp:" + p + " level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n")
		})
	}
	b.WriteString("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:2\r\na=sctp-port:5000\r\n")
	return b.String()
}

// refCodecs is Codecs as it was before it indexed the lines: the reference
// it must agree with.
func refCodecs(m *Media) []Codec {
	out := make([]Codec, 0, len(m.Formats))
	as := 0
	for _, l := range m.Lines {
		if l.Type != 'b' {
			continue
		}
		if k, v, _ := strings.Cut(l.Value, ":"); strings.EqualFold(k, "AS") {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				as = n
			}
		}
	}
	for _, f := range m.Formats {
		c := Codec{PT: f, AS: as}
		if st, ok := staticPT[f]; ok {
			c.Name, c.Rate = st.Name, st.Rate
		} else {
			c.Dynamic = true
		}
		for _, l := range m.Lines {
			if l.Type != 'a' {
				continue
			}
			if v, ok := strings.CutPrefix(l.Value, "rtpmap:"+f+" "); ok {
				parts := strings.Split(strings.TrimSpace(v), "/")
				c.Name = strings.ToUpper(parts[0])
				if len(parts) > 1 {
					c.Rate, _ = strconv.Atoi(parts[1])
				}
				if len(parts) > 2 {
					c.Params = parts[2]
				}
			} else if v, ok := strings.CutPrefix(l.Value, "fmtp:"+f+" "); ok {
				c.Fmtp = strings.TrimSpace(v)
			}
		}
		out = append(out, c)
	}
	return out
}

// TestCodecsSameAsBefore: Codecs reads the same codecs as before from
// ordinary and odd media sections.
func TestCodecsSameAsBefore(t *testing.T) {
	for _, body := range []string{
		volteOffer,
		browserOffer(2),
		"v=0\r\nm=audio 4000 RTP/AVP 0 8 9 18 101 96 96 13\r\nb=as: 64\r\na=rtpmap:101 telephone-event/8000\r\n" +
			"a=fmtp:101 0-16\r\na=fmtp:101  0-15 \r\na=rtpmap:96 AMR/8000/1\r\na=rtpmap:96 amr-wb\r\n" +
			"a=rtpmap:18 G729/8000\r\na=fmtp:18 annexb=no\r\na=rtpmap:8\r\na=rtpmap:9 G722/x/2\r\n" +
			"a=rtpmap: 0 PCMU/8000\r\na=fmtp:13\r\na=RTPMAP:13 CN/16000\r\na=rtpmap:96  amr/16000\r\n",
		"v=0\r\nm=video 0 RTP/AVPF 97 98\r\nb=AS:x\r\nb=AS:512\r\nb=AS:-1\r\na=rtpmap:97 H264/90000\r\n" +
			"a=rtpmap:97 /\r\na=rtpmap:98 VP8/99999999999999999999/a/b\r\na=fmtp:98\ta=b\r\n",
		"v=0\r\nm=message 9 TCP/MSRP *\r\na=accept-types:message/cpim\r\n",
	} {
		s, err := Parse([]byte(body))
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		for _, m := range s.Media {
			if got, want := m.Codecs(), refCodecs(m); !reflect.DeepEqual(got, want) {
				t.Errorf("%s:\n got %+v\nwant %+v", m.MLine(), got, want)
			}
		}
	}
}

// TestCodecsCostIsLinear: a media section with many formats and many lines
// costs the sum of the two, not the product (it was seconds a call). The
// cost is measured by how it grows, not against a time a loaded host can
// overrun: a section with ten times the formats and the lines costs ten
// times as much when the cost is their sum, a hundred times when it is
// their product. One such section is timed against ten sections of a
// tenth of the size, one after another, so that both take about as long
// and the scheduler's and the collector's pauses weigh on both alike; the
// least of several rounds of each is kept.
func TestCodecsCostIsLinear(t *testing.T) {
	// section is a media section of n formats and 4n/5 lines, the last
	// one the rtpmap of a format near the end, with that format's index.
	section := func(n int) (*Media, int) {
		m := &Media{Type: "audio", Port: 4000, Proto: "RTP/AVP"}
		for i := 0; i < n; i++ {
			m.Formats = append(m.Formats, strconv.Itoa(96+i))
		}
		for i := 0; i < n*4/5; i++ {
			m.Lines = append(m.Lines, Line{'a', "x"})
		}
		at := n * 9 / 10
		m.Lines = append(m.Lines, Line{'a', "rtpmap:" + strconv.Itoa(96+at) + " AMR-WB/16000"})
		return m, at
	}
	// read times Codecs and KeepOnly on k sections of n formats each.
	read := func(k, n int) time.Duration {
		ms, at := make([]*Media, k), 0
		for i := range ms {
			ms[i], at = section(n)
		}
		start := time.Now()
		for _, m := range ms {
			c := m.Codecs()
			if len(c) != n || c[at].Name != "AMR-WB" {
				t.Fatalf("codecs: %d, %+v", len(c), c[at])
			}
			if kept := m.KeepOnly([]string{"AMR-WB"}, true); kept != 1 {
				t.Fatalf("%d formats kept", kept)
			}
		}
		return time.Since(start)
	}
	const n = 1000
	var one, ten time.Duration
	for round := 0; round < 5; round++ {
		small, large := read(10, n), read(1, 10*n)
		if round == 0 || small < ten {
			ten = small
		}
		if round == 0 || large < one {
			one = large
		}
	}
	t.Logf("%d formats: %v; ten sections of %d: %v (%.1f times)", 10*n, one, n, ten, float64(one)/float64(ten))
	if one > 4*ten {
		t.Fatalf("%d formats and %d lines took %v, %.1f times what ten sections of a tenth of the size took (%v): the cost grows faster than the section",
			10*n, 10*n*4/5+1, one, float64(one)/float64(ten), ten)
	}
}

// TestParseLimits: descriptions beyond the limits are refused with
// ErrLimit (an ErrSDP too); those at the limits are not.
func TestParseLimits(t *testing.T) {
	head := "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n"
	media := func(n int) string { return strings.Repeat("m=audio 4000 RTP/AVP 0\r\n", n) }
	formats := func(n int) string {
		return "m=audio 4000 RTP/AVP" + strings.Repeat(" 0", n) + "\r\n"
	}
	// head and lines(n) are n lines together.
	lines := func(n int) string { return "m=audio 4000 RTP/AVP 0\r\n" + strings.Repeat("a=x\r\n", n-6) }
	for _, c := range []struct {
		name string
		body string
		err  error
	}{
		{"most m-lines", head + media(MaxMedia), nil},
		{"one m-line too many", head + media(MaxMedia+1), ErrLimit},
		{"most formats", head + formats(MaxFormats), nil},
		{"one format too many", head + formats(MaxFormats+1), ErrLimit},
		{"most lines", head + lines(MaxLines), nil},
		{"one line too many", head + lines(MaxLines+1), ErrLimit},
		{"blank lines are not counted", head + strings.Repeat("\r\n", 2*MaxLines) + media(1), nil},
		{"too long", head + "a=" + strings.Repeat("x", MaxSize) + "\r\n", ErrLimit},
		{"the review's 10000 formats", head + formats(10000), ErrLimit},
		{"the review's 2500 m-lines", head + media(2500), ErrLimit},
		{"port count", head + "m=video 4000/2 RTP/AVP 96\r\n", nil},
		{"port count not a number", head + "m=video 4000/x RTP/AVP 96\r\n", ErrSDP},
		{"port count 0", head + "m=video 4000/0 RTP/AVP 96\r\n", ErrSDP},
		{"port count too large", head + "m=video 4000/65536 RTP/AVP 96\r\n", ErrSDP},
	} {
		s, err := Parse([]byte(c.body))
		if !errors.Is(err, c.err) || (c.err == nil) != (s != nil) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.err)
		}
	}
	if !errors.Is(ErrLimit, ErrSDP) {
		t.Error("ErrLimit is not an ErrSDP")
	}
}

// TestParseKeepsLargeOffers: what handsets and browsers send is far inside
// the limits, and comes back out as it went in.
func TestParseKeepsLargeOffers(t *testing.T) {
	for _, body := range []string{volteOffer, browserOffer(2), browserOffer(4)} {
		s, err := Parse([]byte(body))
		if err != nil {
			t.Fatalf("%d byte offer with %d lines: %v", len(body), strings.Count(body, "\n"), err)
		}
		if out := string(s.Bytes()); out != body {
			t.Fatalf("written back differently:\n%s", out)
		}
	}
	if n := strings.Count(browserOffer(2), "\n"); n > 650 || n < 450 {
		t.Fatalf("a browser offer with two video streams has %d lines", n)
	}
}
