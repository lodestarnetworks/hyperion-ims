package sdp

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// FuzzParse: Parse refuses or reads any input within the limits, Codecs
// agrees with the reference, a description written back reads the same,
// and nothing that rewrites one panics.
func FuzzParse(f *testing.F) {
	head := "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nc=IN IP4 1.2.3.4\r\nt=0 0\r\n"
	for _, s := range []string{
		volteOffer,
		browserOffer(1),
		strings.ReplaceAll(volteOffer, "\r\n", "\n"),
		// The review's reproductions, smaller: many formats and lines, many
		// m-lines.
		head + "m=audio 4000 RTP/AVP" + strings.Repeat(" 0", 200) + "\r\n" + strings.Repeat("a=x\r\n", 300),
		head + strings.Repeat("m=audio 4000 RTP/AVP 0\r\n", 40),
		"v=0\r\nm=audio 4000 RTP/AVP 0 8 9 18 101 96 96 13\r\nb=as: 64\r\na=rtpmap:101 telephone-event/8000\r\n" +
			"a=fmtp:101 0-16\r\na=fmtp:101  0-15 \r\na=rtpmap:96 AMR/8000/1\r\na=rtpmap:96 amr-wb\r\n" +
			"a=rtpmap:8\r\na=rtpmap:9 G722/x/2\r\na=rtpmap: 0 PCMU/8000\r\na=fmtp:13\r\n",
		"v=0\r\nm=video 0/2 RTP/AVPF 97 98\r\nb=AS:512\r\na=rtpmap:97 H264/90000\r\na=rtpmap:97 /\r\n" +
			"a=fmtp:98\ta=b\r\na=inactive\r\nm=message 9 TCP/MSRP *\r\na=accept-types:message/cpim\r\n",
		"v=0\r\nc=IN IP6 2001:db8::1/64\r\na=sendonly\r\nm=audio 1 RTP/AVP 0\r\na=candidate:1 1 UDP 1 1.2.3.4 5 typ host\r\n",
		"v=0\r\n\r=x\r\nm= audio  +4000/+2 RTP/AVP 0\r\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { checkSDP(t, b) })
}

func checkSDP(t *testing.T, b []byte) {
	s, err := Parse(b)
	if err != nil {
		if !errors.Is(err, ErrSDP) {
			t.Fatalf("error %v is not an ErrSDP", err)
		}
		return
	}
	if len(b) > MaxSize || len(s.Media) > MaxMedia {
		t.Fatalf("%d bytes and %d m-lines read", len(b), len(s.Media))
	}
	for _, m := range s.Media {
		if len(m.Formats) > MaxFormats || m.NumPorts < 1 {
			t.Fatalf("m-line %q read", m.MLine())
		}
		if got, want := m.Codecs(), refCodecs(m); !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: codecs %+v, want %+v", m.MLine(), got, want)
		}
	}
	// Written with CRLF line ends, a description read with LF ones grows.
	if out := s.Bytes(); len(out) <= MaxSize {
		again, err := Parse(out)
		if err != nil || !reflect.DeepEqual(s, again) {
			t.Fatalf("written back as %q, which reads differently (%v)", out, err)
		}
	}
	s.Origin()
	s.BumpVersion()
	s.SetOriginAddr(netip.MustParseAddr("192.0.2.1"))
	s.Addr(nil)
	s.Direction(nil)
	s.Held()
	s.StripICE()
	for _, m := range s.Media {
		s.Addr(m)
		s.Direction(m)
		s.Bandwidth(m, "AS")
		s.LinesText(m)
		s.Attr(m, "rtcp")
		m.Attrs("rtcp-fb")
		m.KeepOnly([]string{"AMR-WB", "PCMA"}, true)
		m.RemoveFormats(func(c Codec) bool { return c.Dynamic })
		m.SetAttr("ptime", "20")
		m.DelAttr("ptime")
		s.SetAddr(m, netip.MustParseAddr("2001:db8::1"))
	}
	s.SetAddr(nil, netip.MustParseAddr("192.0.2.2"))
	if _, err := Parse(s.Bytes()); err != nil && !errors.Is(err, ErrLimit) {
		t.Fatalf("a rewritten description does not read: %v", err)
	}
	RejectMedia(b, "192.0.2.1")
}
