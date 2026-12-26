package mrf

import (
	"errors"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
)

func amrOffer(fmtp string, more string) []byte {
	return []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" +
		"m=audio 45690 RTP/AVP 97" + more + " 101\r\na=rtpmap:97 AMR/8000\r\na=fmtp:97 " + fmtp + "\r\n" +
		"a=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n")
}

// TestAnswerAMRWithoutSpeechModes: an offered AMR whose mode-set names
// none of the codec's modes is AMR without a mode-set, and is answered.
// Its encoder only ever gets one of AMR's speech modes: it used to get
// mode 9, which crashed the process in opencore-amrnb within 20 ms of the
// answer, while the send loop encodes the first frames.
func TestAnswerAMRWithoutSpeechModes(t *testing.T) {
	if _, ok := codec.Lookup("AMR"); !ok {
		t.Skip("AMR not available here")
	}
	s, err := NewServer("127.0.0.1", "", 45600, 45689)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCodecs([]string{"AMR", "PCMA"})
	for _, c := range []struct {
		fmtp, more string
	}{
		{"mode-set=9", ""},
		{"mode-set=8", ""},
		{"mode-set=-1,12", ""},
		{"mode-set=0-7", ""},
		{"mode-set=9", " 8"},
		{"mode-set=0,2,7", " 8"},
	} {
		e, err := s.NewEndpoint()
		if err != nil {
			t.Fatal(err)
		}
		answer, err := e.Answer(amrOffer(c.fmtp, c.more))
		if err != nil || e.Codec() != "AMR" {
			t.Errorf("AMR %s: %v, codec %q\n%s", c.fmtp, err, e.Codec(), answer)
		}
		time.Sleep(50 * time.Millisecond) // the send loop encodes a few frames
		e.Close()
	}
	// The answer to an offer of ours is held to the same rule, and AMR
	// with options the codec cannot honour is still refused.
	for _, c := range []struct {
		fmtp string
		ok   bool
	}{
		{"mode-set=9", true},
		{"mode-set=9;crc=1", false},
	} {
		e, err := s.NewEndpoint()
		if err != nil {
			t.Fatal(err)
		}
		_ = e.Offer()
		answer := strings.Replace(string(amrOffer(c.fmtp, "")), "m=audio 45690 RTP/AVP 97 101", "m=audio 45690 RTP/AVP 97", 1)
		err = e.Accept([]byte(answer))
		if c.ok && (err != nil || e.Codec() != "AMR") || !c.ok && !errors.Is(err, ErrNoCodec) {
			t.Errorf("an answer with AMR %s: %v (codec %q)", c.fmtp, err, e.Codec())
		}
		time.Sleep(50 * time.Millisecond)
		e.Close()
	}
}
