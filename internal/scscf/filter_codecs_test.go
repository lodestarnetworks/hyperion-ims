package scscf

import (
	"errors"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// TestFilterCodecs: a trunk's codec list is applied to the offer, an offer
// with none of its codecs is refused, and an offer beyond the SDP limits is
// refused as too large instead of reaching the carrier unfiltered.
func TestFilterCodecs(t *testing.T) {
	offer := "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" +
		"m=audio 4000 RTP/AVP 0 8 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n"
	out, err := filterCodecs([]byte(offer), []string{"PCMA"}, true)
	if err != nil || strings.Contains(string(out), "PCMU") || !strings.Contains(string(out), "PCMA") || !strings.Contains(string(out), "telephone-event") {
		t.Fatalf("filtered offer (err %v):\n%s", err, out)
	}
	noDTMF := strings.NewReplacer(" 0 8 101", " 0 8", "a=rtpmap:101 telephone-event/8000\r\n", "").Replace(offer)
	if out, err := filterCodecs([]byte(noDTMF), []string{"G722"}, true); !errors.Is(err, errNoCodecAllowed) || out != nil {
		t.Fatalf("offer with no allowed codec: err %v, %d bytes passed on", err, len(out))
	}
	// DTMF alone carries no voice. An emergency call goes on with it.
	if out, err := filterCodecs([]byte(offer), []string{"G722"}, true); !errors.Is(err, errNoCodecAllowed) || out != nil {
		t.Fatalf("offer with only DTMF allowed: err %v, %d bytes passed on", err, len(out))
	}
	if out, err := filterCodecs([]byte(offer), []string{"G722"}, false); err != nil || !strings.Contains(string(out), "m=audio 4000 RTP/AVP 101\r\n") {
		t.Fatalf("the same without the check for speech (err %v):\n%s", err, out)
	}
	big := offer + strings.Repeat("a=x-pad:1\r\n", sdp.MaxLines)
	out, err = filterCodecs([]byte(big), []string{"PCMA"}, true)
	if !core.TooLarge(err) || out != nil {
		t.Fatalf("offer beyond the limits: err %v, %d bytes passed on", err, len(out))
	}
	// An offer the parser cannot read for another reason goes on as written.
	odd := []byte("v=0\r\nnot a line\r\n")
	if out, err := filterCodecs(odd, []string{"PCMA"}, true); err != nil || string(out) != string(odd) {
		t.Fatalf("unreadable offer: err %v, out %q", err, out)
	}
}
