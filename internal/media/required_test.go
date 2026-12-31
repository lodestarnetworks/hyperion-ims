package media

import (
	"strings"
	"testing"
)

func TestRequiredRelaySDP(t *testing.T) {
	const session = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n"
	const audio = "m=audio 4000 RTP/AVP 8\r\n"
	const disabled = "m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n"
	const source = session + audio + disabled
	offer, err := ValidateRelaySDP([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"empty", "", false},
		{"echo", source, false},
		{"changed-address", strings.ReplaceAll(source, "192.0.2.10", "192.0.2.20"), true},
		{"changed-port", strings.Replace(source, "4000", "4002", 1), true},
		{"override", strings.ReplaceAll(session, "192.0.2.10", "192.0.2.20") + audio + "c=IN IP4 192.0.2.10\r\n" + disabled, false},
		{"multiport", strings.Replace(source, "4000", "4002/2", 1), false},
		{"unsupported", strings.Replace(source, "application 0", "application 1234", 1), false},
		{"missing", session + audio, false},
		{"missing-address", strings.Replace(source, "c=IN IP4 192.0.2.10\r\n", "", 1), false},
	} {
		if RelayRewrote(offer, []byte(tc.body)) != tc.valid {
			t.Errorf("unexpected result for %s", tc.name)
		}
	}
}
