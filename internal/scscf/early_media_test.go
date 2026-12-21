package scscf

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestCarrierEarlyMediaHeader(t *testing.T) {
	on, off := true, false
	sdp := []byte("v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\n")
	invite := func(pem string) *sip.Message {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:442079460000@carrier.test"}
		if pem != "" {
			m.Set(sip.HdrPEarlyMedia, pem)
		}
		return m
	}
	reply := func(code int, body bool, carrierSays string) *sip.Message {
		m := &sip.Message{StatusCode: code}
		if carrierSays != "" {
			m.Set(sip.HdrPEarlyMedia, carrierSays)
		}
		if body {
			m.SetBody("application/sdp", sdp)
		}
		return m
	}
	for _, tc := range []struct {
		name    string
		caller  string // the caller's P-Early-Media
		trunk   *bool
		replies []*sip.Message
		want    []string // P-Early-Media of each reply as passed on ("" for none)
	}{
		{"a handset, the carrier's ringing", "supported", &on, []*sip.Message{reply(183, true, "")}, []string{"sendrecv"}},
		{"media first, then a bare 180: still to be heard", "supported", &on, []*sip.Message{reply(183, true, ""), reply(180, false, "")}, []string{"sendrecv", "sendrecv"}},
		{"a bare 180 first: the handset rings itself", "supported", &on, []*sip.Message{reply(180, false, "sendrecv"), reply(183, true, "")}, []string{"", "sendrecv"}},
		{"a 180 with media", "supported", &on, []*sip.Message{reply(180, true, "gated")}, []string{"sendrecv"}},
		{"a caller that did not ask: a desk phone plays it anyway", "", &on, []*sip.Message{reply(183, true, "sendonly")}, []string{""}},
		{"early media switched off on the trunk", "supported", &off, []*sip.Message{reply(183, true, "sendrecv")}, []string{""}},
		{"unset on a trunk made by hand (defaults not applied): off", "supported", nil, []*sip.Message{reply(183, true, "")}, []string{""}},
	} {
		heard := false
		inv := invite(tc.caller)
		for i, resp := range tc.replies {
			carrierEarlyMedia(inv, &config.Trunk{EarlyMedia: tc.trunk}, resp, &heard)
			got := resp.Values(sip.HdrPEarlyMedia)
			if (tc.want[i] == "" && len(got) != 0) || (tc.want[i] != "" && (len(got) != 1 || got[0] != tc.want[i])) {
				t.Errorf("%s: reply %d (%d) carries P-Early-Media %v, want %q", tc.name, i, resp.StatusCode, got, tc.want[i])
			}
		}
	}
	// Loaded configuration has it on unless it says otherwise.
	c := config.Default()
	c.Routing.Trunks = []config.Trunk{{ID: "a"}, {ID: "b", EarlyMedia: &off}}
	c.ApplyDefaults()
	if !config.On(c.Routing.Trunks[0].EarlyMedia) || config.On(c.Routing.Trunks[1].EarlyMedia) {
		t.Errorf("early_media defaults: %v, %v, want on and off", c.Routing.Trunks[0].EarlyMedia, c.Routing.Trunks[1].EarlyMedia)
	}
}
