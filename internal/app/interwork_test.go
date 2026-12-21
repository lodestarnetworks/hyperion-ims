package app

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// voLTEHeaders are what a VoLTE handset puts in its INVITEs: the security
// agreement of its IPsec associations (RFC 3329) and QoS preconditions
// (RFC 3312).
var voLTEHeaders = []sip.Header{
	{Name: sip.HdrRequire, Value: "sec-agree, precondition"},
	{Name: sip.HdrProxyRequire, Value: "sec-agree"},
	{Name: sip.HdrSecurityVerify, Value: "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=1111;spi-s=2222;port-c=5100;port-s=6100"},
	{Name: sip.HdrSupported, Value: "precondition, sec-agree, gruu"},
}

func preconditionSDP(port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n"+
		"a=curr:qos local none\r\na=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=des:qos optional remote sendrecv\r\n"+
		"a=sendrecv\r\n", port))
}

// TestVoLTEInterworking: a handset's security agreement ends at the
// P-CSCF, so another handset gets the call with its preconditions only. A
// carrier or media server (Carrier, FreeSWITCH) gets neither: they answer
// 420 (Bad Extension) to an option tag they lack, as the edge proxy's first live
// calls showed.
func TestVoLTEInterworking(t *testing.T) {
	carrier := newCarrier(t)
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "london", Name: "London", Enabled: true, Priority: 100,
			Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"carrier"}}}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	rang := make(chan *sip.Message, 1)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- inv; return 200, pcmaSDP(41300) })

	// Handset to handset: no security agreement, preconditions kept.
	dlg, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", preconditionSDP(41100), voLTEHeaders...)
	if err != nil {
		t.Fatalf("call to a handset: %v %+v", err, res)
	}
	var inv *sip.Message
	select {
	case inv = <-rang:
	case <-time.After(3 * time.Second):
		t.Fatal("the other handset did not ring")
	}
	for _, h := range []string{sip.HdrRequire, sip.HdrProxyRequire} {
		if inv.HasOption(h, "sec-agree") {
			t.Fatalf("the security agreement reached the other handset: %s: %v", h, inv.Values(h))
		}
	}
	if inv.Has(sip.HdrSecurityVerify) {
		t.Fatalf("Security-Verify reached the other handset: %s", inv.Get(sip.HdrSecurityVerify))
	}
	if !inv.HasOption(sip.HdrRequire, "precondition") || !strings.Contains(string(inv.Body), "a=des:qos") {
		t.Fatalf("the preconditions were lost between handsets: Require %v\n%s", inv.Values(sip.HdrRequire), inv.Body)
	}
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}

	// Handset to the carrier: plain SIP.
	dlg, res, err = alice.InviteBody(ctx, "tel:+442079460000", "application/sdp", preconditionSDP(41100), voLTEHeaders...)
	if err != nil {
		t.Fatalf("call to the carrier: %v %+v", err, res)
	}
	inv = carrier.lastInvite()
	if inv == nil {
		t.Fatal("the carrier got no INVITE")
	}
	for _, h := range []string{sip.HdrRequire, sip.HdrProxyRequire, sip.HdrSecurityVerify, sip.HdrSecurityClient} {
		if inv.Has(h) {
			t.Fatalf("the carrier got %s: %v", h, inv.Values(h))
		}
	}
	if got := inv.Values(sip.HdrSupported); len(got) != 1 || got[0] != "100rel" {
		t.Fatalf("Supported to the carrier: %v", got)
	}
	body := string(inv.Body)
	if strings.Contains(body, "a=curr:") || strings.Contains(body, "a=des:") || !strings.Contains(body, "m=audio ") || !strings.Contains(body, "\r\na=sendrecv\r\n") {
		t.Fatalf("SDP to the carrier:\n%s", body)
	}
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
}
