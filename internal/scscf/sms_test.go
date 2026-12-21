package scscf

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestPreferred: caller preferences (RFC 3841) pick the contacts a request
// may reach by their feature tags (RFC 3840).
func TestPreferred(t *testing.T) {
	contacts := []registrar.Contact{
		{URI: "sip:volte-sms@10.0.0.1", Params: `;+sip.instance="<urn:gsma:imei:1>";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";+g.3gpp.smsip`},
		{URI: "sip:volte@10.0.0.2", Params: `;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`},
		{URI: "sip:plain@10.0.0.3"},
		{URI: "sip:video@10.0.0.4", Params: `;video;+g.3gpp.smsip=FALSE`},
	}
	uris := func(cs []registrar.Contact) string {
		s := ""
		for _, c := range cs {
			s += c.URI + " "
		}
		return s
	}
	for _, tc := range []struct {
		accept, reject string
		want           string
	}{
		// SMS over IP: only a device that lists +g.3gpp.smsip.
		{accept: "*;+g.3gpp.smsip;require;explicit", want: "sip:volte-sms@10.0.0.1 "},
		// Without explicit: devices that do not mention the tag stay; one
		// that says FALSE goes.
		{accept: "*;+g.3gpp.smsip;require", want: "sip:volte-sms@10.0.0.1 sip:volte@10.0.0.2 sip:plain@10.0.0.3 "},
		// A token list: any shared value matches.
		{accept: `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,urn%3Aother";require;explicit`, want: "sip:volte-sms@10.0.0.1 sip:volte@10.0.0.2 "},
		// Without require, preferences only order: every contact stays.
		{accept: "*;+g.3gpp.smsip", want: "sip:volte-sms@10.0.0.1 sip:volte@10.0.0.2 sip:plain@10.0.0.3 sip:video@10.0.0.4 "},
		// Reject-Contact removes the devices that match.
		{reject: "*;+g.3gpp.smsip", want: "sip:volte@10.0.0.2 sip:plain@10.0.0.3 sip:video@10.0.0.4 "},
		{reject: "*;video", want: "sip:volte-sms@10.0.0.1 sip:volte@10.0.0.2 sip:plain@10.0.0.3 "},
		{want: "sip:volte-sms@10.0.0.1 sip:volte@10.0.0.2 sip:plain@10.0.0.3 sip:video@10.0.0.4 "},
	} {
		m := &sip.Message{Method: sip.MethodMessage}
		if tc.accept != "" {
			m.Headers = append(m.Headers, sip.Header{Name: sip.HdrAcceptContact, Value: tc.accept})
		}
		if tc.reject != "" {
			m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRejectContact, Value: tc.reject})
		}
		if got := uris(preferred(m, contacts)); got != tc.want {
			t.Fatalf("accept %q reject %q: %s, want %s", tc.accept, tc.reject, got, tc.want)
		}
	}
}

func TestIsSMS(t *testing.T) {
	m := &sip.Message{Method: sip.MethodMessage}
	m.SetBody("Application/Vnd.3gpp.SMS; charset=binary", []byte{0, 1})
	if !isSMS(m) {
		t.Fatal("the SMS type, in any case and with parameters, is SMS")
	}
	m.SetBody("text/plain", []byte("hi"))
	if isSMS(m) {
		t.Fatal("a pager-mode MESSAGE is not SMS")
	}
}
