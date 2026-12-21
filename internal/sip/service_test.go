package sip

import (
	"slices"
	"testing"
)

const mmtel = "urn:urn-7:3gpp-service.ims.icsi.mmtel"

func TestFeatureICSIs(t *testing.T) {
	m := &Message{Method: MethodInvite, RequestURI: "tel:+447700900102"}
	m.Headers = []Header{
		{Name: HdrAcceptContact, Value: `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";explicit;require`},
		{Name: HdrAcceptContact, Value: `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session"`},
		{Name: HdrContact, Value: `<sip:a@10.0.0.1:5060>;+sip.instance="<urn:gsma:imei:1-2-3>";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";video`},
	}
	want := []string{mmtel, "urn:urn-7:3gpp-service.ims.icsi.oma.cpm.session"}
	if got := FeatureICSIs(m); !slices.Equal(got, want) {
		t.Fatalf("FeatureICSIs = %q, want %q", got, want)
	}
	if got := FeatureICSIs(&Message{Method: MethodMessage}); len(got) != 0 {
		t.Fatalf("no feature tags: %q", got)
	}
}

func TestServiceValues(t *testing.T) {
	m := &Message{Method: MethodInvite}
	m.Headers = []Header{
		{Name: HdrPPreferredService, Value: mmtel + ", urn:urn-7:3gpp-service.ims.icsi.mmtel.gsma.ipcall"},
		{Name: HdrPPreferredService, Value: "urn:urn-7:3gpp-application.ims.iari.rcse.im"},
	}
	want := []string{mmtel, "urn:urn-7:3gpp-service.ims.icsi.mmtel.gsma.ipcall", "urn:urn-7:3gpp-application.ims.iari.rcse.im"}
	if got := ServiceValues(m, HdrPPreferredService); !slices.Equal(got, want) {
		t.Fatalf("ServiceValues = %q, want %q", got, want)
	}
}
