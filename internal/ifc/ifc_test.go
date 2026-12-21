package ifc

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A document in the shape Hyperion HSS (and most HSSs) return in SAA.
const doc = `<?xml version="1.0" encoding="UTF-8"?>
<IMSSubscription xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="CxDataType.xsd">
<PrivateID>999700000000001@ims.mnc070.mcc999.3gppnetwork.org</PrivateID>
<ServiceProfile>
 <PublicIdentity><BarringIndication>1</BarringIndication><Identity>sip:999700000000001@ims.mnc070.mcc999.3gppnetwork.org</Identity><Extension><IdentityType>0</IdentityType></Extension></PublicIdentity>
 <PublicIdentity><Identity>sip:+447700900001@ims.mnc070.mcc999.3gppnetwork.org</Identity><Extension><IdentityType>0</IdentityType><Extension><DisplayName>Alice</DisplayName></Extension></Extension></PublicIdentity>
 <PublicIdentity><Identity>tel:+447700900001</Identity></PublicIdentity>
 <CoreNetworkServicesAuthorization><SubscribedMediaProfileId>0</SubscribedMediaProfileId></CoreNetworkServicesAuthorization>
 <InitialFilterCriteria><Priority>10</Priority>
  <TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
   <SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>
   <SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>MESSAGE</Method></SPT>
   <SPT><ConditionNegated>0</ConditionNegated><Group>1</Group><SessionCase>0</SessionCase></SPT>
  </TriggerPoint>
  <ApplicationServer><ServerName>sip:mmtel.example</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer>
 </InitialFilterCriteria>
 <InitialFilterCriteria><Priority>20</Priority>
  <TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>
   <SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>
   <SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><SessionCase>2</SessionCase></SPT>
  </TriggerPoint>
  <ApplicationServer><ServerName>sip:voicemail.example</ServerName><DefaultHandling>1</DefaultHandling></ApplicationServer>
  <ProfilePartIndicator>1</ProfilePartIndicator>
 </InitialFilterCriteria>
 <InitialFilterCriteria><Priority>30</Priority>
  <TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>
   <SPT><ConditionNegated>1</ConditionNegated><Group>0</Group><SIPHeader><Header>Accept-Contact</Header><Content>video</Content></SIPHeader></SPT>
   <SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><SessionDescription><Line>m</Line><Content>audio</Content></SessionDescription></SPT>
  </TriggerPoint>
  <ApplicationServer><ServerName>sip:audio-only.example</ServerName><DefaultHandling>0</DefaultHandling>
   <Extension><IncludeRegisterRequest/></Extension></ApplicationServer>
 </InitialFilterCriteria>
</ServiceProfile>
</IMSSubscription>`

func msg(method string, body string, hdrs ...sip.Header) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: "tel:+447700900002", Headers: hdrs}
	if body != "" {
		m.SetBody("application/sdp", []byte(body))
	}
	return m
}

func TestParseProfile(t *testing.T) {
	s, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if s.PrivateID != "999700000000001@ims.mnc070.mcc999.3gppnetwork.org" || len(s.Profiles) != 1 || len(s.Profiles[0].IFCs) != 3 {
		t.Fatalf("parsed %+v", s)
	}
	if id := s.Identity("sip:999700000000001@ims.mnc070.mcc999.3gppnetwork.org"); id == nil || !id.Barred {
		t.Fatal("barring indication lost")
	}
	if id := s.Identity("sip:+447700900001@IMS.mnc070.mcc999.3gppnetwork.org;user=phone"); id == nil || id.DisplayName != "Alice" {
		t.Fatalf("identity lookup by AOR: %+v", id)
	}
	if s.ProfileFor("tel:+44-7700-900001") == nil {
		t.Fatal("tel identity with visual separators")
	}
	if !s.Profiles[0].IFCs[2].AS.IncludeRegisterRequest {
		t.Fatal("IncludeRegisterRequest extension lost")
	}
}

func TestTriggerEvaluation(t *testing.T) {
	s, _ := Parse([]byte(doc))
	f := s.Profiles[0].IFCs
	sdpAudio := "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\n"
	cases := []struct {
		name string
		ifc  int
		c    Context
		want bool
	}{
		{"CNF: INVITE and originating", 0, Context{Msg: msg("INVITE", ""), SessionCase: Originating, Registered: true}, true},
		{"CNF: MESSAGE and originating", 0, Context{Msg: msg("MESSAGE", ""), SessionCase: Originating, Registered: true}, true},
		{"CNF: INVITE but terminating", 0, Context{Msg: msg("INVITE", ""), SessionCase: TerminatingRegistered, Registered: true}, false},
		{"CNF: SUBSCRIBE originating", 0, Context{Msg: msg("SUBSCRIBE", ""), SessionCase: Originating, Registered: true}, false},
		{"DNF + unregistered part: unregistered INVITE", 1, Context{Msg: msg("INVITE", ""), SessionCase: TerminatingUnregistered, Registered: false}, true},
		{"profile part unregistered skips registered users", 1, Context{Msg: msg("INVITE", ""), SessionCase: TerminatingUnregistered, Registered: true}, false},
		{"DNF needs both SPTs of the group", 1, Context{Msg: msg("INVITE", ""), SessionCase: TerminatingRegistered, Registered: false}, false},
		{"negated header + SDP audio", 2, Context{Msg: msg("INVITE", sdpAudio)}, true},
		{"negation excludes video Accept-Contact", 2, Context{Msg: msg("INVITE", sdpAudio, sip.Header{Name: sip.HdrAcceptContact, Value: "*;video"})}, false},
		{"no SDP no match", 2, Context{Msg: msg("INVITE", "")}, false},
	}
	for _, tc := range cases {
		if got := f[tc.ifc].Matches(&tc.c); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	// Next walks priorities in order and resumes after an AS returns.
	c := &Context{Msg: msg("INVITE", sdpAudio), SessionCase: Originating, Registered: true}
	first := s.Next("tel:+447700900001", -1, c)
	if first == nil || first.Priority != 10 {
		t.Fatalf("first iFC %+v", first)
	}
	second := s.Next("tel:+447700900001", first.Priority, c)
	if second == nil || second.Priority != 30 {
		t.Fatalf("after priority 10 expected 30, got %+v", second)
	}
	if s.Next("tel:+447700900001", 30, c) != nil {
		t.Fatal("no iFC after the last")
	}
}
