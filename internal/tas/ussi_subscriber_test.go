package tas

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"strings"
	"testing"
)

func TestUSSIClassification(t *testing.T) {
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:*21*123%23;phone-context=example.org@example.org;user=dialstring"}
	if _, ok := ussdOf(m); ok {
		t.Fatal("spoken service code treated as USSI")
	}
	m.Add(sip.HdrRecvInfo, "other, G.3GPP.USSD")
	if s, ok := ussdOf(m); !ok || s != "*21*123#" {
		t.Fatalf("URI fallback %q", s)
	}
	m.SetBody(ussdType, []byte("<ussd-data><ussd-string>*100#</ussd-string></ussd-data>"))
	if s, ok := ussdOf(m); !ok || s != "*100#" {
		t.Fatalf("XML precedence %q", s)
	}
	for _, v := range []string{"", "<", "<ussd-data/>", "<ussd-data><ussd-string>x</ussd-string><ussd-string>*31#</ussd-string></ussd-data>", "<ussd-data><ussd-string>1</ussd-string></ussd-data><extra/>", "<ussd-data><ussd-string>" + strings.Repeat("1", 183) + "</ussd-string></ussd-data>"} {
		m.SetBody(ussdType, []byte(v))
		if s, ok := ussdOf(m); !ok || s != "" {
			t.Fatalf("bad body fell back to dial string: %q", s)
		}
	}
	m.SetBody("application/sdp", []byte("v=0\r\n"))
	for _, uri := range []string{"tel:121", "tel:999", "sip:*100@test", "sip:123@example.org;user=dialstring"} {
		m.RequestURI = uri
		if m.USSIInvite() {
			t.Fatalf("voice call %s classified as USSI", uri)
		}
	}
}
func TestUSSIRequiresMatchingACK(t *testing.T) {
	d := &dialog{callID: "dialog-id", acked: make(chan struct{})}
	d.ussi = &ussdSession{d: d, fromTag: "sender", toTag: "recipient", invite: 7}
	ack := &sip.Message{Method: sip.MethodAck}
	ack.Set(sip.HdrCSeq, "7 ACK")
	ack.Set(sip.HdrCallID, d.callID)
	ack.Set(sip.HdrFrom, "<sip:user@test>;tag=sender")
	ack.Set(sip.HdrTo, "<sip:service@test>;tag=recipient")
	for k, v := range map[string]string{sip.HdrCallID: "other", sip.HdrFrom: "<sip:user@test>;tag=other", sip.HdrTo: "<sip:service@test>;tag=other", sip.HdrCSeq: "8 ACK"} {
		other := ack.Clone()
		other.Set(k, v)
		d.onAck(other)
		select {
		case <-d.acked:
			t.Fatalf("unexpected ACK for %s", k)
		default:
		}
	}
	d.onAck(ack)
	select {
	case <-d.acked:
	default:
		t.Fatal("valid ACK ignored")
	}
}
func TestUSSINonPhoneIdentity(t *testing.T) {
	const key = "sip:001010000000001@example.invalid"
	for _, app := range []string{"my-number", "voicemail-status", "call-settings"} {
		got := new(TAS).subscriberInfo(served{key: key, orig: true, reg: true}, app)
		if !strings.Contains(got, "unavailable") || strings.Contains(got, "00101") {
			t.Fatalf("private identity in result: %s", got)
		}
	}
}
