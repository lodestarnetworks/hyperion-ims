package smsc

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

func TestSenderURIUKPresentation(t *testing.T) {
	cfg := &config.Config{}
	cfg.ApplyDefaults()
	k := &compiled{cfg: cfg.SMS, domain: "ims.example"}
	for _, tc := range []struct{ from, want string }{
		{"447700900123", "+447700900123"},
		{"+447700900123", "+447700900123"},
		{"441632960123", "+441632960123"},
		{"44700", "44700"},
		{"440770090012", "440770090012"},
		{"07700900123", "07700900123"},
		{"44123Desk", "44123Desk"},
		{"12025550123", "12025550123"},
	} {
		if got := k.senderURI(tc.from); got != "sip:"+tc.want+"@ims.example" {
			t.Errorf("senderURI(%q) = %q", tc.from, got)
		}
	}
	k.cfg.SenderURI = "sip:+{from}@{domain};user=phone"
	if got := k.senderURI("447700900123"); got != "sip:+447700900123@ims.example;user=phone" {
		t.Errorf("template already supplies plus: %s", got)
	}
	k.cfg.SenderURI = "sip:gw-{from}@{domain}"
	if got := k.senderURI("447700900123"); got != "sip:gw-447700900123@ims.example" {
		t.Errorf("modified gateway user: %s", got)
	}
}

func TestUKMessageFromAndAddressEncoding(t *testing.T) {
	cfg := &config.Config{}
	cfg.ApplyDefaults()
	k := &compiled{cfg: cfg.SMS, domain: "ims.example"}
	const from, to = "447700900123", "447700900124"
	p, err := sms.EncodePart("test", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := sms.NewDeliver(sms.Number(from), 0, p, time.Unix(1700000000, 0).UTC())
	ruri := k.handsetURI(to)
	m := new(SMSC).newMessage(k, ruri, k.senderURI(from), ruri, sms.DataToMS(7, k.serviceCentre(from), d.Bytes()))
	a, err := m.FromAddr()
	if err != nil || a.URI.String() != "sip:+447700900123@ims.example" || m.RequestURI != "sip:+447700900124@ims.example" {
		t.Fatalf("unexpected addressing: %v %v %v", a, m.RequestURI, err)
	}
	rp, err := sms.ParseRP(m.Body)
	if err != nil || rp.Ref != 7 || rp.OA == nil || rp.OA.Value != from || rp.OA.TON != sms.TONInternational {
		t.Fatalf("RP address or reference changed: %v %v", rp, err)
	}
	deliver, err := sms.ParseDeliver(rp.UserData)
	if err != nil || deliver.OA.Value != from || deliver.OA.TON != sms.TONInternational {
		t.Fatalf("TP address changed: %v %v", deliver, err)
	}
}

func TestUKReplyIdentityKeepsConfiguredRoute(t *testing.T) {
	cfg := &config.Config{}
	cfg.ApplyDefaults()
	cfg.SMS.HandsetURI = "sip:{number}@gateway.example"
	k := &compiled{cfg: cfg.SMS, domain: "ims.example"}
	const login = "sip:447700900123@ims.example"
	const route = "sip:447700900123@gateway.example"
	for _, tc := range []struct{ asserted, want string }{
		{"tel:447700900123", "tel:+447700900123"},
		{login + ";user=phone", "sip:+447700900123@ims.example;user=phone"},
		{login, login},
		{"", route},
	} {
		m := new(SMSC).replyMessage(k, "447700900123", tc.asserted, sms.AckOnly(7))
		to, err := m.ToAddr()
		if err != nil || to.URI.String() != tc.want || m.RequestURI != route {
			t.Errorf("reply for %q: To %v route %q err %v", tc.asserted, to, m.RequestURI, err)
		}
	}
}
