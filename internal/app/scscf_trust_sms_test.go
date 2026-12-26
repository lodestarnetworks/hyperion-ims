package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// scscfTrustSMS is a MESSAGE carrying an SMS over IP relay message (an
// RP-DATA towards a handset) to bob, written by someone other than the
// network's SMS service.
func scscfTrustSMS(from *ua.Transport, callID string) *sip.Message {
	ruri := "sip:+" + bobPhone + "@" + testDomain
	m := &sip.Message{Method: sip.MethodMessage, RequestURI: ruri}
	m.Headers = []sip.Header{
		{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrFrom, Value: "<sip:+447700900999@" + testDomain + ">;tag=sms1"},
		{Name: sip.HdrTo, Value: "<" + ruri + ">"},
		{Name: sip.HdrCallID, Value: callID},
		{Name: sip.HdrCSeq, Value: "1 MESSAGE"},
	}
	m.SetBody("application/vnd.3gpp.sms", []byte{0x01, 0x01, 0x07, 0x91, 0x44, 0x77, 0x00, 0x90, 0x00, 0xf0, 0x00})
	return m
}

// TestSCSCFTrustSMSRelay: an SMS relay message reaches a handset only from
// the network's SMS service: not from a carrier, not from outside the core
// (directly or through the I-CSCF), and not from a handset no service
// centre serves (MSG-02).
func TestSCSCFTrustSMSRelay(t *testing.T) {
	_, carrier, alice, bob := scscfTrustNet(t, nil)
	got := make(chan *sip.Message, 8)
	bob.SetOnMessage(func(m *sip.Message) int {
		got <- m
		return 200
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	outside := scscfTrustListen(t, "127.0.0.3")
	for _, c := range []struct {
		name string
		send func() (*sip.Message, error)
		want int
	}{
		{"from a carrier", func() (*sip.Message, error) {
			return carrier.tr.Do(ctx, scscfTrustSMS(carrier.tr, "sms-trunk@test"), netip.MustParseAddrPort("127.0.0.1:26060"), nil)
		}, 415},
		{"from outside the core", func() (*sip.Message, error) {
			return outside.Do(ctx, scscfTrustSMS(outside, "sms-outside@test"), netip.MustParseAddrPort("127.0.0.1:26060"), nil)
		}, 403},
		{"from outside through the I-CSCF", func() (*sip.Message, error) {
			return outside.Do(ctx, scscfTrustSMS(outside, "sms-icscf@test"), netip.MustParseAddrPort("127.0.0.1:24060"), nil)
		}, 403},
		{"from a handset no service centre serves", func() (*sip.Message, error) {
			return alice.SendBody(ctx, sip.MethodMessage, "tel:+"+bobPhone, "application/vnd.3gpp.sms", []byte{0x01, 0x01})
		}, 415},
	} {
		res, err := c.send()
		if err != nil || res == nil || res.StatusCode != c.want {
			t.Errorf("%s: %v %v, want %d", c.name, res, err, c.want)
		}
	}
	select {
	case m := <-got:
		t.Fatalf("bob's handset got an SMS relay message from %s", m.Get(sip.HdrFrom))
	case <-time.After(300 * time.Millisecond):
	}
	// A text MESSAGE between subscribers still goes through.
	if res, err := alice.SendMessage(ctx, "tel:+"+bobPhone, "hello"); err != nil || res.StatusCode/100 != 2 {
		t.Fatalf("text message: %v %v", res, err)
	}
}
