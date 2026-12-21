package trace

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSMSPrivacyPin(t *testing.T) {
	for _, lock := range []bool{false, true} {
		b := NewBuffer(2, lock)
		b.SetSMSBodies(true)
		packet := []byte("MESSAGE sip:test.invalid SIP/2.0\r\nContent-Type: application/vnd.3gpp.sms\r\nContent-Length: 2\r\n\r\nxx")
		b.Capture(false, "udp", netip.AddrPort{}, netip.AddrPort{}, packet)
		got := b.Recent(Filter{Limit: 1})
		if len(got) != 1 || strings.Contains(got[0].Text, "[SMS withheld: 2 octets]") != lock || b.SMSPrivacyLocked() != lock {
			t.Fatal("trace did not respect the installed privacy policy")
		}
	}
}

func TestUSSITracePrivacy(t *testing.T) {
	for _, start := range []string{
		"INVITE sip:*33*4567%23@home;USER=dialstring SIP/2.0",
		"INFO sip:service@home SIP/2.0\r\nInfo-Package: G.3GPP.USSD",
		"BYE sip:phone@home SIP/2.0\r\nContent-Type: application/vnd.3gpp.ussd+xml",
		"SIP/2.0 200 OK\r\nRecv-Info: g.3gpp.ussd",
	} {
		packet := []byte(start + "\r\nCall-ID: abc\r\nCSeq: 7 INVITE\r\n\r\n<ussd-data>4567</ussd-data>")
		b := NewBuffer(1, true)
		b.Capture(false, "udp", netip.AddrPort{}, netip.AddrPort{}, packet)
		got := b.Recent(Filter{Limit: 1})
		if len(got) != 1 || got[0].CallID != "abc" || strings.Contains(got[0].Text+got[0].Summary, "4567") || !strings.Contains(got[0].Text, "withheld") || !strings.Contains(string(packet), "4567") {
			t.Fatal("USSI result or dial string was not withheld")
		}
	}
}
