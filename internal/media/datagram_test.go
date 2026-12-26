package media

import (
	"encoding/binary"
	"testing"
)

// UDPTL datagrams as T.38 gateways send them (ITU-T T.38 §9.1).
var (
	udptlPlain = []byte{0x00, 0x05, 0x01, 0x00, 0x00, 0x00} // one IFP, no redundancy
	// With two secondary IFP packets (redundancy).
	udptlRedundant = []byte{0x01, 0x02, 0x03, 0xc0, 0x01, 0x80, 0x00, 0x02, 0x02, 0x80, 0x00, 0x01, 0x00}
	// FEC error recovery: fec-npackets 3, one FEC entry.
	udptlFEC = []byte{0x00, 0x07, 0x01, 0x00, 0x80, 0x01, 0x03, 0x01, 0x02, 0xaa, 0xbb}
	// No error recovery at all: some decoders take it.
	udptlBare = []byte{0x00, 0x09, 0x02, 0xc0, 0x01}
)

// udptlLong is a datagram whose sequence number (from 0x8000 on) makes it
// look like RTP, with a primary IFP of 200 octets (a two-octet length).
func udptlLong() []byte {
	p := []byte{0x80, 0x01, 0x80, 200}
	p = append(p, make([]byte, 200)...)
	return append(p, 0x00, 0x00)
}

func TestUDPTLFraming(t *testing.T) {
	sip := []byte("OPTIONS sip:victim@example.com SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n\r\n")
	dns := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	for _, c := range []struct {
		name string
		p    []byte
		ok   bool
	}{
		{"plain", udptlPlain, true},
		{"redundancy", udptlRedundant, true},
		{"FEC", udptlFEC, true},
		{"no error recovery", udptlBare, true},
		{"two-octet length", udptlLong(), true},
		{"a SIP request", sip, false},
		{"a DNS query", dns, false},
		{"an IFP longer than the datagram", []byte{0x00, 0x05, 0x06, 0xc0, 0x01, 0x80, 0x00, 0x00}, false},
		{"something after the error recovery", append(append([]byte(nil), udptlPlain...), 'A'), false},
		{"a secondary IFP past the end", []byte{0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x05, 0x00}, false},
		{"an empty primary IFP", []byte{0x00, 0x05, 0x00, 0x00, 0x00}, false},
		{"a fragmented length", []byte{0x00, 0x05, 0xc1, 0x00, 0x00, 0x00}, false},
		{"fec-npackets of two octets", []byte{0x00, 0x07, 0x01, 0x00, 0x80, 0x02, 0x00, 0x03, 0x00}, false},
		{"FEC cut short", []byte{0x00, 0x07, 0x01, 0x00, 0x80, 0x01}, false},
		{"a sequence number only", []byte{0x00, 0x05}, false},
		{"nothing", nil, false},
	} {
		if got := udptlFramed(c.p); got != c.ok {
			t.Errorf("%s: framed as UDPTL %v, want %v", c.name, got, c.ok)
		}
	}
}

func TestDatagramKinds(t *testing.T) {
	stun := make([]byte, 20)
	binary.BigEndian.PutUint16(stun, 1)
	binary.BigEndian.PutUint32(stun[4:], stunCookie)
	dtls := append([]byte{22, 0xfe, 0xfd}, make([]byte, 20)...)
	rtcp := []byte{0x81, 200, 0, 6, 0, 0, 0, 1}
	zrtp := make([]byte, 28)
	zrtp[0] = 0x10
	binary.BigEndian.PutUint32(zrtp[4:], 0x5a525450)
	sip := []byte("BYE sip:a@example.com SIP/2.0\r\n\r\n")
	for _, c := range []struct {
		name     string
		p        []byte
		fax      bool
		faxTLS   bool
		kind     int
		kindName string
	}{
		{"RTP", rtpPacket(1, 1, make([]byte, 160)), false, false, mediaRTP, "RTP"},
		{"RTP on a fax stream", rtpPacket(1, 1, make([]byte, 160)), true, false, mediaRTP, "RTP"},
		{"RTCP", rtcp, false, false, mediaRTCP, "RTCP"},
		{"ZRTP", zrtp, false, false, mediaZRTP, "ZRTP"},
		{"STUN", stun, false, false, mediaCheck, "a check"},
		{"STUN on a fax stream", stun, true, false, mediaCheck, "a check"},
		{"STUN on a fax stream over DTLS", stun, true, true, mediaCheck, "a check"},
		{"DTLS", dtls, false, false, mediaCheck, "a check"},
		{"DTLS on a fax stream", dtls, true, false, mediaCheck, "a check"},
		{"DTLS on a fax stream over DTLS", dtls, true, true, mediaUDPTL, "UDPTL"},
		{"DTLS on an audio stream marked over DTLS", dtls, false, true, mediaCheck, "a check"},
		{"UDPTL", udptlPlain, true, false, mediaUDPTL, "UDPTL"},
		{"UDPTL that looks like RTP", udptlLong(), true, false, mediaUDPTL, "UDPTL"},
		{"UDPTL on an audio stream", udptlPlain, false, false, notMedia, "not media"},
		{"SIP", sip, false, false, notMedia, "not media"},
		{"SIP on a fax stream", sip, true, false, notMedia, "not media"},
		{"SIP on a fax stream over DTLS", sip, true, true, notMedia, "not media"},
		{"four octets", []byte{0x00, 0x01, 0x00, 0x00}, false, false, notMedia, "not media"},
	} {
		if got := kindOf(c.p, c.fax, c.faxTLS); got != c.kind {
			t.Errorf("%s: kind %d, want %s", c.name, got, c.kindName)
		}
	}
}
