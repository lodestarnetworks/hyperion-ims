package sip

import (
	"bytes"
	"strings"
)

const (
	USSDType    = "application/vnd.3gpp.ussd+xml"
	USSDPackage = "g.3gpp.ussd"
)

// USSIInvite identifies mobile-originated USSD (TS 24.390). A voice
// feature code alone, or advertising INFO capability alone, isn't USSI.
func (m *Message) USSIInvite() bool {
	if m.Method != MethodInvite {
		return false
	}
	ct := m.ContentType()
	if ct == USSDType {
		return true
	}
	if strings.HasPrefix(ct, "multipart/") {
		// Even a broken multipart boundary must not cause a fallback
		// to the voice feature-code interpreter.
		if _, ok := m.BodyOf(USSDType); ok || bytes.Contains(bytes.ToLower(m.Body), []byte(USSDType)) {
			return true
		}
	}
	if !m.HasOption(HdrRecvInfo, USSDPackage) {
		return false
	}
	u, err := ParseURI(m.RequestURI)
	if err != nil {
		return false
	}
	number := u.Number()
	return len(number) >= 3 && (number[0] == '*' || number[0] == '#') && strings.HasSuffix(number, "#")
}
