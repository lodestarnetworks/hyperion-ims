package trace

import "bytes"

// USSI can carry service PINs in both a dial string and XML, and private
// answers inside INFO or BYE. Retain only transaction details on the trace
// and HEP paths. The original wire bytes are immutable.
func withholdUSSI(data []byte) []byte {
	if !hasFold(data, "3gpp.ussd") && !hasFold(data, "user=dialstring") {
		return data
	}
	start, _, _ := bytes.Cut(data, []byte("\n"))
	start = bytes.TrimSuffix(start, []byte("\r"))
	method, rest, _ := bytes.Cut(start, []byte(" "))
	first := "USSD sip:withheld.invalid SIP/2.0"
	if bytes.Equal(method, []byte("SIP/2.0")) {
		status, _, _ := bytes.Cut(rest, []byte(" "))
		first = "SIP/2.0 " + string(status) + " USSD"
	} else if len(method) > 0 && len(method) <= 16 {
		first = string(method) + " sip:withheld.invalid SIP/2.0"
	}
	return []byte(first + "\r\nCall-ID: " + headerValue(data, "call-id", "i") + "\r\nCSeq: " + headerValue(data, "cseq", "") + "\r\nX-USSD-Privacy: withheld\r\nContent-Length: 0\r\n\r\n")
}

// Both markers start with an ASCII digit or the letter u. Avoid making a
// lower-case copy of every message passing through the SIP transport.
func hasFold(data []byte, marker string) bool {
	for len(data) >= len(marker) {
		var i int
		if marker[0] == 'u' {
			i = bytes.IndexAny(data, "uU")
		} else {
			i = bytes.IndexByte(data, marker[0])
		}
		if i < 0 || len(data)-i < len(marker) {
			return false
		}
		if bytes.EqualFold(data[i:i+len(marker)], []byte(marker)) {
			return true
		}
		data = data[i+1:]
	}
	return false
}
