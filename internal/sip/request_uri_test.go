package sip

import (
	"errors"
	"testing"
)

// requestWith is an in-dialog request with the given Request-URI and the
// header fields every request carries.
func requestWith(ruri string) []byte {
	return []byte("INFO " + ruri + " SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.4;branch=z9hG4bKruri\r\nMax-Forwards: 70\r\n" +
		"From: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>;tag=2\r\nCall-ID: ruri-1\r\nCSeq: 2 INFO\r\nContent-Length: 0\r\n\r\n")
}

// A Request-URI is a bare URI (RFC 3261 §25.1). Forwarding reads the URI
// between a '<' and the next '>' wherever they stand (StripAngle), so a
// Request-URI holding them, a quote, white space or a control character
// would be checked by a function as one URI and sent to another: such a
// request line is refused (R6-PARSE). Request-URIs a real sender writes,
// escaped characters among them, still parse, and read the same through
// StripAngle.
func TestRequestURIForms(t *testing.T) {
	for _, ruri := range []string{
		":<sip:127.0.0.1:5432;transport=tcp>",
		"sip:x@[<sip:127.0.0.1:5432;transport=tcp>",
		"sip:x@198.51.100.10;p=<sip:127.0.0.1:5432;transport=tcp>",
		"<sip:user@example.com>", // RFC 4475 §3.1.2.7
		"sip:user@example.com>",
		"sip:user@example.com;p=<x",
		`sip:x@example.com;p="a"`,
		`sip:"x"@example.com`,
		"sip:x@example.com\t",
		"\tsip:x@example.com",
		"sip:x@127.0.0.1\x00.example.com",
		"sip:x@example.com;transport=tcp\v",
		"sip:x\x1b@example.com",
		"sip:x\x7f@example.com",
	} {
		if _, err := Parse(requestWith(ruri)); !errors.Is(err, ErrStartLine) {
			t.Errorf("Request-URI %q: err %v, want ErrStartLine", ruri, err)
		}
		if PlainRequestURI(ruri) {
			t.Errorf("Request-URI %q taken for a plain one", ruri)
		}
	}
	for _, ruri := range []string{
		"sip:+447700900002@ims.mnc070.mcc999.3gppnetwork.org;user=phone",
		"sips:[2001:db8::1]:5061;transport=tls",
		"sip:ue@[2001:db8::7]:5060;transport=tcp",
		"tel:+44-7700-900001;phone-context=+44",
		"urn:service:sos",
		"sip:user;par=u%40example.net@example.com",             // RFC 4475 §3.1.1.9
		"sip:sips%3Auser%40example.com@example.net",            // RFC 4475 §3.1.1.3
		"sip:user@example.com?Route=%3Csip:example.com%3E",     // RFC 4475 §3.1.2.11: escaped, for the function to judge
		"sip:alice@example.com?subject=project%20x&priority=u", // URI headers
		"sip:%2A31%23447700900001@ims.example;user=phone",
		"sip:*31#447700900001@ims.example;user=phone",
		"sip:1_unusual.URI~(to-be!sure)&isn't+it$/crazy?,/;;*:&it+has=1,weird!*pas$wo~d_too.(doesn't-it)@example.com", // RFC 4475 §3.1.1.2
		"nobodyKnowsThisScheme:totallyopaquecontent",                                                                  // RFC 4475 §3.4.2
		"sip:jos\xc3\xa9@example.com",
		"sip:x|y^z@example.com",
	} {
		m, err := Parse(requestWith(ruri))
		if err != nil || m.RequestURI != ruri {
			t.Errorf("Request-URI %q: %v", ruri, err)
			continue
		}
		u, err1 := ParseURI(m.RequestURI)
		v, err2 := ParseURI(StripAngle(m.RequestURI))
		if (err1 == nil) != (err2 == nil) || u != v {
			t.Errorf("Request-URI %q is read as %+v (%v), through StripAngle as %+v (%v)", ruri, u, err1, v, err2)
		}
	}
}
