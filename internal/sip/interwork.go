package sip

import (
	"bytes"
	"strings"
)

// imsOnlyOptions are option tags that only IMS entities implement: the
// security agreement of RFC 3329 (between a UE and its P-CSCF) and the
// QoS preconditions of RFC 3312.
var imsOnlyOptions = []string{"sec-agree", "precondition"}

// DropIMSExtensions removes what a SIP phone outside the IMS cannot honour
// from a request the IMS sends it: the sec-agree and precondition option
// tags (in Require, Proxy-Require and Supported), the Security-* headers,
// and the precondition attributes of an SDP body. Without this a phone
// answers 420 (Bad Extension). Other option tags are left alone.
func DropIMSExtensions(m *Message) {
	for _, name := range []string{HdrRequire, HdrProxyRequire, HdrSupported} {
		for _, tag := range imsOnlyOptions {
			DropOption(m, name, tag)
		}
	}
	dropSecurity(m)
	dropPreconditions(m)
}

// ToPlainSIP prepares a request from the IMS for a carrier trunk or a
// media server, as an IBCF or MGCF does. Such peers support few
// extensions, and any Require or Proxy-Require option tag they lack gets
// a 420 (Bad Extension): the request loses Require and Proxy-Require, its
// Supported keeps only 100rel (when the caller offered it), it loses the
// Security-* headers, and its SDP body loses the precondition attributes.
func ToPlainSIP(m *Message) {
	rel := m.HasOption(HdrSupported, "100rel") || m.HasOption(HdrRequire, "100rel")
	m.Del(HdrRequire)
	m.Del(HdrProxyRequire)
	m.Del(HdrSupported)
	if rel {
		m.Set(HdrSupported, "100rel")
	}
	dropSecurity(m)
	dropPreconditions(m)
}

// DropOption removes one option tag from every header of that name,
// dropping headers left empty.
func DropOption(m *Message, name, tag string) {
	if !m.HasOption(name, tag) {
		return
	}
	vals := m.GetAll(name)
	m.Del(name)
	for _, v := range vals {
		var keep []string
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" && !strings.EqualFold(t, tag) {
				keep = append(keep, t)
			}
		}
		if len(keep) > 0 {
			m.Add(name, strings.Join(keep, ", "))
		}
	}
}

func dropSecurity(m *Message) {
	m.Del(HdrSecurityClient)
	m.Del(HdrSecurityServer)
	m.Del(HdrSecurityVerify)
}

func dropPreconditions(m *Message) {
	if len(m.Body) > 0 && strings.Contains(strings.ToLower(m.Get(HdrContentType)), "application/sdp") {
		m.Body = StripPreconditions(m.Body)
	}
}

var preconditionAttrs = [][]byte{[]byte("a=curr:"), []byte("a=des:"), []byte("a=conf:")}

// StripPreconditions returns an SDP body without its RFC 3312
// precondition attributes (a=curr, a=des, a=conf). The body passed in is
// never modified: messages share bodies between copies.
func StripPreconditions(sdp []byte) []byte {
	found := false
	for _, a := range preconditionAttrs {
		if bytes.Contains(sdp, a) {
			found = true
			break
		}
	}
	if !found {
		return sdp
	}
	out := make([]byte, 0, len(sdp))
	for rest := sdp; len(rest) > 0; {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i+1], rest[i+1:]
		} else {
			rest = nil
		}
		drop := false
		for _, a := range preconditionAttrs {
			if bytes.HasPrefix(line, a) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, line...)
		}
	}
	return out
}
