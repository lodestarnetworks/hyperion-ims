package sip

import (
	"net/url"
	"strings"
)

// ServiceValues returns the Service-IDs of every header field with the
// given name (P-Preferred-Service, P-Asserted-Service; RFC 6050 §4:
// Service-ID *(COMMA Service-ID)), in order.
func ServiceValues(m *Message, name string) []string {
	var out []string
	for _, v := range m.Values(name) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// FeatureICSIs returns the IMS communication service identifiers a request
// names in the g.3gpp.icsi-ref feature tag (TS 24.229 §7.9.2) of its
// Accept-Contact and Contact header fields (RFC 3841, RFC 3840),
// percent-decoded, in order and without repeats.
func FeatureICSIs(m *Message) []string {
	var out []string
	add := func(raw string) {
		raw = strings.Trim(strings.TrimSpace(raw), `"`)
		for _, v := range strings.Split(raw, ",") {
			if dec, err := url.PathUnescape(strings.TrimSpace(v)); err == nil && dec != "" {
				found := false
				for _, o := range out {
					found = found || strings.EqualFold(o, dec)
				}
				if !found {
					out = append(out, dec)
				}
			}
		}
	}
	for _, name := range []string{HdrAcceptContact, HdrContact} {
		for _, v := range m.Values(name) {
			params := v
			if i := strings.LastIndexByte(v, '>'); i >= 0 {
				params = v[i+1:]
			}
			for _, p := range SplitParameters(params) {
				k, val, ok := strings.Cut(p, "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "+g.3gpp.icsi-ref") {
					add(val)
				}
			}
		}
	}
	return out
}
