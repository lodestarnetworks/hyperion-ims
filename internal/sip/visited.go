package sip

import "strings"

// P-Visited-Network-ID (RFC 7315 §4.3, TS 24.229 §5.2.2.1):
//
//	P-Visited-Network-ID = "P-Visited-Network-ID" HCOLON vnetwork-spec *(COMMA vnetwork-spec)
//	vnetwork-spec        = (token / quoted-string) *(SEMI vnetwork-param)

// VisitedNetworkValue formats a network name as a vnetwork-spec: a token
// as it is (a domain name is one), anything else as a quoted string.
func VisitedNetworkValue(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if isToken(id) {
		return id
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(id); i++ {
		if c := id[i]; c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(id[i])
	}
	b.WriteByte('"')
	return b.String()
}

// FirstVisitedNetwork returns the first network named in the values of
// P-Visited-Network-ID header fields, without its parameters and with a
// quoted string unquoted; "" when there is none.
func FirstVisitedNetwork(values []string) string {
	var specs []string
	for _, v := range values {
		specs = SplitList(v, specs)
	}
	for _, s := range specs {
		if n := visitedNetworkName(s); n != "" {
			return n
		}
	}
	return ""
}

func visitedNetworkName(spec string) string {
	spec = strings.TrimSpace(spec)
	if !strings.HasPrefix(spec, `"`) {
		name, _, _ := strings.Cut(spec, ";")
		return strings.TrimSpace(name)
	}
	var b strings.Builder
	for i := 1; i < len(spec); i++ {
		switch c := spec[i]; {
		case c == '\\' && i+1 < len(spec):
			i++
			b.WriteByte(spec[i])
		case c == '"':
			return strings.TrimSpace(b.String())
		default:
			b.WriteByte(c)
		}
	}
	return "" // unterminated quoted string
}

// isToken reports whether s is an RFC 3261 token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-.!%*_+`'~", c) >= 0:
		default:
			return false
		}
	}
	return true
}
