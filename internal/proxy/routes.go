package proxy

import (
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// normaliseRoutes rewrites a request's Route header fields when one of
// them is empty or has an empty element ("<sip:a;lr>, , <sip:b;lr>",
// ", <sip:b;lr>", or a field with nothing in it), which RFC 3261 does not
// allow (§20.34 and §25.1: a Route field holds one or more route-params,
// and §7.3.1 lets a list be split across fields only as it is). Loose
// routing goes by the first value of the first field (First: RFC 3261
// §16.4 and §16.6 step 6, nextHops) and by the Request-URI when that is
// empty, while the route set every function checks, and the P-CSCF's
// signature covers, is the list of values with the empty ones skipped
// (Values): a request carrying one would go where none of those checks
// looked, as a request with no route left does. The values are kept, in
// order, one to a field, where the first Route field was, so the first
// value is the first of the route set here and at every later hop. Such a
// request is not refused: an older peer may write an empty field, and
// dropping what is empty changes no route. It reports whether it changed
// anything.
func normaliseRoutes(m *sip.Message) bool {
	at, empty := -1, false
	for i := range m.Headers {
		if m.Headers[i].Name != sip.HdrRoute {
			continue
		}
		if at < 0 {
			at = i
		}
		if !empty && hasEmptyElement(m.Headers[i].Value) {
			empty = true
		}
	}
	if !empty {
		return false
	}
	vals := m.Values(sip.HdrRoute)
	out := make([]sip.Header, 0, len(m.Headers)+len(vals))
	for i, h := range m.Headers {
		if h.Name != sip.HdrRoute {
			out = append(out, h)
			continue
		}
		if i == at {
			for _, v := range vals {
				out = append(out, sip.Header{Name: sip.HdrRoute, Value: v})
			}
		}
	}
	m.Headers = out
	return true
}

// hasEmptyElement reports whether a list header's field value is empty or
// has an empty element, as the message's own list functions split it
// (First and PopFirst, which honour quoted strings and angle brackets).
func hasEmptyElement(v string) bool {
	if v != "" && strings.IndexByte(v, ',') < 0 && strings.TrimSpace(v) == v {
		return false // one value, with nothing around it to trim
	}
	f := sip.Message{Headers: []sip.Header{{Name: sip.HdrRoute, Value: v}}}
	for f.Has(sip.HdrRoute) {
		if f.First(sip.HdrRoute) == "" {
			return true
		}
		f.PopFirst(sip.HdrRoute)
	}
	return false
}
