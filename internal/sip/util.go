package sip

import (
	"math/rand/v2"
	"strconv"
	"strings"
)

// MagicCookie prefixes RFC 3261 branch parameters.
const MagicCookie = "z9hG4bK"

const hexdigits = "0123456789abcdef"

func appendHex(b []byte, v uint64, n int) []byte {
	for i := n - 1; i >= 0; i-- {
		b = append(b, hexdigits[(v>>(uint(i)*4))&0xf])
	}
	return b
}

// NewBranch returns a unique RFC 3261 branch ("z9hG4bK" + 24 hex digits).
func NewBranch() string {
	b := make([]byte, 0, 7+24)
	b = append(b, MagicCookie...)
	b = appendHex(b, rand.Uint64(), 16)
	b = appendHex(b, uint64(rand.Uint32()), 8)
	return string(b)
}

// NewTag returns a random tag.
func NewTag() string {
	b := make([]byte, 0, 16)
	return string(appendHex(b, rand.Uint64(), 16))
}

// NewCallID returns a unique Call-ID, optionally qualified with a host.
func NewCallID(host string) string {
	b := make([]byte, 0, 40+len(host))
	b = appendHex(b, rand.Uint64(), 16)
	b = append(b, '-')
	b = appendHex(b, uint64(rand.Uint32()), 8)
	if host != "" {
		b = append(b, '@')
		b = append(b, host...)
	}
	return string(b)
}

// NewResponse builds a response to req per RFC 3261 §8.2.6: Via, From,
// To, Call-ID and CSeq are copied. A To tag is added to non-100 responses
// when the request has none and toTag is not empty.
func NewResponse(req *Message, code int, reason, toTag string) *Message {
	if reason == "" {
		reason = ReasonPhrase(code)
	}
	r := &Message{StatusCode: code, Reason: reason, Headers: make([]Header, 0, 12)}
	for _, h := range req.Headers {
		switch h.Name {
		case HdrVia, HdrFrom, HdrCallID, HdrCSeq:
			r.Headers = append(r.Headers, h)
		case HdrTo:
			v := h.Value
			if code != 100 && toTag != "" && headerTag(v) == "" {
				v += ";tag=" + toTag
			}
			r.Headers = append(r.Headers, Header{HdrTo, v})
		case HdrTimestamp:
			if code == 100 {
				r.Headers = append(r.Headers, h)
			}
		}
	}
	return r
}

// IsDialogCreating reports whether a method can create a dialog.
func IsDialogCreating(method string) bool {
	return method == MethodInvite || method == MethodSubscribe || method == MethodRefer || method == MethodNotify
}

// Itoa is strconv.Itoa, exported for packages that build header values.
func Itoa(n int) string { return strconv.Itoa(n) }

// EqualHost compares two hosts case-insensitively, ignoring IPv6 brackets.
func EqualHost(a, b string) bool {
	return strings.EqualFold(strings.Trim(a, "[]"), strings.Trim(b, "[]"))
}

// StripAngle removes surrounding <...> from a URI value.
func StripAngle(s string) string {
	s = trimSpace(s)
	if i := strings.IndexByte(s, '<'); i >= 0 {
		if j := strings.IndexByte(s[i:], '>'); j >= 0 {
			return s[i+1 : i+j]
		}
	}
	return s
}

// TrimSpace trims SIP linear white space.
func TrimSpace(s string) string { return trimSpace(s) }

// ByeReason describes why a BYE ends a call for the call record: "BYE", or
// "BYE: <text>" when it carries a Reason header (RFC 3326) with text, as
// the BYEs Hyperion sends when it cuts a call off do.
func ByeReason(m *Message) string {
	v := m.Get(HdrReason)
	if v == "" {
		return "BYE"
	}
	_, params, _ := strings.Cut(v, ";")
	if t, ok := ParamValue(";"+params, "text"); ok {
		if t = strings.Trim(t, `"`); t != "" {
			return "BYE: " + t
		}
	}
	return "BYE"
}
