package sip

import "strings"

// Withheld reports whether a request asks for its caller's identity to be
// withheld from the called party: Privacy with id, header or user (RFC
// 3323, RFC 3325).
func Withheld(m *Message) bool {
	for _, v := range m.GetAll(HdrPrivacy) {
		for _, p := range strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
			if p == "id" || p == "header" || p == "user" {
				return true
			}
		}
	}
	return false
}

// AnonymousFrom returns the From shown in place of one that names the
// caller: Anonymous at anonymous.invalid (RFC 3323 §4.1.1.3), with the
// same tag and parameters, so the dialog is the same dialog. ok is false
// when from does not parse or names no one already.
func AnonymousFrom(from string) (shown string, ok bool) {
	a, err := ParseAddr(from)
	if err != nil {
		return "", false
	}
	if strings.EqualFold(a.URI.User, "anonymous") || strings.HasSuffix(strings.ToLower(a.URI.Host), "anonymous.invalid") {
		return "", false
	}
	u, err := ParseURI("sip:anonymous@anonymous.invalid")
	if err != nil {
		return "", false
	}
	return (&Addr{Display: "Anonymous", URI: u, Params: a.Params}).String(), true
}
