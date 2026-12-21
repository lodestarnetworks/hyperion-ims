package sip

// Telephone numbers in public identities. Hyperion writes a global number
// in E.164 with its '+' (tel:+447700900123,
// sip:+447700900123@ims.example;user=phone), and accepts the forms some
// HSSs provision without it: tel:447700900123 and
// sip:447700900123@ims.example beside it (the PyHSS and VectorCore
// templates). Both forms match the same identity.

import "strings"

// bareGlobal reports digits that can only be a global number written
// without its '+': 8 to 15 digits not starting with 0 (national numbers
// start with a 0, short codes are shorter).
func bareGlobal(d string) bool {
	if len(d) < 8 || len(d) > 15 || d[0] == '0' {
		return false
	}
	return allDigits(d)
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// GlobalNumber returns an identity's global number in E.164 with its '+'
// ("+447700900123"), or "" when it has none. tel: URIs count with or
// without the '+' (a tel: number without a phone-context is global, RFC
// 3966); sip: URIs when the user is a +number, or digits with user=phone.
func (u *URI) GlobalNumber() string {
	num := u.Number()
	if num == "" || strings.ContainsAny(num, "*#") {
		return ""
	}
	if strings.HasPrefix(num, "+") {
		if d := num[1:]; len(d) >= 7 && len(d) <= 15 && allDigits(d) {
			return num
		}
		return ""
	}
	if u.HasParam("phone-context") || strings.Contains(strings.ToLower(u.User), ";phone-context=") {
		return "" // a local number
	}
	switch u.Scheme {
	case "tel":
	case "sip", "sips":
		if !u.UserIsPhone() {
			return ""
		}
	default:
		return ""
	}
	if bareGlobal(num) {
		return "+" + num
	}
	return ""
}

// IdentityKey is what identities are matched by: the AOR, with a global
// number in its '+' form, so tel:447700900123 and tel:+447700900123 are
// one identity, as are sip:447700900123@d;user=phone and
// sip:+447700900123@d.
func IdentityKey(s string) string {
	s = trimSpace(s)
	if strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">") {
		s = s[1 : len(s)-1]
	}
	u, err := ParseURI(s)
	if err != nil {
		return s
	}
	if n := u.GlobalNumber(); n != "" {
		switch u.Scheme {
		case "tel":
			return "tel:" + n
		case "sip", "sips":
			return "sip:" + n + "@" + strings.ToLower(u.Host)
		}
	}
	return u.AOR()
}

// PlusIdentity writes an identity's global number with its '+' and keeps
// the rest: tel:447700900123 becomes tel:+447700900123,
// sip:447700900123@d;user=phone becomes sip:+447700900123@d;user=phone,
// and a sip: URI with a +number gains user=phone. Other identities come
// back as they are.
func PlusIdentity(s string) string {
	u, err := ParseURI(trimSpace(s))
	if err != nil {
		return s
	}
	n := u.GlobalNumber()
	if n == "" {
		return s
	}
	u.User = n
	if (u.Scheme == "sip" || u.Scheme == "sips") && !u.UserIsPhone() {
		u.Params += ";user=phone"
	}
	return u.String()
}

// PlusIdentities rewrites a set of public identities (an implicit
// registration set) for presentation: each global number with its '+',
// and a sip:<digits>@host identity whose number is also in the set as a
// tel: URI taken as that number, since sip:447700900123@ims.example beside
// tel:447700900123 is how PyHSS-style templates write
// sip:+447700900123@ims.example;user=phone. The result has one entry per
// identity, in order.
func PlusIdentities(ids []string) []string {
	tels := map[string]bool{}
	for _, id := range ids {
		if u, err := ParseURI(trimSpace(id)); err == nil && u.Scheme == "tel" {
			if n := u.GlobalNumber(); n != "" {
				tels[n] = true
			}
		}
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = PlusIdentity(id)
		u, err := ParseURI(trimSpace(id))
		if err != nil || (u.Scheme != "sip" && u.Scheme != "sips") || u.GlobalNumber() != "" || strings.Contains(u.User, ";") {
			continue
		}
		if num := u.Number(); bareGlobal(num) && tels["+"+num] {
			u.User = "+" + num
			u.Params += ";user=phone"
			out[i] = u.String()
		}
	}
	return out
}

// PhoneURI adds user=phone to a sip: URI whose user is a +number (an
// identity kept as an AOR, which has no parameters).
func PhoneURI(s string) string {
	u, err := ParseURI(trimSpace(s))
	if err != nil || (u.Scheme != "sip" && u.Scheme != "sips") || u.UserIsPhone() {
		return s
	}
	if strings.HasPrefix(u.User, "+") && u.GlobalNumber() != "" {
		u.Params += ";user=phone"
		return u.String()
	}
	return s
}

// UKNumber restores the international prefix in a field already known to
// contain a telephone number. Never apply it to private login names, SIP
// usernames of unknown type, lookup keys, or a carrier's dial string.
func UKNumber(s string) string {
	if len(s) >= 10 && len(s) <= 12 && strings.HasPrefix(s, "44") && s[2] != '0' && allDigits(s) {
		return "+" + s
	}
	return s
}

// UKIdentity formats a UK telephone URI without changing any parameters.
// In the absence of a telephone marker a numeric SIP username may be a
// login. Leave it alone, as well as local numbers scoped by phone-context.
func UKIdentity(s string) string {
	u, err := ParseURI(s)
	if err != nil || !u.UserIsPhone() || u.HasParam("phone-context") ||
		strings.Contains(strings.ToLower(u.User), ";phone-context=") {
		return s
	}
	num, suffix, hasParams := strings.Cut(u.User, ";")
	formatted := UKNumber(num)
	if formatted == num {
		return s
	}
	u.User = formatted
	if hasParams {
		u.User += ";" + suffix
	}
	return u.String()
}
