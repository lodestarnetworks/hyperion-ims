package sip

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// ErrURI reports a malformed URI.
var ErrURI = errors.New("sip: malformed URI")

// URI is a parsed sip:, sips:, tel: or other absolute URI. Params and
// Headers hold the raw parameter text (Params starts with ';').
type URI struct {
	Scheme   string // "sip", "sips", "tel" or the lower-cased scheme
	User     string // sip user part, or the tel: number
	Password string
	Host     string // as written (IPv6 references keep their brackets)
	Port     int    // 0 when absent
	Params   string // ";transport=tcp;lr"
	Headers  string // text after '?'
	Opaque   string // everything after "scheme:" for other schemes
}

func schemeOf(s string) string {
	switch {
	case strings.EqualFold(s, "sip"):
		return "sip"
	case strings.EqualFold(s, "sips"):
		return "sips"
	case strings.EqualFold(s, "tel"):
		return "tel"
	case strings.EqualFold(s, "urn"):
		return "urn"
	}
	return strings.ToLower(s)
}

// ParseURI parses an absolute URI.
func ParseURI(s string) (URI, error) {
	var u URI
	s = trimSpace(s)
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return u, ErrURI
	}
	u.Scheme = schemeOf(s[:colon])
	rest := s[colon+1:]
	switch u.Scheme {
	case "sip", "sips":
		if q := strings.IndexByte(rest, '?'); q >= 0 {
			u.Headers = rest[q+1:]
			rest = rest[:q]
		}
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			ui := rest[:at]
			rest = rest[at+1:]
			if c := strings.IndexByte(ui, ':'); c >= 0 {
				u.User, u.Password = ui[:c], ui[c+1:]
			} else {
				u.User = ui
			}
		}
		if i := strings.IndexByte(rest, ';'); i >= 0 {
			u.Params = rest[i:]
			rest = rest[:i]
		}
		host, port, err := splitHostPort(rest)
		if err != nil || host == "" {
			return u, ErrURI
		}
		u.Host, u.Port = host, port
	case "tel":
		if i := strings.IndexByte(rest, ';'); i >= 0 {
			u.Params = rest[i:]
			rest = rest[:i]
		}
		if rest == "" {
			return u, ErrURI
		}
		u.User = rest
	default:
		if rest == "" {
			return u, ErrURI
		}
		u.Opaque = rest
	}
	return u, nil
}

// MustURI parses a URI or panics; for constants and tests.
func MustURI(s string) URI {
	u, err := ParseURI(s)
	if err != nil {
		panic(err)
	}
	return u
}

func splitHostPort(hp string) (string, int, error) {
	if hp == "" {
		return "", 0, ErrURI
	}
	if hp[0] == '[' {
		end := strings.IndexByte(hp, ']')
		if end < 0 {
			return "", 0, ErrURI
		}
		host := hp[:end+1]
		rest := hp[end+1:]
		if rest == "" {
			return host, 0, nil
		}
		if rest[0] != ':' {
			return "", 0, ErrURI
		}
		p, err := strconv.Atoi(rest[1:])
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, ErrURI
		}
		return host, p, nil
	}
	if c := strings.LastIndexByte(hp, ':'); c >= 0 {
		p, err := strconv.Atoi(hp[c+1:])
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, ErrURI
		}
		return hp[:c], p, nil
	}
	return hp, 0, nil
}

// String formats the URI.
func (u *URI) String() string {
	var b strings.Builder
	b.Grow(len(u.User) + len(u.Host) + len(u.Params) + len(u.Headers) + len(u.Opaque) + 16)
	b.WriteString(u.Scheme)
	b.WriteByte(':')
	switch u.Scheme {
	case "sip", "sips":
		if u.User != "" {
			b.WriteString(u.User)
			if u.Password != "" {
				b.WriteByte(':')
				b.WriteString(u.Password)
			}
			b.WriteByte('@')
		}
		b.WriteString(u.Host)
		if u.Port != 0 {
			b.WriteByte(':')
			b.WriteString(strconv.Itoa(u.Port))
		}
		b.WriteString(u.Params)
		if u.Headers != "" {
			b.WriteByte('?')
			b.WriteString(u.Headers)
		}
	case "tel":
		b.WriteString(u.User)
		b.WriteString(u.Params)
	default:
		b.WriteString(u.Opaque)
	}
	return b.String()
}

// IsSIP reports whether the scheme is sip or sips.
func (u *URI) IsSIP() bool { return u.Scheme == "sip" || u.Scheme == "sips" }

// HostAddr returns the host without IPv6 brackets.
func (u *URI) HostAddr() string { return strings.Trim(u.Host, "[]") }

// IP returns the host as an address when it is a literal.
func (u *URI) IP() (netip.Addr, bool) {
	a, err := netip.ParseAddr(u.HostAddr())
	return a, err == nil
}

// Param returns a URI parameter.
func (u *URI) Param(name string) (string, bool) { return ParamValue(u.Params, name) }

// HasParam reports whether the URI carries a parameter.
func (u *URI) HasParam(name string) bool {
	_, ok := ParamValue(u.Params, name)
	return ok
}

// SetParam sets (or adds) a URI parameter; an empty value writes ";name".
func (u *URI) SetParam(name, value string) { u.Params = SetParam(u.Params, name, value) }

// DelParam removes a URI parameter.
func (u *URI) DelParam(name string) { u.Params = DelParam(u.Params, name) }

// Transport returns the lower-cased transport parameter ("" when absent).
func (u *URI) Transport() string {
	t, _ := u.Param("transport")
	return strings.ToLower(t)
}

// PortOrDefault returns the port, or 5061 for sips/TLS and 5060 otherwise.
func (u *URI) PortOrDefault() int {
	if u.Port != 0 {
		return u.Port
	}
	if u.Scheme == "sips" || strings.EqualFold(u.Transport(), "tls") {
		return 5061
	}
	return 5060
}

// UserIsPhone reports whether the user part is a telephone number
// (user=phone or a tel: URI).
func (u *URI) UserIsPhone() bool {
	if u.Scheme == "tel" {
		return true
	}
	v, _ := u.Param("user")
	return strings.EqualFold(v, "phone")
}

// Number returns the telephone number of a tel: URI or a sip: URI whose
// user part is a number (visual separators removed, leading '+' kept), or "".
func (u *URI) Number() string {
	user := u.User
	if i := strings.IndexByte(user, ';'); i >= 0 {
		user = user[:i]
	}
	if user == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(user); i++ {
		c := user[i]
		if c == '%' && i+2 < len(user) && isHex(user[i+1]) && isHex(user[i+2]) {
			// A '#' is written %23 in a SIP URI's user part (RFC 3261
			// §25.1), and phones send star codes that way.
			c = unhex(user[i+1])<<4 | unhex(user[i+2])
			i += 2
		}
		switch {
		case c >= '0' && c <= '9', c == '*', c == '#':
			b.WriteByte(c)
		case c == '+' && b.Len() == 0:
			b.WriteByte(c)
		case c == '-' || c == '.' || c == '(' || c == ')':
		default:
			return ""
		}
	}
	return b.String()
}

// AOR returns the address-of-record form: scheme:user@host for sip URIs
// (no port or parameters), tel:number for tel URIs. Used as the registration
// and identity key.
func (u *URI) AOR() string {
	switch u.Scheme {
	case "sip", "sips":
		user := u.User
		if i := strings.IndexByte(user, ';'); i >= 0 && !strings.HasPrefix(user, "+") {
			user = user[:i]
		}
		if user == "" {
			return "sip:" + strings.ToLower(u.Host)
		}
		return "sip:" + user + "@" + strings.ToLower(u.Host)
	case "tel":
		return "tel:" + u.Number()
	}
	return u.String()
}

// NormalizeAOR parses s and returns its AOR, or s unchanged when it does not
// parse.
func NormalizeAOR(s string) string {
	s = trimSpace(s)
	if strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">") {
		s = s[1 : len(s)-1]
	}
	u, err := ParseURI(s)
	if err != nil {
		return s
	}
	return u.AOR()
}

// ---------------------------------------------------------------- params

// ParamValue looks up a parameter in ";a=b;c;d=\"e\"" style text, case-
// insensitively. Quoted values are returned without quotes.
func ParamValue(params, name string) (string, bool) {
	p := params
	for p != "" {
		semi := strings.IndexByte(p, ';')
		if semi < 0 {
			return "", false
		}
		p = p[semi+1:]
		end := nextParamEnd(p)
		item := p[:end]
		p = p[end:]
		k, v, hasV := strings.Cut(item, "=")
		if strings.EqualFold(trimSpace(k), name) {
			if !hasV {
				return "", true
			}
			v = trimSpace(v)
			if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
				v = v[1 : len(v)-1]
			}
			return v, true
		}
	}
	return "", false
}

// SplitParameters returns the semicolon-separated pieces of a SIP value
// without splitting an extension parameter inside a quoted string.
func SplitParameters(value string) []string {
	var fields []string
	for {
		end := nextParamEnd(value)
		fields = append(fields, strings.TrimSpace(value[:end]))
		if end == len(value) {
			return fields
		}
		value = value[end+1:]
	}
}

// nextParamEnd returns the index of the next ';' outside quotes, or len.
func nextParamEnd(p string) int {
	inQ := false
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			if inQ {
				i++
			}
		case '"':
			inQ = !inQ
		case ';':
			if !inQ {
				return i
			}
		}
	}
	return len(p)
}

// SetParam returns params with name set to value (added when missing). An
// empty value writes a flag parameter.
func SetParam(params, name, value string) string {
	item := ";" + name
	if value != "" {
		item += "=" + value
	}
	if _, ok := ParamValue(params, name); !ok {
		return params + item
	}
	return DelParam(params, name) + item
}

// DelParam removes every occurrence of a parameter.
func DelParam(params, name string) string {
	var b strings.Builder
	p := params
	for p != "" {
		semi := strings.IndexByte(p, ';')
		if semi < 0 {
			break
		}
		p = p[semi+1:]
		end := nextParamEnd(p)
		item := p[:end]
		p = p[end:]
		k, _, _ := strings.Cut(item, "=")
		if strings.EqualFold(trimSpace(k), name) {
			continue
		}
		b.WriteByte(';')
		b.WriteString(item)
	}
	return b.String()
}

// ---------------------------------------------------------------- name-addr

// Addr is a name-addr or addr-spec with header parameters, as found in
// From, To, Contact, Route, Record-Route, Path, P-Asserted-Identity...
type Addr struct {
	Display  string // unquoted display name
	URI      URI
	Params   string // header parameters (";tag=...;expires=...")
	Wildcard bool   // Contact: *
}

// ParseAddr parses a single name-addr / addr-spec value.
func ParseAddr(s string) (Addr, error) {
	var a Addr
	s = trimSpace(s)
	if s == "*" {
		a.Wildcard = true
		return a, nil
	}
	lt := -1
	if s != "" && s[0] == '"' {
		end := closingQuote(s)
		if end < 0 {
			return a, ErrURI
		}
		a.Display = unescapeQuoted(s[1:end])
		rest := trimSpace(s[end+1:])
		if rest == "" || rest[0] != '<' {
			return a, ErrURI
		}
		s = rest
		lt = 0
	} else {
		lt = strings.IndexByte(s, '<')
		if lt > 0 {
			a.Display = trimSpace(s[:lt])
		}
	}
	if lt >= 0 {
		gt := strings.IndexByte(s[lt:], '>')
		if gt < 0 {
			return a, ErrURI
		}
		gt += lt
		u, err := ParseURI(s[lt+1 : gt])
		if err != nil {
			return a, err
		}
		a.URI = u
		a.Params = trimSpace(s[gt+1:])
		return a, nil
	}
	// addr-spec: parameters after the URI belong to the header (§20.10).
	uriPart := s
	if i := strings.IndexByte(s, ';'); i >= 0 {
		uriPart, a.Params = s[:i], s[i:]
	}
	u, err := ParseURI(uriPart)
	if err != nil {
		return a, err
	}
	a.URI = u
	return a, nil
}

func closingQuote(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func unescapeQuoted(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Param returns a header parameter.
func (a *Addr) Param(name string) (string, bool) { return ParamValue(a.Params, name) }

// Tag returns the tag parameter.
func (a *Addr) Tag() string {
	t, _ := ParamValue(a.Params, "tag")
	return t
}

// SetParam sets a header parameter.
func (a *Addr) SetParam(name, value string) { a.Params = SetParam(a.Params, name, value) }

// String formats the address as a name-addr.
func (a *Addr) String() string {
	if a.Wildcard {
		return "*"
	}
	var b strings.Builder
	if a.Display != "" {
		b.WriteByte('"')
		for i := 0; i < len(a.Display); i++ {
			if c := a.Display[i]; c == '"' || c == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(a.Display[i])
		}
		b.WriteString("\" ")
	}
	b.WriteByte('<')
	b.WriteString(a.URI.String())
	b.WriteByte('>')
	b.WriteString(a.Params)
	return b.String()
}

// ParseAddrList parses every value of a comma separated name-addr list.
func ParseAddrList(v string) ([]Addr, error) {
	var out []Addr
	for _, item := range SplitList(v, nil) {
		a, err := ParseAddr(item)
		if err != nil {
			return out, err
		}
		out = append(out, a)
	}
	return out, nil
}

// ---------------------------------------------------------------- Via

// Via is one Via header value.
type Via struct {
	Transport string // "UDP", "TCP", "TLS", "WS", "WSS", "SCTP"
	Host      string // as written (IPv6 keeps brackets)
	Port      int    // 0 when absent
	Params    string // ";branch=...;rport"
}

// ParseVia parses a single Via value ("SIP/2.0/UDP host:port;params").
func ParseVia(v string) (Via, error) {
	var via Via
	v = trimSpace(v)
	// sent-protocol: SIP / 2.0 / transport, whitespace tolerated around '/'.
	slash1 := strings.IndexByte(v, '/')
	if slash1 < 0 {
		return via, ErrHeader
	}
	rest := v[slash1+1:]
	slash2 := strings.IndexByte(rest, '/')
	if slash2 < 0 {
		return via, ErrHeader
	}
	rest = trimSpace(rest[slash2+1:])
	sp := strings.IndexAny(rest, " \t")
	if sp <= 0 {
		return via, ErrHeader
	}
	via.Transport = strings.ToUpper(rest[:sp])
	rest = trimSpace(rest[sp+1:])
	hp := rest
	if i := strings.IndexByte(rest, ';'); i >= 0 {
		hp, via.Params = trimSpace(rest[:i]), rest[i:]
	}
	host, port, err := splitHostPort(hp)
	if err != nil {
		return via, ErrHeader
	}
	via.Host, via.Port = host, port
	return via, nil
}

// Branch returns the branch parameter.
func (v *Via) Branch() string {
	b, _ := ParamValue(v.Params, "branch")
	return b
}

// Param returns a Via parameter.
func (v *Via) Param(name string) (string, bool) { return ParamValue(v.Params, name) }

// HostAddrStr returns the sent-by host without IPv6 brackets.
func (v *Via) HostAddrStr() string { return strings.Trim(v.Host, "[]") }

// PortOrDefault returns the sent-by port or the transport default.
func (v *Via) PortOrDefault() int {
	if v.Port != 0 {
		return v.Port
	}
	if v.Transport == "TLS" || v.Transport == "WSS" {
		return 5061
	}
	return 5060
}

// SentBy returns host[:port] as written.
func (v *Via) SentBy() string {
	if v.Port == 0 {
		return v.Host
	}
	return v.Host + ":" + strconv.Itoa(v.Port)
}

// String formats the Via value.
func (v *Via) String() string {
	return "SIP/2.0/" + v.Transport + " " + v.SentBy() + v.Params
}

// FormatVia builds a Via value for a locally originated hop.
func FormatVia(transport, host string, port int, branch string, rport bool) string {
	var b strings.Builder
	b.Grow(40 + len(host) + len(branch))
	b.WriteString("SIP/2.0/")
	b.WriteString(transport)
	b.WriteByte(' ')
	b.WriteString(host)
	if port != 0 {
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(port))
	}
	b.WriteString(";branch=")
	b.WriteString(branch)
	if rport {
		b.WriteString(";rport")
	}
	return b.String()
}

// HostPort formats host:port with IPv6 brackets.
func HostPort(host string, port int) string {
	if strings.IndexByte(host, ':') >= 0 && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if port == 0 {
		return host
	}
	return host + ":" + strconv.Itoa(port)
}

// BracketHost adds brackets to an IPv6 literal.
func BracketHost(host string) string {
	if strings.IndexByte(host, ':') >= 0 && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}
