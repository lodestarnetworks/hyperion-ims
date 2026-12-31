// Package sip implements the SIP message model (RFC 3261) used by every
// Hyperion IMS function: a single-copy parser whose header names and values
// alias one immutable buffer, lazy parsing of the structured headers a proxy
// actually touches (Via, Route, From/To, CSeq, Contact, authentication), and
// an allocation-free serialiser.
package sip

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"
)

// Parse errors.
var (
	ErrTruncated     = errors.New("sip: truncated message")
	ErrStartLine     = errors.New("sip: malformed start line")
	ErrHeader        = errors.New("sip: malformed header")
	ErrMissingHeader = errors.New("sip: missing mandatory header")
	ErrBodyLength    = errors.New("sip: body shorter than Content-Length")
	ErrLimit         = errors.New("sip: too many or too long header fields")

	// errBareCR is a carriage return inside the start line or a header
	// field (see hasBareCR).
	errBareCR = fmt.Errorf("%w (carriage return inside a line)", ErrHeader)
)

// Limits on the header section of a received message. They are far above
// what a SIP stack sends (an INVITE that has crossed every hop of an IMS
// core has well under a hundred fields), and they bound the work a crafted
// message causes: messages are parsed before the flood guard sees them.
const (
	// MaxHeaders is the most header fields a message may have.
	MaxHeaders = 256
	// MaxLine is the longest start line or header field, with its folded
	// continuation lines joined.
	MaxLine = 16 << 10
	// MaxFolds is the most continuation lines one header field may span
	// (obsolete line folding, RFC 3261 §7.3.1).
	MaxFolds = 32
)

// Header is one header field. Name is canonical (see CanonicalName); Value is
// trimmed. A multi-valued header may hold a comma separated list.
type Header struct {
	Name  string
	Value string
}

// Message is a SIP request or response. Headers are kept in wire order.
//
// Body and the strings held in Headers may alias the receive buffer and must
// be treated as immutable: replace them, never modify them in place.
type Message struct {
	// Set locally after the serving function verifies the account and
	// selects emergency routing. Survives cloning and URI translation.
	// Never derived from a wire Priority field or emitted as a header.
	EmergencyRoute bool   `json:"-"`
	Method         string // requests
	RequestURI     string // requests
	StatusCode     int    // responses
	Reason         string // responses

	Headers []Header
	Body    []byte

	// Recv describes where an inbound message came from (nil for locally
	// generated messages).
	Recv *RecvInfo

	// ACKRetired is shared by local copies of one forwarded ACK. Only
	// the transaction layer sets it. It never appears on the wire.
	ACKRetired *atomic.Bool `json:"-"`
}

// RecvInfo is the transport metadata of a received message.
type RecvInfo struct {
	Proto    string // "UDP", "TCP", "TLS", "WS", "WSS"
	Src      netip.AddrPort
	Local    netip.AddrPort // local address the message arrived on
	Conn     any            // stream connection (transport specific), nil for UDP
	Socket   any            // listener handle (transport specific)
	Secure   bool           // arrived over an IPsec SA or TLS
	Loopback bool           // delivered in memory by a co-located function (reliable)
}

// IsRequest reports whether m is a request.
func (m *Message) IsRequest() bool { return m.StatusCode == 0 }

// Parse decodes one complete SIP message. The input is copied once; the
// returned message aliases that copy.
func Parse(b []byte) (*Message, error) {
	if len(b) == 0 {
		return nil, ErrTruncated
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return parseOwned(cp)
}

// ParseOwned decodes a message from a buffer the caller hands over: the
// buffer must not be modified afterwards.
func ParseOwned(b []byte) (*Message, error) {
	if len(b) == 0 {
		return nil, ErrTruncated
	}
	return parseOwned(b)
}

func parseOwned(buf []byte) (*Message, error) {
	s := unsafe.String(&buf[0], len(buf))
	off := 0
	for off < len(s) && (s[off] == '\r' || s[off] == '\n') {
		off++
	}
	eol := strings.IndexByte(s[off:], '\n')
	if eol < 0 {
		return nil, ErrTruncated
	}
	line := trimCR(s[off : off+eol])
	off += eol + 1
	if len(line) > MaxLine {
		return nil, ErrLimit
	}
	if hasBareCR(line) {
		return nil, errBareCR
	}
	m := &Message{}
	if err := m.parseStartLine(line); err != nil {
		return nil, err
	}
	m.Headers = make([]Header, 0, 20)
	bodyStart := -1
	for off < len(s) {
		var line string
		line, off = nextLine(s, off)
		if line == "" {
			bodyStart = off
			break
		}
		if len(line) > MaxLine || len(m.Headers) == MaxHeaders {
			return nil, ErrLimit
		}
		if hasBareCR(line) {
			return nil, errBareCR
		}
		// Obsolete line folding (RFC 3261 §7.3.1): rare, so join with a copy.
		if off < len(s) && (s[off] == ' ' || s[off] == '\t') {
			var err error
			if line, off, err = unfold(s, line, off); err != nil {
				return nil, err
			}
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, ErrHeader
		}
		name := trimSpaceRight(line[:colon])
		if name == "" {
			return nil, ErrHeader
		}
		m.Headers = append(m.Headers, Header{Name: CanonicalName(name), Value: trimSpace(line[colon+1:])})
	}
	if bodyStart >= 0 && bodyStart < len(buf) {
		body := buf[bodyStart:]
		if cl := m.Get(HdrContentLength); cl != "" {
			n, err := strconv.Atoi(cl)
			if err != nil || n < 0 {
				return nil, ErrHeader
			}
			if n > len(body) {
				return nil, ErrBodyLength
			}
			body = body[:n]
		}
		if len(body) > 0 {
			m.Body = body
		}
	}
	return m, nil
}

func (m *Message) parseStartLine(line string) error {
	if len(line) > 8 && (line[:8] == "SIP/2.0 " || strings.EqualFold(line[:8], "SIP/2.0 ")) {
		rest := line[8:]
		if len(rest) < 3 {
			return ErrStartLine
		}
		code := 0
		for i := 0; i < 3; i++ {
			c := rest[i]
			if c < '0' || c > '9' {
				return ErrStartLine
			}
			code = code*10 + int(c-'0')
		}
		if code < 100 || code > 699 || (len(rest) > 3 && rest[3] != ' ') {
			return ErrStartLine
		}
		m.StatusCode = code
		if len(rest) > 4 {
			m.Reason = rest[4:]
		}
		return nil
	}
	sp1 := strings.IndexByte(line, ' ')
	sp2 := strings.LastIndexByte(line, ' ')
	if sp1 <= 0 || sp2 <= sp1+1 {
		return ErrStartLine
	}
	if v := line[sp2+1:]; !strings.EqualFold(v, "SIP/2.0") {
		return ErrStartLine
	}
	m.Method = line[:sp1]
	m.RequestURI = line[sp1+1 : sp2]
	if !PlainRequestURI(m.RequestURI) {
		return ErrStartLine
	}
	return nil
}

// PlainRequestURI reports whether a Request-URI has none of the characters
// that RFC 3261 never lets one carry unescaped (§25.1: Request-URI =
// SIP-URI / SIPS-URI / absoluteURI) and that would let two readers take it
// for different URIs: white space and control characters, which one
// reader trims or ends a URI at and another keeps, and '<', '>' and '"',
// which belong to a name-addr or a quoted string. Forwarding takes the URI
// between a '<' and the next '>' wherever they stand (StripAngle in
// proxy.Node.nextHops), so a function that checked ":<sip:127.0.0.1>" as
// written would send the request somewhere it never checked. The parser
// refuses a request line whose Request-URI is not plain; a function that
// routes on a Request-URI handed to it in memory checks it with this.
//
// The other characters the grammar leaves out ('\\', '^', '`', '{', '}',
// '|' and bytes above 0x7f) mean nothing to this stack's parsers, and a
// sloppy client may write them in a user part: the function that serves
// the request judges them.
func PlainRequestURI(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c == 0x7f || c == '<' || c == '>' || c == '"' {
			return false
		}
	}
	return true
}

// Validate checks the headers every request and response must carry
// (RFC 3261 §8.1.1) and that CSeq agrees with the request method.
func (m *Message) Validate() error {
	if m.Get(HdrVia) == "" || m.Get(HdrFrom) == "" || m.Get(HdrTo) == "" || m.Get(HdrCallID) == "" {
		return ErrMissingHeader
	}
	_, method, ok := m.CSeq()
	if !ok {
		return ErrMissingHeader
	}
	if m.IsRequest() && method != m.Method {
		return errors.New("sip: CSeq method does not match request method")
	}
	return nil
}

// ---------------------------------------------------------------- headers

// Get returns the first value of a header (the whole field, including any
// comma separated values), or "". name must be canonical.
func (m *Message) Get(name string) string {
	for i := range m.Headers {
		if m.Headers[i].Name == name {
			return m.Headers[i].Value
		}
	}
	return ""
}

// Has reports whether the header is present.
func (m *Message) Has(name string) bool {
	for i := range m.Headers {
		if m.Headers[i].Name == name {
			return true
		}
	}
	return false
}

// GetAll returns every field value of a header in order.
func (m *Message) GetAll(name string) []string {
	var out []string
	for i := range m.Headers {
		if m.Headers[i].Name == name {
			out = append(out, m.Headers[i].Value)
		}
	}
	return out
}

// Values returns every comma separated value of a header across all of its
// fields, for list headers such as Route, Record-Route, Path and Contact.
func (m *Message) Values(name string) []string {
	var out []string
	for i := range m.Headers {
		if m.Headers[i].Name == name {
			out = SplitList(m.Headers[i].Value, out)
		}
	}
	return out
}

// Count returns the number of fields with the given name.
func (m *Message) Count(name string) int {
	n := 0
	for i := range m.Headers {
		if m.Headers[i].Name == name {
			n++
		}
	}
	return n
}

// Set replaces every field of a header with one value (appending it when
// absent).
func (m *Message) Set(name, value string) {
	idx := -1
	out := m.Headers[:0]
	for _, h := range m.Headers {
		if h.Name == name {
			if idx < 0 {
				idx = len(out)
				out = append(out, Header{name, value})
			}
			continue
		}
		out = append(out, h)
	}
	m.Headers = out
	if idx < 0 {
		m.Headers = append(m.Headers, Header{name, value})
	}
}

// Add appends a header field after any existing fields of the same name
// (or at the end).
func (m *Message) Add(name, value string) {
	last := -1
	for i := range m.Headers {
		if m.Headers[i].Name == name {
			last = i
		}
	}
	if last < 0 || last == len(m.Headers)-1 {
		m.Headers = append(m.Headers, Header{name, value})
		return
	}
	m.Headers = append(m.Headers, Header{})
	copy(m.Headers[last+2:], m.Headers[last+1:])
	m.Headers[last+1] = Header{name, value}
}

// Prepend inserts a header field before the first field of the same name,
// or at the top of the header block. Used for Via and Record-Route.
func (m *Message) Prepend(name, value string) {
	pos := 0
	for i := range m.Headers {
		if m.Headers[i].Name == name {
			pos = i
			break
		}
	}
	m.Headers = append(m.Headers, Header{})
	copy(m.Headers[pos+1:], m.Headers[pos:])
	m.Headers[pos] = Header{name, value}
}

// Del removes every field of a header and reports how many were removed.
func (m *Message) Del(name string) int {
	out := m.Headers[:0]
	n := 0
	for _, h := range m.Headers {
		if h.Name == name {
			n++
			continue
		}
		out = append(out, h)
	}
	for i := len(out); i < len(m.Headers); i++ {
		m.Headers[i] = Header{}
	}
	m.Headers = out
	return n
}

// DelFunc removes fields of a header for which keep returns false.
func (m *Message) DelFunc(name string, drop func(value string) bool) int {
	out := m.Headers[:0]
	n := 0
	for _, h := range m.Headers {
		if h.Name == name && drop(h.Value) {
			n++
			continue
		}
		out = append(out, h)
	}
	for i := len(out); i < len(m.Headers); i++ {
		m.Headers[i] = Header{}
	}
	m.Headers = out
	return n
}

// First returns the first value of a list header: the text before the first
// top-level comma of its first field.
func (m *Message) First(name string) string {
	v := m.Get(name)
	if v == "" {
		return ""
	}
	first, _ := cutList(v)
	return first
}

// PopFirst removes the first value of a list header (the top Via, the top
// Route) and returns it.
func (m *Message) PopFirst(name string) string {
	for i := range m.Headers {
		if m.Headers[i].Name != name {
			continue
		}
		first, rest := cutList(m.Headers[i].Value)
		if rest == "" {
			m.Headers = append(m.Headers[:i], m.Headers[i+1:]...)
		} else {
			m.Headers[i].Value = rest
		}
		return first
	}
	return ""
}

// ReplaceFirst replaces the first value of a list header.
func (m *Message) ReplaceFirst(name, value string) bool {
	for i := range m.Headers {
		if m.Headers[i].Name != name {
			continue
		}
		_, rest := cutList(m.Headers[i].Value)
		if rest == "" {
			m.Headers[i].Value = value
		} else {
			m.Headers[i].Value = value + ", " + rest
		}
		return true
	}
	return false
}

// CallID returns the Call-ID.
func (m *Message) CallID() string { return m.Get(HdrCallID) }

// CSeq returns the sequence number and method.
func (m *Message) CSeq() (uint32, string, bool) {
	v := m.Get(HdrCSeq)
	sp := strings.IndexAny(v, " \t")
	if sp <= 0 {
		return 0, "", false
	}
	n, err := strconv.ParseUint(v[:sp], 10, 32)
	if err != nil {
		return 0, "", false
	}
	return uint32(n), trimSpace(v[sp+1:]), true
}

// CSeqMethod returns the CSeq method ("" if malformed).
func (m *Message) CSeqMethod() string {
	_, method, _ := m.CSeq()
	return method
}

// MaxForwards returns the Max-Forwards value, or -1 when absent/invalid.
func (m *Message) MaxForwards() int {
	v := m.Get(HdrMaxForwards)
	if v == "" {
		return -1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// TopVia parses the first Via value.
func (m *Message) TopVia() (Via, bool) {
	v := m.First(HdrVia)
	if v == "" {
		return Via{}, false
	}
	via, err := ParseVia(v)
	return via, err == nil
}

// FromAddr parses From.
func (m *Message) FromAddr() (Addr, error) { return ParseAddr(m.Get(HdrFrom)) }

// ToAddr parses To.
func (m *Message) ToAddr() (Addr, error) { return ParseAddr(m.Get(HdrTo)) }

// FromTag returns the From tag.
func (m *Message) FromTag() string { return headerTag(m.Get(HdrFrom)) }

// ToTag returns the To tag.
func (m *Message) ToTag() string { return headerTag(m.Get(HdrTo)) }

// Expires returns the Expires header value, or -1.
func (m *Message) Expires() int {
	v := m.Get(HdrExpires)
	if v == "" {
		return -1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// ContentType returns the media type without parameters, lower-cased.
func (m *Message) ContentType() string {
	v := m.Get(HdrContentType)
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.ToLower(trimSpace(v))
}

// HasOption reports whether a Require/Supported/Proxy-Require style header
// lists an option tag.
func (m *Message) HasOption(name, tag string) bool {
	for i := range m.Headers {
		if m.Headers[i].Name != name {
			continue
		}
		for _, t := range strings.Split(m.Headers[i].Value, ",") {
			if strings.EqualFold(trimSpace(t), tag) {
				return true
			}
		}
	}
	return false
}

// Clone returns a copy that can be modified independently. Strings and the
// body are shared (they are immutable).
func (m *Message) Clone() *Message {
	c := *m
	c.Headers = make([]Header, len(m.Headers), len(m.Headers)+6)
	copy(c.Headers, m.Headers)
	return &c
}

// SetBody replaces the body and Content-Type (an empty type removes it).
func (m *Message) SetBody(contentType string, body []byte) {
	m.Body = body
	if contentType == "" {
		m.Del(HdrContentType)
	} else {
		m.Set(HdrContentType, contentType)
	}
}

// ---------------------------------------------------------------- output

// AppendTo serialises the message. Content-Length is always written from the
// actual body length.
func (m *Message) AppendTo(b []byte) []byte {
	if m.IsRequest() {
		b = append(b, m.Method...)
		b = append(b, ' ')
		b = append(b, m.RequestURI...)
		b = append(b, " SIP/2.0\r\n"...)
	} else {
		b = append(b, "SIP/2.0 "...)
		b = strconv.AppendInt(b, int64(m.StatusCode), 10)
		b = append(b, ' ')
		b = append(b, m.Reason...)
		b = append(b, "\r\n"...)
	}
	for i := range m.Headers {
		h := &m.Headers[i]
		if h.Name == HdrContentLength {
			continue
		}
		b = append(b, h.Name...)
		b = append(b, ": "...)
		b = append(b, h.Value...)
		b = append(b, "\r\n"...)
	}
	b = append(b, "Content-Length: "...)
	b = strconv.AppendInt(b, int64(len(m.Body)), 10)
	b = append(b, "\r\n\r\n"...)
	return append(b, m.Body...)
}

// Bytes serialises the message into a new slice.
func (m *Message) Bytes() []byte { return m.AppendTo(make([]byte, 0, m.sizeHint())) }

// String serialises the message.
func (m *Message) String() string { return string(m.Bytes()) }

func (m *Message) sizeHint() int {
	n := 64 + len(m.RequestURI) + len(m.Reason) + len(m.Body)
	for i := range m.Headers {
		n += len(m.Headers[i].Name) + len(m.Headers[i].Value) + 4
	}
	return n
}

// Summary returns a one-line description for logs and traces.
func (m *Message) Summary() string {
	if m.IsRequest() {
		return m.Method + " " + m.RequestURI
	}
	return strconv.Itoa(m.StatusCode) + " " + m.Reason + " (" + m.CSeqMethod() + ")"
}

// ---------------------------------------------------------------- helpers

// nextLine returns the line that starts at off, without its line ending,
// and the offset of the line after it.
func nextLine(s string, off int) (string, int) {
	if eol := strings.IndexByte(s[off:], '\n'); eol >= 0 {
		return trimCR(s[off : off+eol]), off + eol + 1
	}
	return trimCR(s[off:]), len(s)
}

// unfold joins a header line with the continuation lines that follow it
// at off, each line break and the white space around it becoming one
// space, and returns the joined field and the offset after it. The
// continuation lines are measured before the field is copied, once: joining
// them one by one would copy the field again for every line, and a
// datagram folded into thousands of lines would cost the square of its
// length.
func unfold(s, line string, off int) (string, int, error) {
	n, end := len(line), off
	for folds := 0; end < len(s) && (s[end] == ' ' || s[end] == '\t'); folds++ {
		if folds == MaxFolds {
			return "", 0, ErrLimit
		}
		var cont string
		cont, end = nextLine(s, end)
		if n += 1 + len(strings.TrimSpace(cont)); n > MaxLine {
			return "", 0, ErrLimit
		}
		if hasBareCR(cont) {
			return "", 0, errBareCR
		}
	}
	var b strings.Builder
	b.Grow(n)
	b.WriteString(line)
	for p := off; p < end; {
		var cont string
		cont, p = nextLine(s, p)
		b.WriteByte(' ')
		b.WriteString(strings.TrimSpace(cont))
	}
	return b.String(), end, nil
}

// hasBareCR reports whether a line (without its line ending) has a
// carriage return with anything but white space after it. RFC 3261 §25.1
// allows a carriage return only in a line ending; a next hop that ends
// lines at one would read what follows it as another line, such as a
// header field this node never saw. One followed by white space only is
// trimmed with it.
func hasBareCR(line string) bool {
	i := strings.IndexByte(line, '\r')
	return i >= 0 && strings.TrimRight(line[i:], " \t\r") != ""
}

// trimCR removes the carriage returns that end a line: one in CRLF, and
// all of them in the CRCRLF of a sender that writes text in text mode.
func trimCR(s string) string { return strings.TrimRight(s, "\r") }

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func trimSpace(s string) string {
	i, j := 0, len(s)
	for i < j && isSpace(s[i]) {
		i++
	}
	for j > i && isSpace(s[j-1]) {
		j--
	}
	return s[i:j]
}

func trimSpaceRight(s string) string {
	j := len(s)
	for j > 0 && isSpace(s[j-1]) {
		j--
	}
	return s[:j]
}

// cutList splits a header value at the first top-level comma, honouring
// quoted strings and <...> brackets.
func cutList(v string) (first, rest string) {
	inQuote, inAngle := false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '\\' && inQuote:
			i++
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '<':
			inAngle = true
		case c == '>':
			inAngle = false
		case c == ',' && !inAngle:
			return trimSpace(v[:i]), trimSpace(v[i+1:])
		}
	}
	return trimSpace(v), ""
}

// SplitList appends every top-level comma separated value of v to dst.
func SplitList(v string, dst []string) []string {
	for v != "" {
		var first string
		first, v = cutList(v)
		if first != "" {
			dst = append(dst, first)
		}
	}
	return dst
}

func headerTag(v string) string {
	// Tag lives in the header parameters: after '>' for name-addr, else
	// after the first ';' of an addr-spec.
	p := v
	if i := strings.LastIndexByte(v, '>'); i >= 0 {
		p = v[i+1:]
	} else if i := strings.IndexByte(v, ';'); i >= 0 {
		p = v[i:]
	} else {
		return ""
	}
	t, _ := ParamValue(p, "tag")
	return t
}
