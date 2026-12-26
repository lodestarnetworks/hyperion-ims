// Package sdp parses and rewrites session descriptions (RFC 4566) for media
// anchoring, codec policy and Rx media component descriptions.
package sdp

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Line is one "x=value" line.
type Line struct {
	Type  byte
	Value string
}

// Media is one m= section.
type Media struct {
	Type     string // audio, video, text, application, message
	Port     int
	NumPorts int
	Proto    string // RTP/AVP, RTP/AVPF, RTP/SAVP, TCP/MSRP...
	Formats  []string
	Lines    []Line // c=, b=, a= ... following the m= line
}

// Session is a parsed session description.
type Session struct {
	Lines []Line // session level, in order
	Media []*Media
}

// ErrSDP reports an unparseable description.
var ErrSDP = errors.New("sdp: malformed session description")

// ErrLimit reports a description beyond the limits below. It is an ErrSDP
// too, so a function that cannot read a description treats it the same;
// one that answers an offer can tell it apart (488 Not Acceptable Here,
// RFC 3261 §21.4.26).
var ErrLimit = fmt.Errorf("%w (too large)", ErrSDP)

// Limits on what Parse accepts. They are far above what a handset or a
// browser offers (a WebRTC offer with audio, two video streams and a data
// channel has some 500 lines), and they bound the work a description
// causes in every function that reads or rewrites it, and the streams a
// media anchor opens for it.
const (
	MaxSize    = 64 << 10 // bytes
	MaxLines   = 2048
	MaxMedia   = 32  // m= sections
	MaxFormats = 128 // formats of one m= line (an RTP payload type has 7 bits)
)

// Parse decodes a session description, tolerating LF line endings.
func Parse(b []byte) (*Session, error) {
	if len(b) > MaxSize {
		return nil, ErrLimit
	}
	s := &Session{}
	var cur *Media
	text := string(b)
	lines := 0
	for text != "" {
		var line string
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			line, text = text[:i], text[i+1:]
		} else {
			line, text = text, ""
		}
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if lines++; lines > MaxLines {
			return nil, ErrLimit
		}
		if len(line) < 2 || line[1] != '=' {
			return nil, ErrSDP
		}
		l := Line{Type: line[0], Value: line[2:]}
		if l.Type == 'm' {
			if len(s.Media) == MaxMedia {
				return nil, ErrLimit
			}
			f := strings.Fields(l.Value)
			if len(f) < 3 {
				return nil, ErrSDP
			}
			if len(f)-3 > MaxFormats {
				return nil, ErrLimit
			}
			m := &Media{Type: f[0], Proto: f[2], NumPorts: 1}
			port := f[1]
			if i := strings.IndexByte(port, '/'); i >= 0 {
				// RFC 4566 §5.14: <port>/<number of ports>.
				n, err := strconv.Atoi(port[i+1:])
				if err != nil || n < 1 || n > 65535 {
					return nil, ErrSDP
				}
				m.NumPorts = n
				port = port[:i]
			}
			p, err := strconv.Atoi(port)
			if err != nil || p < 0 || p > 65535 {
				return nil, ErrSDP
			}
			m.Port = p
			m.Formats = append([]string(nil), f[3:]...)
			s.Media = append(s.Media, m)
			cur = m
			continue
		}
		if cur != nil {
			cur.Lines = append(cur.Lines, l)
		} else {
			s.Lines = append(s.Lines, l)
		}
	}
	if len(s.Lines) == 0 || s.Lines[0].Type != 'v' {
		return nil, ErrSDP
	}
	return s, nil
}

// Bytes serialises the description with CRLF line endings.
func (s *Session) Bytes() []byte {
	var b strings.Builder
	for _, l := range s.Lines {
		b.WriteByte(l.Type)
		b.WriteByte('=')
		b.WriteString(l.Value)
		b.WriteString("\r\n")
	}
	for _, m := range s.Media {
		b.WriteString("m=")
		b.WriteString(m.Type)
		b.WriteByte(' ')
		b.WriteString(strconv.Itoa(m.Port))
		if m.NumPorts > 1 {
			b.WriteByte('/')
			b.WriteString(strconv.Itoa(m.NumPorts))
		}
		b.WriteByte(' ')
		b.WriteString(m.Proto)
		for _, f := range m.Formats {
			b.WriteByte(' ')
			b.WriteString(f)
		}
		b.WriteString("\r\n")
		for _, l := range m.Lines {
			b.WriteByte(l.Type)
			b.WriteByte('=')
			b.WriteString(l.Value)
			b.WriteString("\r\n")
		}
	}
	return []byte(b.String())
}

// MLine returns the m= line text of a media section.
func (m *Media) MLine() string {
	var b strings.Builder
	b.WriteString(m.Type + " " + strconv.Itoa(m.Port))
	if m.NumPorts > 1 {
		b.WriteString("/" + strconv.Itoa(m.NumPorts))
	}
	b.WriteString(" " + m.Proto)
	for _, f := range m.Formats {
		b.WriteString(" " + f)
	}
	return b.String()
}

func find(lines []Line, t byte) (int, bool) {
	for i, l := range lines {
		if l.Type == t {
			return i, true
		}
	}
	return -1, false
}

// Origin returns the o= line fields (username sess-id version nettype addrtype addr).
func (s *Session) Origin() []string {
	if i, ok := find(s.Lines, 'o'); ok {
		return strings.Fields(s.Lines[i].Value)
	}
	return nil
}

// BumpVersion increments the o= session version (RFC 3264 §8).
func (s *Session) BumpVersion() {
	i, ok := find(s.Lines, 'o')
	if !ok {
		return
	}
	f := strings.Fields(s.Lines[i].Value)
	if len(f) != 6 {
		return
	}
	if v, err := strconv.ParseUint(f[2], 10, 64); err == nil {
		f[2] = strconv.FormatUint(v+1, 10)
		s.Lines[i].Value = strings.Join(f, " ")
	}
}

// SetOriginAddr rewrites the o= address.
func (s *Session) SetOriginAddr(a netip.Addr) {
	i, ok := find(s.Lines, 'o')
	if !ok {
		return
	}
	f := strings.Fields(s.Lines[i].Value)
	if len(f) != 6 {
		return
	}
	f[4], f[5] = addrType(a), a.String()
	s.Lines[i].Value = strings.Join(f, " ")
}

func addrType(a netip.Addr) string {
	if a.Is4() || a.Is4In6() {
		return "IP4"
	}
	return "IP6"
}

func parseConn(v string) (netip.Addr, bool) {
	f := strings.Fields(v)
	if len(f) < 3 {
		return netip.Addr{}, false
	}
	host := f[2]
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	a, err := netip.ParseAddr(host)
	return a, err == nil
}

// Addr returns the connection address of a media section (media level
// c= first, then session level).
func (s *Session) Addr(m *Media) (netip.Addr, bool) {
	if m != nil {
		if i, ok := find(m.Lines, 'c'); ok {
			return parseConn(m.Lines[i].Value)
		}
	}
	if i, ok := find(s.Lines, 'c'); ok {
		return parseConn(s.Lines[i].Value)
	}
	return netip.Addr{}, false
}

// SetAddr rewrites the connection address of one media section (or the
// session level when m is nil).
func (s *Session) SetAddr(m *Media, a netip.Addr) {
	v := "IN " + addrType(a) + " " + a.Unmap().String()
	if m == nil {
		if i, ok := find(s.Lines, 'c'); ok {
			s.Lines[i].Value = v
			return
		}
		// c= goes after o=, s=, i=, u=, e=, p= and before b=/t=.
		pos := len(s.Lines)
		for i, l := range s.Lines {
			if l.Type == 'b' || l.Type == 't' || l.Type == 'a' {
				pos = i
				break
			}
		}
		s.Lines = append(s.Lines[:pos], append([]Line{{'c', v}}, s.Lines[pos:]...)...)
		return
	}
	if i, ok := find(m.Lines, 'c'); ok {
		m.Lines[i].Value = v
		return
	}
	pos := 0
	for pos < len(m.Lines) && m.Lines[pos].Type == 'i' {
		pos++
	}
	m.Lines = append(m.Lines[:pos], append([]Line{{'c', v}}, m.Lines[pos:]...)...)
}

// Attr returns the first value of a media (or session, when m is nil)
// attribute: for "a=rtcp:9001" Attr(m,"rtcp") returns "9001".
func (s *Session) Attr(m *Media, name string) (string, bool) {
	lines := s.Lines
	if m != nil {
		lines = m.Lines
	}
	for _, l := range lines {
		if l.Type != 'a' {
			continue
		}
		k, v, _ := strings.Cut(l.Value, ":")
		if k == name {
			return v, true
		}
	}
	return "", false
}

// Attrs returns every value of an attribute in a media section.
func (m *Media) Attrs(name string) []string {
	var out []string
	for _, l := range m.Lines {
		if l.Type != 'a' {
			continue
		}
		k, v, _ := strings.Cut(l.Value, ":")
		if k == name {
			out = append(out, v)
		}
	}
	return out
}

// SetAttr replaces (or appends) a media attribute.
func (m *Media) SetAttr(name, value string) {
	v := name
	if value != "" {
		v += ":" + value
	}
	for i, l := range m.Lines {
		if l.Type != 'a' {
			continue
		}
		k, _, _ := strings.Cut(l.Value, ":")
		if k == name {
			m.Lines[i].Value = v
			return
		}
	}
	m.Lines = append(m.Lines, Line{'a', v})
}

// DelAttr removes every instance of a media attribute.
func (m *Media) DelAttr(name string) {
	out := m.Lines[:0]
	for _, l := range m.Lines {
		if l.Type == 'a' {
			k, _, _ := strings.Cut(l.Value, ":")
			if k == name {
				continue
			}
		}
		out = append(out, l)
	}
	m.Lines = out
}

// Direction returns sendrecv, sendonly, recvonly or inactive (media level,
// then session level, default sendrecv).
func (s *Session) Direction(m *Media) string {
	for _, d := range []string{"sendrecv", "sendonly", "recvonly", "inactive"} {
		if m != nil {
			if _, ok := s.Attr(m, d); ok {
				return d
			}
		}
	}
	for _, d := range []string{"sendrecv", "sendonly", "recvonly", "inactive"} {
		if _, ok := s.Attr(nil, d); ok {
			return d
		}
	}
	return "sendrecv"
}

// Bandwidth returns a b= value of the given modifier ("AS", "RS", "RR",
// "TIAS") at media level, falling back to session level; -1 when absent.
func (s *Session) Bandwidth(m *Media, mod string) int {
	for _, lines := range [][]Line{mediaLines(m), s.Lines} {
		for _, l := range lines {
			if l.Type != 'b' {
				continue
			}
			k, v, _ := strings.Cut(l.Value, ":")
			if strings.EqualFold(k, mod) {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					return n
				}
			}
		}
	}
	return -1
}

func mediaLines(m *Media) []Line {
	if m == nil {
		return nil
	}
	return m.Lines
}

// Codec describes one payload format of a media section.
type Codec struct {
	PT      string
	Name    string // encoding name from a=rtpmap, upper-cased
	Rate    int
	Params  string // channels
	Fmtp    string
	Dynamic bool
	// AS is the media section's b=AS (kbit/s): what the party that wrote
	// the SDP is prepared to receive, IP and UDP headers included. 0 when
	// the section has none.
	AS int `json:"as,omitempty"`
}

var staticPT = map[string]Codec{
	"0": {Name: "PCMU", Rate: 8000}, "3": {Name: "GSM", Rate: 8000}, "4": {Name: "G723", Rate: 8000},
	"8": {Name: "PCMA", Rate: 8000}, "9": {Name: "G722", Rate: 8000}, "18": {Name: "G729", Rate: 8000},
	"13": {Name: "CN", Rate: 8000}, "34": {Name: "H263", Rate: 90000},
}

// Codecs lists the payload formats with their rtpmap/fmtp.
func (m *Media) Codecs() []Codec {
	out := make([]Codec, 0, len(m.Formats))
	as := 0
	for _, l := range m.Lines {
		if l.Type != 'b' {
			continue
		}
		if k, v, _ := strings.Cut(l.Value, ":"); strings.EqualFold(k, "AS") {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				as = n
			}
		}
	}
	// What the lines say about each payload type is gathered in one pass:
	// looking through the lines for each format would cost the number of
	// formats times the number of lines.
	attrs := m.payloadAttrs()
	for _, f := range m.Formats {
		c := Codec{PT: f, AS: as}
		if st, ok := staticPT[f]; ok {
			c.Name, c.Rate = st.Name, st.Rate
		} else {
			c.Dynamic = true
		}
		if a, ok := attrs[f]; ok {
			if a.hasName {
				c.Name = a.name
			}
			if a.hasRate {
				c.Rate = a.rate
			}
			if a.hasParams {
				c.Params = a.params
			}
			if a.hasFmtp {
				c.Fmtp = a.fmtp
			}
		}
		out = append(out, c)
	}
	return out
}

// ptAttrs is what the a=rtpmap and a=fmtp lines of one payload type say.
// Where several lines say the same thing, the last one counts.
type ptAttrs struct {
	name, params, fmtp                   string
	rate                                 int
	hasName, hasRate, hasParams, hasFmtp bool
}

// payloadAttrs reads the a=rtpmap and a=fmtp lines of a media section,
// by payload type.
func (m *Media) payloadAttrs() map[string]*ptAttrs {
	var attrs map[string]*ptAttrs
	for _, l := range m.Lines {
		if l.Type != 'a' {
			continue
		}
		rest, rtpmap := strings.CutPrefix(l.Value, "rtpmap:")
		if !rtpmap {
			var fmtp bool
			if rest, fmtp = strings.CutPrefix(l.Value, "fmtp:"); !fmtp {
				continue
			}
		}
		pt, v, ok := strings.Cut(rest, " ")
		if !ok {
			continue
		}
		a := attrs[pt]
		if a == nil {
			if attrs == nil {
				attrs = map[string]*ptAttrs{}
			}
			a = &ptAttrs{}
			attrs[pt] = a
		}
		if !rtpmap {
			a.fmtp, a.hasFmtp = strings.TrimSpace(v), true
			continue
		}
		parts := strings.Split(strings.TrimSpace(v), "/")
		a.name, a.hasName = strings.ToUpper(parts[0]), true
		if len(parts) > 1 {
			a.rate, _ = strconv.Atoi(parts[1])
			a.hasRate = true
		}
		if len(parts) > 2 {
			a.params, a.hasParams = parts[2], true
		}
	}
	return attrs
}

// RemoveFormats drops payload formats for which drop returns true, along
// with their rtpmap, fmtp and rtcp-fb attributes. It reports how many
// formats remain.
func (m *Media) RemoveFormats(drop func(Codec) bool) int {
	removed := map[string]bool{}
	for _, c := range m.Codecs() {
		if drop(c) {
			removed[c.PT] = true
		}
	}
	if len(removed) == 0 {
		return len(m.Formats)
	}
	keep := m.Formats[:0]
	for _, f := range m.Formats {
		if !removed[f] {
			keep = append(keep, f)
		}
	}
	m.Formats = keep
	lines := m.Lines[:0]
	for _, l := range m.Lines {
		if l.Type == 'a' {
			k, v, _ := strings.Cut(l.Value, ":")
			if k == "rtpmap" || k == "fmtp" || k == "rtcp-fb" {
				pt, _, _ := strings.Cut(v, " ")
				if removed[pt] {
					continue
				}
			}
		}
		lines = append(lines, l)
	}
	m.Lines = lines
	return len(m.Formats)
}

// KeepOnly reorders/filters formats so that only the listed codec names
// remain (telephone-event and CN are kept when allowDTMF is set).
func (m *Media) KeepOnly(names []string, allowDTMF bool) int {
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[strings.ToUpper(n)] = true
	}
	return m.RemoveFormats(func(c Codec) bool {
		if allowDTMF && (c.Name == "TELEPHONE-EVENT" || c.Name == "CN") {
			return false
		}
		return !allowed[c.Name]
	})
}

// LinesText returns the session level, m= line and media level lines of one
// media section as SDP text, as Rx Codec-Data carries them (TS 29.214 §5.3.7).
func (s *Session) LinesText(m *Media) string {
	var b strings.Builder
	b.WriteString("m=" + m.MLine() + "\n")
	for _, l := range m.Lines {
		if l.Type == 'a' || l.Type == 'b' {
			b.WriteByte(l.Type)
			b.WriteByte('=')
			b.WriteString(l.Value)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// iceAttrs are the ICE (RFC 8839) attributes a media anchor removes: the
// candidates name the endpoints' own addresses, which must not be used
// once media goes through the anchor.
var iceAttrs = map[string]bool{"candidate": true, "remote-candidates": true, "end-of-candidates": true,
	"ice-ufrag": true, "ice-pwd": true, "ice-options": true, "ice-lite": true, "ice-mismatch": true, "ice-pacing": true}

// StripICE removes ICE attributes at session and media level.
func (s *Session) StripICE() {
	keep := func(lines []Line) []Line {
		out := lines[:0]
		for _, l := range lines {
			if l.Type == 'a' {
				k, _, _ := strings.Cut(l.Value, ":")
				if iceAttrs[k] {
					continue
				}
			}
			out = append(out, l)
		}
		return out
	}
	s.Lines = keep(s.Lines)
	for _, m := range s.Media {
		m.Lines = keep(m.Lines)
	}
}

// Held reports whether no active media section sends both ways (every
// stream with a port is sendonly, recvonly or inactive): a call on hold.
func (s *Session) Held() bool {
	active := 0
	for _, m := range s.Media {
		if m.Port == 0 {
			continue
		}
		active++
		if s.Direction(m) == "sendrecv" {
			return false
		}
	}
	return active > 0
}

// RejectMedia declines each offered stream without exposing any endpoint address.
func RejectMedia(offer []byte, addr string) []byte {
	s, err := Parse(offer)
	if err != nil || len(s.Media) == 0 {
		return nil
	}
	ipv := "IP4"
	if strings.Contains(addr, ":") {
		ipv = "IP6"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "v=0\r\no=hyperion 1 1 IN %s %s\r\ns=-\r\nc=IN %s %s\r\nt=0 0\r\n", ipv, addr, ipv, addr)
	for _, m := range s.Media {
		f := "0"
		if len(m.Formats) > 0 {
			f = m.Formats[0]
		}
		fmt.Fprintf(&b, "m=%s 0 %s %s\r\n", m.Type, m.Proto, f)
	}
	return []byte(b.String())
}
