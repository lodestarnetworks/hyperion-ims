package sip

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"mime"
	"mime/multipart"
	"strings"
)

// Bodies with several parts (RFC 5621). A request can carry more than a
// session description: the XML of a supplementary service beside it (a
// closed user group, a malicious call identification request, advice of
// charge). The parts travel as multipart/mixed, and everything that reads
// or rewrites the session description must find it among them.

// Part is one part of a message body.
type Part struct {
	Type    string   // its Content-Type, parameters included
	Headers []Header // its other headers (Content-Disposition, Content-ID)
	Body    []byte
}

func mediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

// Parts returns the parts of the body: one for an ordinary body, each of
// them for a multipart one. A multipart body that cannot be read is
// returned whole, as one part.
func (m *Message) Parts() []Part {
	if len(m.Body) == 0 {
		return nil
	}
	ct := m.Get(HdrContentType)
	whole := []Part{{Type: ct, Body: m.Body}}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		return whole
	}
	var out []Part
	r := multipart.NewReader(bytes.NewReader(m.Body), params["boundary"])
	for {
		p, err := r.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return whole
		}
		b, err := io.ReadAll(p)
		if err != nil {
			return whole
		}
		part := Part{Type: p.Header.Get("Content-Type"), Body: b}
		for name, values := range p.Header {
			if name == "Content-Type" || name == "Content-Length" {
				continue
			}
			for _, v := range values {
				part.Headers = append(part.Headers, Header{Name: name, Value: v})
			}
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return whole
	}
	return out
}

// BodyOf returns the first part of a media type ("application/sdp").
func (m *Message) BodyOf(ctype string) ([]byte, bool) {
	want := mediaType(ctype)
	if len(m.Body) > 0 && m.ContentType() == want {
		return m.Body, true
	}
	if !strings.HasPrefix(m.ContentType(), "multipart/") {
		return nil, false
	}
	for _, p := range m.Parts() {
		if mediaType(p.Type) == want {
			return p.Body, true
		}
	}
	return nil, false
}

// SetParts writes the body from parts: none clears it, one is an ordinary
// body, more are multipart/mixed.
func (m *Message) SetParts(parts []Part) {
	switch len(parts) {
	case 0:
		m.SetBody("", nil)
		return
	case 1:
		m.SetBody(parts[0].Type, parts[0].Body)
		return
	}
	rnd := make([]byte, 12)
	_, _ = rand.Read(rnd)
	boundary := "hx" + hex.EncodeToString(rnd)
	var b bytes.Buffer
	for _, p := range parts {
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Type: " + p.Type + "\r\n")
		for _, h := range p.Headers {
			b.WriteString(h.Name + ": " + h.Value + "\r\n")
		}
		b.WriteString("\r\n")
		b.Write(p.Body)
		b.WriteString("\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	m.SetBody("multipart/mixed;boundary="+boundary, b.Bytes())
}

// SetPart sets the part of a media type, adding it beside what the body
// already holds. headers are the part's own (a Content-Disposition).
func (m *Message) SetPart(ctype string, body []byte, headers ...Header) {
	want := mediaType(ctype)
	parts := m.Parts()
	for i := range parts {
		if mediaType(parts[i].Type) == want {
			parts[i].Type, parts[i].Body = ctype, body
			if len(headers) > 0 {
				parts[i].Headers = headers
			}
			m.SetParts(parts)
			return
		}
	}
	m.SetParts(append(parts, Part{Type: ctype, Headers: headers, Body: body}))
}

// DelPart removes the parts of a media type and reports whether there
// were any. What is left alone becomes an ordinary body again.
func (m *Message) DelPart(ctype string) bool {
	want := mediaType(ctype)
	parts := m.Parts()
	kept := parts[:0]
	for _, p := range parts {
		if mediaType(p.Type) != want {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(parts) {
		return false
	}
	m.SetParts(kept)
	return true
}

// SDP returns the session description the message carries, alone or among
// other parts; nil when it has none.
func (m *Message) SDP() []byte {
	b, _ := m.BodyOf("application/sdp")
	return b
}

// SetSDP replaces the session description, leaving any other part where
// it is. On a message with an ordinary body it replaces the body and
// keeps its Content-Type, as assigning Body does.
func (m *Message) SetSDP(body []byte) {
	if !strings.HasPrefix(m.ContentType(), "multipart/") {
		m.Body = body
		return
	}
	if len(body) == 0 {
		m.DelPart("application/sdp")
		return
	}
	m.SetPart("application/sdp", body)
}
