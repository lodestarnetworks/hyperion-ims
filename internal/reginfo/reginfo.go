// Package reginfo builds and parses the registration event package document
// (RFC 3680 application/reginfo+xml) used by the S-CSCF to tell UEs,
// P-CSCFs and application servers about registration state (TS 24.229
// §5.4.2.1).
package reginfo

import (
	"encoding/xml"
	"strconv"
	"strings"
)

// ContentType is the MIME type of the document.
const ContentType = "application/reginfo+xml"

// Doc is a reginfo document.
type Doc struct {
	XMLName       xml.Name       `xml:"urn:ietf:params:xml:ns:reginfo reginfo"`
	Version       int            `xml:"version,attr"`
	State         string         `xml:"state,attr"` // full | partial
	Registrations []Registration `xml:"registration"`
}

// Registration is the state of one address of record.
type Registration struct {
	AOR      string    `xml:"aor,attr"`
	ID       string    `xml:"id,attr"`
	State    string    `xml:"state,attr"` // init | active | terminated
	Contacts []Contact `xml:"contact"`
}

// Contact is one binding.
type Contact struct {
	ID                 string         `xml:"id,attr"`
	State              string         `xml:"state,attr"` // active | terminated
	Event              string         `xml:"event,attr"`
	DurationRegistered int            `xml:"duration-registered,attr,omitempty"`
	Expires            *int           `xml:"expires,attr,omitempty"`
	RetryAfter         int            `xml:"retry-after,attr,omitempty"`
	CallID             string         `xml:"callid,attr,omitempty"`
	CSeq               uint32         `xml:"cseq,attr,omitempty"`
	URI                string         `xml:"uri"`
	DisplayName        string         `xml:"display-name,omitempty"`
	Params             []UnknownParam `xml:"unknown-param"`
	// The contact's GRUUs for this address of record (RFC 5628).
	PubGRUU  *GRUU `xml:"urn:ietf:params:xml:ns:gruuinfo pub-gruu,omitempty"`
	TempGRUU *GRUU `xml:"urn:ietf:params:xml:ns:gruuinfo temp-gruu,omitempty"`
}

// GRUU is a pub-gruu or temp-gruu element (RFC 5628).
type GRUU struct {
	URI       string `xml:"uri,attr"`
	FirstCSeq uint32 `xml:"first-cseq,attr,omitempty"`
}

// UnknownParam carries Contact header parameters (feature tags, instance).
type UnknownParam struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

// Marshal renders the document with an XML declaration.
func (d *Doc) Marshal() []byte {
	b, _ := xml.Marshal(d)
	return append([]byte(xml.Header), b...)
}

// Parse decodes a document.
func Parse(b []byte) (*Doc, error) {
	var d Doc
	if err := xml.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// ContactParams converts Contact header parameters (";+sip.instance=...;
// +g.3gpp.icsi-ref=...") into unknown-param elements, skipping expires and q.
func ContactParams(params string) []UnknownParam {
	var out []UnknownParam
	for _, item := range strings.Split(params, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		k, v, _ := strings.Cut(item, "=")
		k = strings.TrimSpace(k)
		if strings.EqualFold(k, "expires") || strings.EqualFold(k, "q") {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		out = append(out, UnknownParam{Name: k, Value: v})
	}
	return out
}

// ID returns a short stable id for an element.
func ID(s string) string {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return strconv.FormatUint(uint64(h), 36)
}
