package sms

import (
	"errors"
	"time"
	"unicode/utf16"
)

// Alphabets of the data coding scheme (TS 23.038 §4).
const (
	AlphabetGSM7 = 0
	Alphabet8Bit = 1
	AlphabetUCS2 = 2
)

// Coding is a decoded TP-Data-Coding-Scheme.
type Coding struct {
	Alphabet   int
	Class      int // 0-3, or -1 for none
	Compressed bool
}

// ParseDCS interprets a TP-Data-Coding-Scheme octet (TS 23.038 §4).
// Reserved values are read as the GSM 7-bit alphabet, as the
// specification asks.
func ParseDCS(dcs byte) Coding {
	c := Coding{Class: -1}
	switch {
	case dcs&0x80 == 0: // 00xx xxxx and 01xx xxxx: general data coding
		c.Compressed = dcs&0x20 != 0
		if dcs&0x10 != 0 {
			c.Class = int(dcs & 3)
		}
		switch dcs >> 2 & 3 {
		case 1:
			c.Alphabet = Alphabet8Bit
		case 2:
			c.Alphabet = AlphabetUCS2
		}
	case dcs&0xF0 == 0xE0: // message waiting, UCS-2
		c.Alphabet = AlphabetUCS2
	case dcs&0xF0 == 0xF0: // data coding / message class
		c.Class = int(dcs & 3)
		if dcs&0x04 != 0 {
			c.Alphabet = Alphabet8Bit
		}
	}
	return c
}

// ---------------------------------------------------------------- user data header

// Information element identifiers (TS 23.040 §9.2.3.24).
const (
	IEConcat8  = 0x00
	IEPort8    = 0x04
	IEPort16   = 0x05
	IEConcat16 = 0x08
)

// IE is one information element of a user data header.
type IE struct {
	ID   byte
	Data []byte
}

// UDH is a user data header.
type UDH []IE

var errUDH = errors.New("sms: malformed user data header")

func parseUDH(b []byte) (UDH, error) {
	var h UDH
	for i := 0; i < len(b); {
		if i+2 > len(b) || i+2+int(b[i+1]) > len(b) {
			return nil, errUDH
		}
		h = append(h, IE{ID: b[i], Data: b[i+2 : i+2+int(b[i+1])]})
		i += 2 + int(b[i+1])
	}
	return h, nil
}

// Bytes encodes the header with its length octet in front.
func (h UDH) Bytes() []byte {
	out := []byte{0}
	for _, ie := range h {
		out = append(out, ie.ID, byte(len(ie.Data)))
		out = append(out, ie.Data...)
	}
	out[0] = byte(len(out) - 1)
	return out
}

// Concat is a part of a concatenated message.
type Concat struct {
	Ref   uint16
	Parts int
	Seq   int
	// Wide uses a 16-bit reference (element 0x08) instead of an 8-bit one.
	Wide bool
}

// Concat finds the concatenation element (8- or 16-bit reference).
func (h UDH) Concat() (Concat, bool) {
	for _, ie := range h {
		switch {
		case ie.ID == IEConcat8 && len(ie.Data) == 3 && ie.Data[1] > 0 && ie.Data[2] > 0:
			return Concat{Ref: uint16(ie.Data[0]), Parts: int(ie.Data[1]), Seq: int(ie.Data[2])}, true
		case ie.ID == IEConcat16 && len(ie.Data) == 4 && ie.Data[2] > 0 && ie.Data[3] > 0:
			return Concat{Ref: uint16(ie.Data[0])<<8 | uint16(ie.Data[1]), Parts: int(ie.Data[2]), Seq: int(ie.Data[3]), Wide: true}, true
		}
	}
	return Concat{}, false
}

func (c Concat) ie() IE {
	if c.Wide {
		return IE{ID: IEConcat16, Data: []byte{byte(c.Ref >> 8), byte(c.Ref), byte(c.Parts), byte(c.Seq)}}
	}
	return IE{ID: IEConcat8, Data: []byte{byte(c.Ref), byte(c.Parts), byte(c.Seq)}}
}

// ---------------------------------------------------------------- user data

// UserData is the decoded TP-User-Data of a message.
type UserData struct {
	Header UDH
	// Text is the message text for GSM 7-bit and UCS-2 coding.
	Text string
	// Data is the payload as sent: the octets for 8-bit data, the UTF-16
	// octets for UCS-2, the unpacked septets for GSM 7-bit.
	Data []byte
}

var errUD = errors.New("sms: malformed user data")

// header reads the user data header alone (none without TP-UDHI), without
// decoding the rest of the user data: what its elements ask of a handset
// does not depend on the text. It fails when the header runs past the user
// data, or an element past the header.
func header(ud []byte, udhi bool) (UDH, error) {
	if !udhi {
		return nil, nil
	}
	if len(ud) < 1 || len(ud) < 1+int(ud[0]) {
		return nil, errUDH
	}
	return parseUDH(ud[1 : 1+int(ud[0])])
}

// decodeUD reads TP-User-Data of udl (septets for GSM 7-bit, octets
// otherwise) from ud.
func decodeUD(ud []byte, udl int, udhi bool, alphabet int) (UserData, error) {
	var out UserData
	hdr := 0
	if udhi {
		if len(ud) < 1 || len(ud) < 1+int(ud[0]) {
			return out, errUD
		}
		hdr = 1 + int(ud[0])
		h, err := parseUDH(ud[1:hdr])
		if err != nil {
			return out, err
		}
		out.Header = h
	}
	if alphabet == AlphabetGSM7 {
		fill := (7 - hdr*8%7) % 7
		n := udl - (hdr*8+fill)/7
		if n < 0 || udl > 160 {
			return out, errUD
		}
		sept := Unpack(ud[hdr:], n, fill)
		if len(sept) != n {
			return out, errUD
		}
		out.Data = sept
		out.Text = DecodeGSM7(sept)
		return out, nil
	}
	if udl > len(ud) || udl < hdr || udl > 140 {
		return out, errUD
	}
	out.Data = ud[hdr:udl]
	if alphabet == AlphabetUCS2 {
		out.Text = DecodeUCS2(out.Data)
	}
	return out, nil
}

// DecodeUCS2 converts UTF-16 big-endian octets to text, joining surrogate
// pairs (an odd last octet is ignored).
func DecodeUCS2(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return string(utf16.Decode(u))
}

// EncodeUCS2 converts text to UTF-16 big-endian octets.
func EncodeUCS2(text string) []byte {
	u := utf16.Encode([]rune(text))
	out := make([]byte, 2*len(u))
	for i, v := range u {
		out[2*i], out[2*i+1] = byte(v>>8), byte(v)
	}
	return out
}

// Part is one message's TP-DCS, TP-UDL and TP-User-Data.
type Part struct {
	DCS  byte
	UDHI bool
	UDL  int
	UD   []byte
}

var (
	// ErrTooLong is a text that does not fit the parts asked for.
	ErrTooLong = errors.New("sms: text too long")
	// ErrNotGSM7 is a text with characters the GSM 7-bit alphabet lacks.
	ErrNotGSM7 = errors.New("sms: text has characters outside the GSM 7-bit alphabet")
)

// EncodePart encodes one message's text in the given coding (0x00 GSM
// 7-bit or 0x08 UCS-2; other values keep their alphabet bits), with a
// concatenation header when c is not nil.
func EncodePart(text string, dcs byte, c *Concat) (Part, error) {
	var h UDH
	if c != nil {
		h = UDH{c.ie()}
	}
	return encodeWith(text, dcs, h)
}

func encodeWith(text string, dcs byte, h UDH) (Part, error) {
	p := Part{DCS: dcs}
	var hdr []byte
	if len(h) > 0 {
		hdr = h.Bytes()
		p.UDHI = true
	}
	switch ParseDCS(dcs).Alphabet {
	case AlphabetGSM7:
		sept, ok := GSM7(text)
		if !ok {
			return p, ErrNotGSM7
		}
		fill := (7 - len(hdr)*8%7) % 7
		hs := (len(hdr)*8 + fill) / 7
		if hs+len(sept) > 160 {
			return p, ErrTooLong
		}
		p.UDL = hs + len(sept)
		p.UD = append(hdr, Pack(sept, fill)...)
	case AlphabetUCS2:
		u := EncodeUCS2(text)
		if len(hdr)+len(u) > 140 {
			return p, ErrTooLong
		}
		p.UDL = len(hdr) + len(u)
		p.UD = append(hdr, u...)
	default:
		if len(hdr)+len(text) > 140 {
			return p, ErrTooLong
		}
		p.UDL = len(hdr) + len(text)
		p.UD = append(hdr, text...)
	}
	return p, nil
}

// Split encodes text as one message, or as concatenated parts with the
// reference ref: in GSM 7-bit when every character has a GSM form (160
// characters in one message, 153 a part), otherwise in UCS-2 (70 and 67
// UTF-16 units). Characters on the extension table count twice and are
// never split from their escape, nor emoji from their surrogate pair.
func Split(text string, ref byte, maxParts int) ([]Part, error) {
	if maxParts <= 0 {
		maxParts = 10
	}
	if sept, ok := GSM7(text); ok {
		if len(sept) <= 160 {
			p, err := EncodePart(text, 0x00, nil)
			return []Part{p}, err
		}
		return splitBy(text, ref, maxParts, 0x00, 153, func(r rune) int {
			if _, ok := toExt[r]; ok {
				return 2
			}
			return 1
		})
	}
	if len(utf16.Encode([]rune(text))) <= 70 {
		p, err := EncodePart(text, 0x08, nil)
		return []Part{p}, err
	}
	return splitBy(text, ref, maxParts, 0x08, 67, func(r rune) int {
		if r >= 0x10000 {
			return 2
		}
		return 1
	})
}

func splitBy(text string, ref byte, maxParts int, dcs byte, room int, width func(rune) int) ([]Part, error) {
	var chunks []string
	start, used := 0, 0
	for i, r := range text {
		w := width(r)
		if used+w > room {
			chunks = append(chunks, text[start:i])
			start, used = i, 0
		}
		used += w
	}
	chunks = append(chunks, text[start:])
	if len(chunks) > maxParts || len(chunks) > 255 {
		return nil, ErrTooLong
	}
	parts := make([]Part, len(chunks))
	for i, ch := range chunks {
		p, err := EncodePart(ch, dcs, &Concat{Ref: uint16(ref), Parts: len(chunks), Seq: i + 1})
		if err != nil {
			return nil, err
		}
		parts[i] = p
	}
	return parts, nil
}

// ---------------------------------------------------------------- SMS-SUBMIT

// Validity period formats (TP-VPF).
const (
	VPFNone     = 0
	VPFEnhanced = 1
	VPFRelative = 2
	VPFAbsolute = 3
)

// Submit is an SMS-SUBMIT (TS 23.040 §9.2.2.2), the message a handset
// sends.
type Submit struct {
	RejectDuplicates bool
	ReplyPath        bool
	StatusReport     bool // TP-SRR
	UDHI             bool
	VPF              int
	MR               byte
	DA               Address
	PID              byte
	DCS              byte
	VP               []byte
	UDL              int
	UD               []byte
}

// MTIs of the transfer layer messages, by direction.
const (
	mtiDeliver = 0 // SC -> MS; MS -> SC: SMS-DELIVER-REPORT
	mtiSubmit  = 1 // MS -> SC; SC -> MS: SMS-SUBMIT-REPORT
	mtiStatus  = 2 // SC -> MS: SMS-STATUS-REPORT; MS -> SC: SMS-COMMAND
)

// ErrNotSubmit is a mobile originated TPDU that is not an SMS-SUBMIT.
var ErrNotSubmit = errors.New("sms: not an SMS-SUBMIT")

// ParseSubmit decodes an SMS-SUBMIT.
func ParseSubmit(b []byte) (*Submit, error) {
	if len(b) < 2 {
		return nil, errShort
	}
	if b[0]&3 != mtiSubmit {
		return nil, ErrNotSubmit
	}
	s := &Submit{RejectDuplicates: b[0]&0x04 != 0, VPF: int(b[0] >> 3 & 3), StatusReport: b[0]&0x20 != 0,
		UDHI: b[0]&0x40 != 0, ReplyPath: b[0]&0x80 != 0, MR: b[1]}
	da, n, err := parseTPAddress(b[2:])
	if err != nil {
		return nil, err
	}
	s.DA = da
	i := 2 + n
	if len(b) < i+2 {
		return nil, errShort
	}
	s.PID, s.DCS = b[i], b[i+1]
	i += 2
	switch s.VPF {
	case VPFRelative:
		if len(b) < i+1 {
			return nil, errShort
		}
		s.VP = b[i : i+1]
		i++
	case VPFEnhanced, VPFAbsolute:
		if len(b) < i+7 {
			return nil, errShort
		}
		s.VP = b[i : i+7]
		i += 7
	}
	if len(b) < i+1 {
		return nil, errShort
	}
	s.UDL = int(b[i])
	s.UD = b[i+1:]
	return s, nil
}

// UserData decodes the message's user data.
func (s *Submit) UserData() (UserData, error) {
	return decodeUD(s.UD, s.UDL, s.UDHI, ParseDCS(s.DCS).Alphabet)
}

// Header reads the message's user data header alone (none without
// TP-UDHI).
func (s *Submit) Header() (UDH, error) { return header(s.UD, s.UDHI) }

// Validity is the validity period the sender asked for (0: none, or a
// format the service centre does not read).
func (s *Submit) Validity(now time.Time) time.Duration {
	switch s.VPF {
	case VPFRelative:
		if len(s.VP) == 1 {
			return relativeValidity(s.VP[0])
		}
	case VPFAbsolute:
		if t := decodeTime(s.VP); !t.IsZero() && t.After(now) {
			return t.Sub(now)
		}
	}
	return 0
}

// Bytes encodes the SMS-SUBMIT.
func (s *Submit) Bytes() []byte {
	fo := byte(mtiSubmit) | byte(s.VPF&3)<<3
	if s.RejectDuplicates {
		fo |= 0x04
	}
	if s.StatusReport {
		fo |= 0x20
	}
	if s.UDHI {
		fo |= 0x40
	}
	if s.ReplyPath {
		fo |= 0x80
	}
	out := []byte{fo, s.MR}
	out = append(out, s.DA.tpBytes()...)
	out = append(out, s.PID, s.DCS)
	out = append(out, s.VP...)
	out = append(out, byte(s.UDL))
	return append(out, s.UD...)
}

// ---------------------------------------------------------------- SMS-DELIVER

// Deliver is an SMS-DELIVER (TS 23.040 §9.2.2.1), the message a handset
// receives.
type Deliver struct {
	// MoreMessages leaves TP-MMS clear: more messages are waiting.
	MoreMessages bool
	StatusReport bool // TP-SRI: the sender asked for a status report
	ReplyPath    bool
	UDHI         bool
	OA           Address
	PID          byte
	DCS          byte
	SCTS         time.Time
	UDL          int
	UD           []byte
}

// NewDeliver makes an SMS-DELIVER of one encoded part.
func NewDeliver(from Address, pid byte, p Part, at time.Time) *Deliver {
	return &Deliver{OA: from, PID: pid, DCS: p.DCS, UDHI: p.UDHI, UDL: p.UDL, UD: p.UD, SCTS: at}
}

// Bytes encodes the SMS-DELIVER.
func (d *Deliver) Bytes() []byte {
	fo := byte(mtiDeliver)
	if !d.MoreMessages {
		fo |= 0x04
	}
	if d.StatusReport {
		fo |= 0x20
	}
	if d.UDHI {
		fo |= 0x40
	}
	if d.ReplyPath {
		fo |= 0x80
	}
	out := []byte{fo}
	out = append(out, d.OA.tpBytes()...)
	out = append(out, d.PID, d.DCS)
	out = append(out, encodeTime(d.SCTS)...)
	out = append(out, byte(d.UDL))
	return append(out, d.UD...)
}

// ParseDeliver decodes an SMS-DELIVER.
func ParseDeliver(b []byte) (*Deliver, error) {
	if len(b) < 1 || b[0]&3 != mtiDeliver {
		return nil, errors.New("sms: not an SMS-DELIVER")
	}
	d := &Deliver{MoreMessages: b[0]&0x04 == 0, StatusReport: b[0]&0x20 != 0, UDHI: b[0]&0x40 != 0, ReplyPath: b[0]&0x80 != 0}
	oa, n, err := parseTPAddress(b[1:])
	if err != nil {
		return nil, err
	}
	d.OA = oa
	i := 1 + n
	if len(b) < i+10 {
		return nil, errShort
	}
	d.PID, d.DCS = b[i], b[i+1]
	d.SCTS = decodeTime(b[i+2 : i+9])
	d.UDL = int(b[i+9])
	d.UD = b[i+10:]
	return d, nil
}

// UserData decodes the message's user data.
func (d *Deliver) UserData() (UserData, error) {
	return decodeUD(d.UD, d.UDL, d.UDHI, ParseDCS(d.DCS).Alphabet)
}

// Header reads the message's user data header alone (none without
// TP-UDHI).
func (d *Deliver) Header() (UDH, error) { return header(d.UD, d.UDHI) }

// ---------------------------------------------------------------- reports

// Status values of a status report (TS 23.040 §9.2.3.15).
const (
	StatusDelivered = 0x00 // short message received by the SME
	StatusExpired   = 0x46 // validity period expired (permanent error)
	StatusFailed    = 0x41 // incompatible destination (permanent error)
)

// StatusReport is an SMS-STATUS-REPORT (TS 23.040 §9.2.2.3): what became
// of a message whose sender asked to know.
type StatusReport struct {
	MR     byte // TP-MR of the SMS-SUBMIT it reports on
	RA     Address
	SCTS   time.Time // when the service centre took the message
	DT     time.Time // when it was delivered (or given up)
	Status byte
}

// Bytes encodes the status report (TP-MMS set: no more messages).
func (r *StatusReport) Bytes() []byte {
	out := []byte{mtiStatus | 0x04, r.MR}
	out = append(out, r.RA.tpBytes()...)
	out = append(out, encodeTime(r.SCTS)...)
	out = append(out, encodeTime(r.DT)...)
	return append(out, r.Status)
}

// ParseStatusReport decodes an SMS-STATUS-REPORT.
func ParseStatusReport(b []byte) (*StatusReport, error) {
	if len(b) < 2 || b[0]&3 != mtiStatus {
		return nil, errors.New("sms: not an SMS-STATUS-REPORT")
	}
	r := &StatusReport{MR: b[1]}
	ra, n, err := parseTPAddress(b[2:])
	if err != nil {
		return nil, err
	}
	r.RA = ra
	i := 2 + n
	if len(b) < i+15 {
		return nil, errShort
	}
	r.SCTS = decodeTime(b[i : i+7])
	r.DT = decodeTime(b[i+7 : i+14])
	r.Status = b[i+14]
	return r, nil
}

// SubmitReport encodes the SMS-SUBMIT-REPORT a service centre returns in
// an RP-ACK (fcs < 0) or an RP-ERROR (with the TP-Failure-Cause fcs),
// TS 23.040 §9.2.2.2a, with only the time stamp.
func SubmitReport(fcs int, at time.Time) []byte {
	out := []byte{mtiSubmit}
	if fcs >= 0 {
		out = append(out, byte(fcs))
	}
	out = append(out, 0x00) // TP-PI: no optional parameters
	return append(out, encodeTime(at)...)
}

// DeliverReport is what a handset says in the SMS-DELIVER-REPORT of its
// RP-ACK or RP-ERROR (TS 23.040 §9.2.2.1a).
type DeliverReport struct {
	// FCS is the TP-Failure-Cause of an RP-ERROR's report (-1 if none).
	FCS int
}

// ParseDeliverReport reads an SMS-DELIVER-REPORT; failed says whether it
// came in an RP-ERROR (where it starts with a TP-Failure-Cause).
func ParseDeliverReport(b []byte, failed bool) DeliverReport {
	r := DeliverReport{FCS: -1}
	if failed && len(b) >= 2 && b[0]&3 == mtiDeliver {
		r.FCS = int(b[1])
	}
	return r
}

// Failure causes a handset may report, or a service centre gives for a
// message it refuses (TS 23.040 §9.2.3.22).
const (
	FCSType0NotSupported = 0x81
	FCSUnspecifiedPID    = 0x8F
	FCSDCSNotSupported   = 0x90
	FCSTPDUNotSupported  = 0xB0
	FCSBusy              = 0xC0
	FCSMemoryExceeded    = 0xD3
	FCSUnspecified       = 0xFF
)
