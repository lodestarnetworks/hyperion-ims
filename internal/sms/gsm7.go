// Package sms encodes and decodes short messages as they travel over IMS
// (SMS over IP, TS 24.341): the relay layer messages of TS 24.011 (RP-DATA,
// RP-ACK, RP-ERROR, RP-SMMA) carrying the transfer layer messages of
// TS 23.040 (SMS-SUBMIT, SMS-DELIVER, SMS-STATUS-REPORT and the reports),
// with text in the GSM 7-bit default alphabet or UCS-2 (TS 23.038).
//
// Text is converted without loss: every character of the default alphabet
// and its extension table (€, [, ], {, }, ~, \, ^, |, form feed) maps to
// its Unicode character and back, and UCS-2 carries UTF-16 surrogate pairs
// (emoji) as handsets send them.
package sms

import "strings"

// esc switches to the extension table for the next septet.
const esc = 0x1B

// gsm7Basic is the GSM 7-bit default alphabet (TS 23.038 §6.2.1); 0x1B is
// the escape to the extension table.
var gsm7Basic = [128]rune{
	'@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
	'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', esc, 'Æ', 'æ', 'ß', 'É',
	' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
	'¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
	'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
	'¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
}

// gsm7Ext is the default alphabet's extension table (TS 23.038 §6.2.1.1),
// reached by an escape.
var gsm7Ext = map[byte]rune{
	0x0A: '\f', 0x14: '^', 0x28: '{', 0x29: '}', 0x2F: '\\',
	0x3C: '[', 0x3D: '~', 0x3E: ']', 0x40: '|', 0x65: '€',
}

var (
	toBasic = map[rune]byte{}
	toExt   = map[rune]byte{}
)

func init() {
	for i, r := range gsm7Basic {
		if i != esc {
			toBasic[r] = byte(i)
		}
	}
	for c, r := range gsm7Ext {
		toExt[r] = c
	}
}

// GSM7 converts text to septets of the default alphabet (characters of
// the extension table take two). ok is false if a character has no GSM
// 7-bit form, when the text must go as UCS-2.
func GSM7(text string) (septets []byte, ok bool) {
	septets = make([]byte, 0, len(text))
	for _, r := range text {
		if c, found := toBasic[r]; found {
			septets = append(septets, c)
			continue
		}
		if c, found := toExt[r]; found {
			septets = append(septets, esc, c)
			continue
		}
		return nil, false
	}
	return septets, true
}

// IsGSM7 reports whether text can be sent in the GSM 7-bit alphabet.
func IsGSM7(text string) bool {
	for _, r := range text {
		if _, ok := toBasic[r]; ok {
			continue
		}
		if _, ok := toExt[r]; !ok {
			return false
		}
	}
	return true
}

// DecodeGSM7 converts septets of the default alphabet to text. An escape
// before a code the extension table does not define shows that code's
// default character, and a final lone escape a space (TS 23.038 §6.2.1.1).
func DecodeGSM7(septets []byte) string {
	var b strings.Builder
	b.Grow(len(septets) + len(septets)/4)
	for i := 0; i < len(septets); i++ {
		c := septets[i] & 0x7F
		if c != esc {
			b.WriteRune(gsm7Basic[c])
			continue
		}
		if i+1 >= len(septets) {
			b.WriteByte(' ')
			break
		}
		i++
		n := septets[i] & 0x7F
		if r, ok := gsm7Ext[n]; ok {
			b.WriteRune(r)
		} else if n == esc {
			b.WriteByte(' ')
		} else {
			b.WriteRune(gsm7Basic[n])
		}
	}
	return b.String()
}

// Pack packs septets into octets, least significant bit first, after
// fill bits of padding (which align text after a user data header to a
// septet boundary).
func Pack(septets []byte, fill int) []byte {
	bits := fill + 7*len(septets)
	out := make([]byte, (bits+7)/8)
	pos := fill
	for _, s := range septets {
		v := uint16(s&0x7F) << (pos % 8)
		out[pos/8] |= byte(v)
		if pos%8 > 1 {
			out[pos/8+1] |= byte(v >> 8)
		}
		pos += 7
	}
	return out
}

// Unpack takes n septets out of packed octets, skipping fill bits first.
// It returns fewer if the data runs out.
func Unpack(data []byte, n, fill int) []byte {
	out := make([]byte, 0, n)
	pos := fill
	for i := 0; i < n; i++ {
		if (pos+6)/8 >= len(data) {
			break
		}
		idx := pos / 8
		v := uint16(data[idx])
		if idx+1 < len(data) {
			v |= uint16(data[idx+1]) << 8
		}
		out = append(out, byte(v>>(pos%8))&0x7F)
		pos += 7
	}
	return out
}

// septetLen is the number of septets text takes in GSM 7-bit, or -1.
func septetLen(text string) int {
	n := 0
	for _, r := range text {
		if _, ok := toBasic[r]; ok {
			n++
		} else if _, ok := toExt[r]; ok {
			n += 2
		} else {
			return -1
		}
	}
	return n
}
