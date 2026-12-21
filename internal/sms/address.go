package sms

import (
	"errors"
	"strings"
	"time"
)

// Types of number (TS 23.040 §9.1.2.5, TS 24.008 §10.5.4.7).
const (
	TONUnknown       = 0
	TONInternational = 1
	TONNational      = 2
	TONAlphanumeric  = 5
)

// Address is a TP or RP address: a number with its type of number and
// numbering plan, or (TP addresses only) an alphanumeric sender name.
type Address struct {
	TON byte
	NPI byte
	// Value is the digits (0-9 * # a b c) or the alphanumeric text.
	Value string
}

var (
	errShort   = errors.New("sms: message too short")
	errAddress = errors.New("sms: malformed address")
)

// Number makes an address from a number as written: "+447700900123" or a
// long number in international form ("447700900123") is international, a
// short code ("150") or a national number ("07700900123") unknown, and
// anything with letters an alphanumeric sender name.
func Number(s string) Address {
	s = strings.TrimSpace(s)
	if d, ok := strings.CutPrefix(s, "+"); ok && isDialDigits(d) {
		return Address{TON: TONInternational, NPI: 1, Value: d}
	}
	if isDialDigits(s) {
		if len(s) >= 8 && s[0] != '0' {
			return Address{TON: TONInternational, NPI: 1, Value: s}
		}
		return Address{TON: TONUnknown, NPI: 1, Value: s}
	}
	return Address{TON: TONAlphanumeric, Value: s}
}

// String writes the address as a number ("+" before an international one)
// or the sender name.
func (a Address) String() string {
	if a.TON == TONInternational && a.Value != "" {
		return "+" + a.Value
	}
	return a.Value
}

// Digits is the number without a '+' (an alphanumeric name as it is).
func (a Address) Digits() string { return a.Value }

func isDialDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune("0123456789*#abcABC", rune(s[i])) {
			return false
		}
	}
	return true
}

const bcdDigits = "0123456789*#abc"

func encodeBCD(digits string) []byte {
	out := make([]byte, (len(digits)+1)/2)
	for i := 0; i < len(digits); i++ {
		v := byte(strings.IndexByte(bcdDigits, lower(digits[i])))
		if i%2 == 0 {
			out[i/2] = 0xF0 | v
		} else {
			out[i/2] = out[i/2]&0x0F | v<<4
		}
	}
	return out
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'C' {
		return c + 'a' - 'A'
	}
	return c
}

// decodeBCD reads n digits (all of them if n < 0, up to a filler).
func decodeBCD(b []byte, n int) string {
	var s strings.Builder
	for _, x := range b {
		for _, v := range []byte{x & 0x0F, x >> 4} {
			if n >= 0 && s.Len() >= n || v == 0x0F {
				return s.String()
			}
			s.WriteByte(bcdDigits[v])
		}
	}
	return s.String()
}

func (a Address) toa() byte {
	npi := a.NPI
	if a.TON == TONAlphanumeric {
		npi = 0
	}
	return 0x80 | (a.TON&7)<<4 | npi&0x0F
}

// tpBytes encodes a TP address: its length in useful semi-octets, the
// type of address and the value (TS 23.040 §9.1.2.5).
func (a Address) tpBytes() []byte {
	if a.TON == TONAlphanumeric {
		sept, ok := GSM7(a.Value)
		if !ok {
			sept, _ = GSM7(asciiOnly(a.Value))
		}
		if len(sept) > 11 {
			sept = sept[:11]
		}
		packed := Pack(sept, 0)
		return append([]byte{byte((len(sept)*7 + 3) / 4), a.toa()}, packed...)
	}
	return append([]byte{byte(len(a.Value)), a.toa()}, encodeBCD(a.Value)...)
}

func asciiOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x7F && IsGSM7(string(r)) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

// parseTPAddress reads a TP address at the start of b and returns it with
// the octets it used.
func parseTPAddress(b []byte) (Address, int, error) {
	if len(b) < 2 {
		return Address{}, 0, errShort
	}
	semi := int(b[0])
	octets := (semi + 1) / 2
	if semi > 20 || len(b) < 2+octets {
		return Address{}, 0, errAddress
	}
	a := Address{TON: b[1] >> 4 & 7, NPI: b[1] & 0x0F}
	v := b[2 : 2+octets]
	if a.TON == TONAlphanumeric {
		a.Value = DecodeGSM7(Unpack(v, semi*4/7, 0))
	} else {
		a.Value = decodeBCD(v, semi)
	}
	return a, 2 + octets, nil
}

// rpBytes encodes an RP address: its length in octets (type of address
// and digits; 0 for no address), TS 24.011 §8.2.5.1-2.
func (a *Address) rpBytes() []byte {
	if a == nil || a.Value == "" {
		return []byte{0}
	}
	bcd := encodeBCD(a.Value)
	return append([]byte{byte(1 + len(bcd)), a.toa()}, bcd...)
}

func parseRPAddress(b []byte) (*Address, int, error) {
	if len(b) < 1 {
		return nil, 0, errShort
	}
	n := int(b[0])
	if n == 0 {
		return nil, 1, nil
	}
	if n > 11 || len(b) < 1+n {
		return nil, 0, errAddress
	}
	a := &Address{TON: b[1] >> 4 & 7, NPI: b[1] & 0x0F, Value: decodeBCD(b[2:1+n], -1)}
	return a, 1 + n, nil
}

// ---------------------------------------------------------------- time stamps

// encodeTime writes a service centre time stamp (TS 23.040 §9.2.3.11):
// year, month, day, hour, minute, second and the time zone in quarter
// hours, each as two swapped decimal digits.
func encodeTime(t time.Time) []byte {
	_, off := t.Zone()
	q := off / 900
	neg := q < 0
	if neg {
		q = -q
	}
	out := []byte{swap(t.Year() % 100), swap(int(t.Month())), swap(t.Day()), swap(t.Hour()), swap(t.Minute()), swap(t.Second()), swap(q % 80)}
	if neg {
		out[6] |= 0x08
	}
	return out
}

func swap(n int) byte { return byte(n%10)<<4 | byte(n/10%10) }

func unswap(b byte) int { return int(b&0x0F)*10 + int(b>>4) }

func decodeTime(b []byte) time.Time {
	if len(b) < 7 {
		return time.Time{}
	}
	q := int(b[6]&0x07)*10 + int(b[6]>>4)
	if b[6]&0x08 != 0 {
		q = -q
	}
	year := unswap(b[0])
	if year < 70 {
		year += 2000
	} else {
		year += 1900
	}
	zone := time.FixedZone("", q*900)
	return time.Date(year, time.Month(unswap(b[1])), unswap(b[2]), unswap(b[3]), unswap(b[4]), unswap(b[5]), 0, zone)
}

// relativeValidity converts a relative TP-Validity-Period (TS 23.040
// §9.2.3.12.1) to a duration.
func relativeValidity(v byte) time.Duration {
	switch {
	case v <= 143:
		return time.Duration(int(v)+1) * 5 * time.Minute
	case v <= 167:
		return 12*time.Hour + time.Duration(int(v)-143)*30*time.Minute
	case v <= 196:
		return time.Duration(int(v)-166) * 24 * time.Hour
	default:
		return time.Duration(int(v)-192) * 7 * 24 * time.Hour
	}
}
