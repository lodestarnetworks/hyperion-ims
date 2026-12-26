package sms

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPackHelloHello(t *testing.T) {
	sept, ok := GSM7("hellohello")
	if !ok {
		t.Fatal("hellohello is GSM 7-bit")
	}
	if got := strings.ToUpper(hex.EncodeToString(Pack(sept, 0))); got != "E8329BFD4697D9EC37" {
		t.Fatalf("packed %s", got)
	}
	if got := DecodeGSM7(Unpack(unhex(t, "E8329BFD4697D9EC37"), 10, 0)); got != "hellohello" {
		t.Fatalf("unpacked %q", got)
	}
}

// TestDeliverKnown decodes and re-encodes a well-known SMS-DELIVER (from
// the "SMS and the PDU format" examples; the leading service centre
// address is the modem interface's, not part of the TPDU).
func TestDeliverKnown(t *testing.T) {
	tpdu := unhex(t, "040BC87238880900F10000993092516195800AE8329BFD4697D9EC37")
	d, err := ParseDeliver(tpdu)
	if err != nil {
		t.Fatal(err)
	}
	if d.OA.Value != "27838890001" || d.OA.TON != 4 || d.OA.NPI != 8 || d.MoreMessages || d.PID != 0 || d.DCS != 0 {
		t.Fatalf("header %+v", d)
	}
	if _, off := d.SCTS.Zone(); d.SCTS.Year() != 1999 || d.SCTS.Month() != 3 || d.SCTS.Day() != 29 ||
		d.SCTS.Hour() != 15 || d.SCTS.Minute() != 16 || d.SCTS.Second() != 59 || off != 2*3600 {
		t.Fatalf("time stamp %v", d.SCTS)
	}
	ud, err := d.UserData()
	if err != nil || ud.Text != "hellohello" {
		t.Fatalf("text %q %v", ud.Text, err)
	}
	if !bytes.Equal(d.Bytes(), tpdu) {
		t.Fatalf("re-encoded %X", d.Bytes())
	}
}

func TestSubmitKnown(t *testing.T) {
	tpdu := unhex(t, "11000B916407281553F80000AA0AE8329BFD4697D9EC37")
	s, err := ParseSubmit(tpdu)
	if err != nil {
		t.Fatal(err)
	}
	if s.DA.String() != "+46708251358" || s.VPF != VPFRelative || s.MR != 0 || s.StatusReport || s.UDHI {
		t.Fatalf("header %+v", s)
	}
	if v := s.Validity(time.Now()); v != 4*24*time.Hour {
		t.Fatalf("validity %v", v)
	}
	ud, err := s.UserData()
	if err != nil || ud.Text != "hellohello" {
		t.Fatalf("text %q %v", ud.Text, err)
	}
	if !bytes.Equal(s.Bytes(), tpdu) {
		t.Fatalf("re-encoded %X", s.Bytes())
	}
	if _, err := ParseSubmit(unhex(t, "040BC87238880900F10000993092516195800AE8329BFD4697D9EC37")); err != ErrNotSubmit {
		t.Fatalf("an SMS-DELIVER is not a submit: %v", err)
	}
}

// TestGSM7Complete: every character of the default alphabet and its
// extension table survives a round trip, after a user data header (fill
// bits) too.
func TestGSM7Complete(t *testing.T) {
	var all strings.Builder
	for i, r := range gsm7Basic {
		if i != esc {
			all.WriteRune(r)
		}
	}
	for _, r := range gsm7Ext {
		all.WriteRune(r)
	}
	text := all.String()
	if !IsGSM7(text) {
		t.Fatal("the alphabet is not GSM 7-bit")
	}
	if IsGSM7("naïve") || IsGSM7("😀") {
		t.Fatal("ï and emoji have no GSM 7-bit form")
	}
	for _, c := range []*Concat{nil, {Ref: 7, Parts: 2, Seq: 1}, {Ref: 0x1234, Parts: 2, Seq: 2, Wide: true}} {
		p, err := EncodePart(text, 0x00, c)
		if err != nil {
			t.Fatal(err)
		}
		ud, err := decodeUD(p.UD, p.UDL, p.UDHI, AlphabetGSM7)
		if err != nil || ud.Text != text {
			t.Fatalf("concat %+v: %q %v", c, ud.Text, err)
		}
		if c != nil {
			got, ok := ud.Header.Concat()
			if !ok || got != *c {
				t.Fatalf("concat header %+v, want %+v", got, *c)
			}
		}
	}
	// An escape before an undefined code shows that code's default
	// character; a lone final escape a space.
	if got := DecodeGSM7([]byte{esc, 0x41, 0x42, esc}); got != "AB " {
		t.Fatalf("lenient escapes: %q", got)
	}
}

func TestUCS2(t *testing.T) {
	text := "Hi 👋 – ŝ"
	p, err := EncodePart(text, 0x08, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.UDL != 2*9 { // the emoji is a surrogate pair
		t.Fatalf("UDL %d", p.UDL)
	}
	ud, err := decodeUD(p.UD, p.UDL, false, AlphabetUCS2)
	if err != nil || ud.Text != text {
		t.Fatalf("%q %v", ud.Text, err)
	}
	if _, err := EncodePart("😀", 0x00, nil); err != ErrNotGSM7 {
		t.Fatalf("emoji in GSM 7-bit: %v", err)
	}
}

func TestSplit(t *testing.T) {
	// One message holds 160 GSM characters.
	if ps, err := Split(strings.Repeat("a", 160), 1, 0); err != nil || len(ps) != 1 || ps[0].UDHI {
		t.Fatalf("160: %d %v", len(ps), err)
	}
	// 153 to a part, and never between an escape and its character: '€'
	// at position 153 moves to the second part.
	text := strings.Repeat("b", 152) + "€" + strings.Repeat("c", 100)
	ps, err := Split(text, 42, 0)
	if err != nil || len(ps) != 2 {
		t.Fatalf("parts %d %v", len(ps), err)
	}
	var joined strings.Builder
	for i, p := range ps {
		if !p.UDHI || p.DCS != 0 || !bytes.Equal(p.UD[:6], []byte{5, 0, 3, 42, 2, byte(i + 1)}) {
			t.Fatalf("part %d header %X", i, p.UD[:6])
		}
		ud, err := decodeUD(p.UD, p.UDL, true, AlphabetGSM7)
		if err != nil {
			t.Fatal(err)
		}
		joined.WriteString(ud.Text)
	}
	if joined.String() != text || ps[0].UDL != 7+152 {
		t.Fatalf("joined %q (first UDL %d)", joined.String(), ps[0].UDL)
	}
	// UCS-2: 70 units alone, 67 a part, and an emoji is not split.
	if ps, err := Split(strings.Repeat("ж", 70), 1, 0); err != nil || len(ps) != 1 || ps[0].DCS != 8 {
		t.Fatalf("70 UCS-2: %d %v", len(ps), err)
	}
	text = strings.Repeat("ж", 66) + "😀" + strings.Repeat("ж", 10)
	ps, err = Split(text, 9, 0)
	if err != nil || len(ps) != 2 {
		t.Fatalf("UCS-2 parts %d %v", len(ps), err)
	}
	joined.Reset()
	for _, p := range ps {
		ud, err := decodeUD(p.UD, p.UDL, true, AlphabetUCS2)
		if err != nil {
			t.Fatal(err)
		}
		joined.WriteString(ud.Text)
	}
	if joined.String() != text || ps[0].UDL != 6+66*2 {
		t.Fatalf("UCS-2 joined %q (first UDL %d)", joined.String(), ps[0].UDL)
	}
	if _, err := Split(strings.Repeat("x", 153*3+1), 1, 3); err != ErrTooLong {
		t.Fatalf("too long: %v", err)
	}
}

func TestRP(t *testing.T) {
	sub := &Submit{MR: 9, DA: Number("+447700900123"), DCS: 0}
	p, _ := EncodePart("Hello £5 €", 0, nil)
	sub.UDL, sub.UD = p.UDL, p.UD
	sc := Number("+447700900000")
	mo := (&RP{Type: RPDataMS, Ref: 77, DA: &sc, UserData: sub.Bytes()}).Bytes()
	r, err := ParseRP(mo)
	if err != nil || r.Type != RPDataMS || r.Ref != 77 || r.OA != nil || r.DA.String() != "+447700900000" {
		t.Fatalf("RP-DATA %+v %v", r, err)
	}
	s, err := ParseSubmit(r.UserData)
	if err != nil {
		t.Fatal(err)
	}
	if ud, _ := s.UserData(); ud.Text != "Hello £5 €" || s.DA.String() != "+447700900123" || s.MR != 9 {
		t.Fatalf("submit %q %+v", ud.Text, s)
	}
	// The acknowledgement the live SMSC sends: RP-ACK, RP-User-Data with
	// an SMS-SUBMIT-REPORT (no parameters) and a UTC time stamp.
	at := time.Date(2026, 12, 4, 13, 5, 9, 0, time.UTC)
	if got := hex.EncodeToString(Ack(77, at)); got != "034d4109010062214031509000" {
		t.Fatalf("RP-ACK %s", got)
	}
	if got := hex.EncodeToString(Error(77, CauseTransferRejected)); got != "054d0115" {
		t.Fatalf("RP-ERROR %s", got)
	}
	// A handset's RP-ERROR for an SMS-DELIVER, with its report's cause.
	e, err := ParseRP(unhex(t, "040c0116410300d300"))
	if err != nil || e.Type != RPErrorMS || e.Ref != 12 || e.Cause != CauseMemoryExceeded {
		t.Fatalf("RP-ERROR %+v %v", e, err)
	}
	if rep := ParseDeliverReport(e.UserData, true); rep.FCS != FCSMemoryExceeded {
		t.Fatalf("report %+v", rep)
	}
	if a, err := ParseRP([]byte{RPAckMS, 5}); err != nil || a.Type != RPAckMS || a.Ref != 5 || a.UserData != nil {
		t.Fatalf("RP-ACK %+v %v", a, err)
	}
	if m, err := ParseRP([]byte{RPSMMA, 6}); err != nil || m.Type != RPSMMA {
		t.Fatalf("RP-SMMA %+v %v", m, err)
	}
	for _, bad := range []string{"", "00", "0001", "00010000", "0401", "040102", "0201410500"} {
		if _, err := ParseRP(unhex(t, bad)); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
	// The network's RP-DATA to a handset.
	d := NewDeliver(Number("Lodestar"), 0, p, at)
	mt := DataToMS(3, sc, d.Bytes())
	r, err = ParseRP(mt)
	if err != nil || r.Type != RPDataNet || r.OA.String() != "+447700900000" || r.DA != nil {
		t.Fatalf("RP-DATA to the handset %+v %v", r, err)
	}
	got, err := ParseDeliver(r.UserData)
	if err != nil || got.OA.TON != TONAlphanumeric || got.OA.Value != "Lodestar" || !got.SCTS.Equal(at) {
		t.Fatalf("deliver %+v %v", got, err)
	}
}

func TestAddresses(t *testing.T) {
	for in, want := range map[string]Address{
		"+447700900123": {TON: 1, NPI: 1, Value: "447700900123"},
		"447700900123":  {TON: 1, NPI: 1, Value: "447700900123"},
		"07700900123":   {TON: 0, NPI: 1, Value: "07700900123"},
		"150":           {TON: 0, NPI: 1, Value: "150"},
		"Lodestar":      {TON: 5, Value: "Lodestar"},
	} {
		if got := Number(in); got != want {
			t.Fatalf("%s: %+v", in, got)
		}
	}
	// TP addresses count digits, RP addresses octets.
	if got := hex.EncodeToString(Number("150").tpBytes()); got != "038151f0" {
		t.Fatalf("TP 150: %s", got)
	}
	a := Number("+447700900123")
	if got := hex.EncodeToString(a.rpBytes()); got != "0791447700091032" {
		t.Fatalf("RP: %s", got)
	}
	// An alphanumeric sender of eleven characters takes 20 semi-octets.
	al := Number("Hyperion IMS")
	al.Value = al.Value[:11]
	b := al.tpBytes()
	if b[0] != 20 || b[1] != 0xD0 {
		t.Fatalf("alphanumeric %X", b)
	}
	back, n, err := parseTPAddress(b)
	if err != nil || n != len(b) || back.Value != "Hyperion IM" {
		t.Fatalf("alphanumeric back %+v %d %v", back, n, err)
	}
}

func TestTimeZone(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("", -5*3600))
	b := encodeTime(at)
	if b[6] != 0x0A {
		t.Fatalf("zone octet %X", b[6])
	}
	if back := decodeTime(b); !back.Equal(at) {
		t.Fatalf("back %v", back)
	}
	r := &StatusReport{MR: 4, RA: Number("+447700900123"), SCTS: at, DT: at.Add(time.Minute), Status: StatusDelivered}
	got, err := ParseStatusReport(r.Bytes())
	if err != nil || got.MR != 4 || got.RA != r.RA || !got.DT.Equal(r.DT) || got.Status != 0 {
		t.Fatalf("status report %+v %v", got, err)
	}
}

func TestDCS(t *testing.T) {
	for dcs, want := range map[byte]Coding{
		0x00: {Alphabet: AlphabetGSM7, Class: -1},
		0x08: {Alphabet: AlphabetUCS2, Class: -1},
		0x04: {Alphabet: Alphabet8Bit, Class: -1},
		0x10: {Alphabet: AlphabetGSM7, Class: 0},
		0x18: {Alphabet: AlphabetUCS2, Class: 0},
		0x0C: {Alphabet: AlphabetGSM7, Class: -1}, // reserved: read as GSM 7-bit
		0xF0: {Alphabet: AlphabetGSM7, Class: 0},
		0xF6: {Alphabet: Alphabet8Bit, Class: 2},
		0xC8: {Alphabet: AlphabetGSM7, Class: -1},
		0xE0: {Alphabet: AlphabetUCS2, Class: -1},
	} {
		if got := ParseDCS(dcs); got != want {
			t.Fatalf("DCS %02X: %+v", dcs, got)
		}
	}
}

func TestTruncatedUserData(t *testing.T) {
	// UDL claims ten septets but only five octets follow.
	if _, err := decodeUD(unhex(t, "E8329BFD46"), 10, false, AlphabetGSM7); err == nil {
		t.Fatal("short user data decoded")
	}
	// A header longer than the data.
	if _, err := decodeUD(unhex(t, "0500"), 10, true, AlphabetUCS2); err == nil {
		t.Fatal("short header decoded")
	}
}

// TestHeader: a message's header is read alone, the text left as it is;
// one that runs past the user data, or an element past the header, does
// not parse.
func TestHeader(t *testing.T) {
	p, err := EncodePart("part one", 0, &Concat{Ref: 7, Parts: 2, Seq: 1})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDeliver(Number("+447700900001"), 0, p, time.Now())
	if h, err := d.Header(); err != nil || len(h) != 1 {
		t.Fatalf("header %v, %v", h, err)
	} else if c, ok := h.Concat(); !ok || c.Ref != 7 || c.Parts != 2 || c.Seq != 1 {
		t.Fatalf("concatenation %+v", c)
	}
	s := &Submit{UDHI: true}
	for _, ud := range []string{"", "05000301", "0470000502", "0470000502AA"} {
		s.UD = unhex(t, ud)
		if h, err := s.Header(); err == nil {
			t.Errorf("header %s read as %v", ud, h)
		}
	}
	s.UD = unhex(t, "027000AA")
	if h, err := s.Header(); err != nil || len(h) != 1 || h[0].ID != 0x70 {
		t.Fatalf("header %v, %v", h, err)
	}
	s.UDHI = false
	if h, err := s.Header(); err != nil || h != nil {
		t.Fatalf("no header read as %v, %v", h, err)
	}
}
