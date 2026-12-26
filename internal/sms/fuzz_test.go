package sms

import (
	"testing"
	"time"
	"unicode/utf8"
)

// FuzzDecoders: whatever a handset or another network sends, the relay
// and transfer layer decoders neither panic nor make invalid text.
func FuzzDecoders(f *testing.F) {
	at := time.Date(2026, 12, 22, 9, 30, 0, 0, time.UTC)
	sc := Number("+447700900000")
	f.Add([]byte{0x00, 0x01, 0x00, 0x07, 0x91, 0x44, 0x77, 0x00, 0x90, 0x00, 0xf0, 0x05, 0x01, 0x01, 0x00, 0x00, 0x00})
	parts, _ := Split("Привет, this is long enough to be sent in two parts as UCS-2 text, and then some more text to be sure.", 7, 4)
	for _, p := range parts {
		sub := &Submit{MR: 3, DA: Number("07700900123"), DCS: p.DCS, UDHI: p.UDHI, UDL: p.UDL, UD: p.UD, VPF: VPFRelative, VP: []byte{167}}
		f.Add(sub.Bytes())
		f.Add((&RP{Type: RPDataMS, Ref: 9, DA: &sc, UserData: sub.Bytes()}).Bytes())
		f.Add(NewDeliver(Number("+447700900001"), 0, p, at).Bytes())
	}
	f.Add((&StatusReport{MR: 4, RA: Number("+447700900123"), SCTS: at, DT: at, Status: StatusDelivered}).Bytes())
	f.Add(ErrorReport(5, CauseTransferRejected, FCSType0NotSupported, at))
	f.Add(Ack(6, at))
	f.Fuzz(func(t *testing.T, b []byte) {
		text := func(ud UserData) {
			if !utf8.ValidString(ud.Text) {
				t.Fatalf("invalid text %q", ud.Text)
			}
		}
		if rp, err := ParseRP(b); err == nil {
			_ = rp.Bytes()
			if s, err := ParseSubmit(rp.UserData); err == nil {
				if ud, err := s.UserData(); err == nil {
					text(ud)
				}
				_ = s.Validity(at)
				_ = s.Bytes()
			}
			_ = ParseDeliverReport(rp.UserData, rp.Type == RPErrorMS)
		}
		if s, err := ParseSubmit(b); err == nil {
			if ud, err := s.UserData(); err == nil {
				text(ud)
			}
			_ = s.Validity(at)
		}
		if d, err := ParseDeliver(b); err == nil {
			if ud, err := d.UserData(); err == nil {
				text(ud)
			}
			_ = d.Bytes()
		}
		if r, err := ParseStatusReport(b); err == nil {
			_ = r.Bytes()
		}
		_ = ParseDeliverReport(b, true)
		if s := DecodeGSM7(b); !utf8.ValidString(s) {
			t.Fatalf("invalid GSM 7-bit text %q", s)
		}
		if s := DecodeUCS2(b); !utf8.ValidString(s) {
			t.Fatalf("invalid UCS-2 text %q", s)
		}
		if len(b) > 2 {
			_ = Unpack(b[2:], int(b[0]), int(b[1])%8)
		}
	})
}
