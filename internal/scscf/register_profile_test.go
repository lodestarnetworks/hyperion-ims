package scscf

import "testing"

// The temporary public identity of a private identity is the one a handset
// without an ISIM derives from the same IMSI (TS 23.003 §13.4B), and
// nothing else (REG-1).
func TestTemporaryIMPU(t *testing.T) {
	const impi = "001010123456789@ims.mnc001.mcc001.3gppnetwork.org"
	for impu, want := range map[string]bool{
		"sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org":   true,
		"<sip:001010123456789@IMS.mnc001.mcc001.3gppnetwork.org>": true,
		"sip:001010123456780@ims.mnc001.mcc001.3gppnetwork.org":   false,
		"sip:001010123456789@ims.example.org":                     false,
		"sip:+447700900123@ims.mnc001.mcc001.3gppnetwork.org":     false,
		"tel:+447700900123": false,
		"":                  false,
	} {
		if got := temporaryIMPU(impi, impu); got != want {
			t.Errorf("%q: %v, want %v", impu, got, want)
		}
	}
	// A private identity that is not an IMSI has no temporary public one.
	for impi, impu := range map[string]string{
		"alice@ims.example.org":    "sip:alice@ims.example.org",
		"12345@ims.example.org":    "sip:12345@ims.example.org",
		"0010101234567890@ims.org": "sip:0010101234567890@ims.org",
		"001010123456789":          "sip:001010123456789",
	} {
		if temporaryIMPU(impi, impu) {
			t.Errorf("%s: %s taken for its temporary public identity", impi, impu)
		}
	}
}
