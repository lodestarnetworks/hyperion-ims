package sip

import (
	"reflect"
	"testing"
)

func TestGlobalNumber(t *testing.T) {
	for in, want := range map[string]string{
		"tel:+447700900123":                          "+447700900123",
		"tel:447700900123":                           "+447700900123", // an HSS that drops the '+'
		"tel:+44-7700-900123":                        "+447700900123",
		"tel:07700900123;phone-context=ims.test":     "", // national, local
		"tel:1571;phone-context=ims.test":            "",
		"tel:150":                                    "",
		"tel:07700900123":                            "", // national without a context
		"sip:+447700900123@ims.test":                 "+447700900123",
		"sip:447700900123@ims.test;user=phone":       "+447700900123",
		"sip:447700900123@ims.test":                  "", // could be anything without user=phone
		"sip:001010000000001@ims.test":               "", // an IMSI-based identity
		"sip:001010000000001@ims.test;user=phone":    "", // starts with 0: not E.164
		"sip:*21*07700900123#@ims.test;user=phone":   "",
		"sip:alice@ims.test":                         "",
		"sip:+44770@ims.test":                        "", // too short
		"sip:1234567890123456@ims.test;user=phone":   "", // too long
		"sip:+447700900123;phone-context=x@ims.test": "+447700900123",
	} {
		u, err := ParseURI(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := u.GlobalNumber(); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestIdentityKeyAndPlus(t *testing.T) {
	same := [][]string{
		{"tel:447700900123", "tel:+447700900123", "<tel:+447700900123>"},
		{"sip:447700900123@IMS.test;user=phone", "sip:+447700900123@ims.test", "sip:+447700900123@ims.test;user=phone"},
	}
	for _, group := range same {
		for _, x := range group[1:] {
			if IdentityKey(x) != IdentityKey(group[0]) {
				t.Errorf("%s and %s differ: %s, %s", x, group[0], IdentityKey(x), IdentityKey(group[0]))
			}
		}
	}
	if IdentityKey("sip:447700900123@ims.test") == IdentityKey("sip:+447700900123@ims.test") {
		t.Error("a bare sip: user without user=phone must not be taken as a number")
	}
	for in, want := range map[string]string{
		"tel:447700900123":                     "tel:+447700900123",
		"sip:447700900123@ims.test;user=phone": "sip:+447700900123@ims.test;user=phone",
		"sip:+447700900123@ims.test":           "sip:+447700900123@ims.test;user=phone",
		"sip:001010000000001@ims.test":         "sip:001010000000001@ims.test",
		"tel:1571":                             "tel:1571",
		"sip:alice@ims.test":                   "sip:alice@ims.test",
	} {
		if got := PlusIdentity(in); got != want {
			t.Errorf("PlusIdentity(%s) = %s, want %s", in, got, want)
		}
	}
	if got := PhoneURI("sip:+447700900123@ims.test"); got != "sip:+447700900123@ims.test;user=phone" {
		t.Errorf("PhoneURI: %s", got)
	}
	if got := PhoneURI("sip:001010000000001@ims.test"); got != "sip:001010000000001@ims.test" {
		t.Errorf("PhoneURI changed an IMSI identity: %s", got)
	}
}

func TestPlusIdentities(t *testing.T) {
	// The VectorCore / PyHSS template spelling: the sip: number beside its
	// tel: twin is the number; the IMSI identity stays as it is.
	got := PlusIdentities([]string{"sip:001010000000001@ims.test", "sip:447700900123@ims.test", "tel:447700900123", "sip:447700900999@ims.test"})
	want := []string{"sip:001010000000001@ims.test", "sip:+447700900123@ims.test;user=phone", "tel:+447700900123", "sip:447700900999@ims.test"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q\nwant %q", got, want)
	}
	// Already right: unchanged.
	ok := []string{"sip:+447700900123@ims.test;user=phone", "tel:+447700900123"}
	if got := PlusIdentities(ok); !reflect.DeepEqual(got, ok) {
		t.Fatalf("%q", got)
	}
}

// TestNumberEscaped: a '#' in a dialled code arrives as %23.
func TestNumberEscaped(t *testing.T) {
	for in, want := range map[string]string{"sip:%23103@example.org": "#103", "sip:*21*0123%23@example.org;user=phone": "*21*0123#",
		"sip:%2A120@example.org": "*120", "sip:alice%40home@example.org": "", "sip:12%2@example.org": "", "sip:1571@example.org": "1571"} {
		u, err := ParseURI(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := u.Number(); got != want {
			t.Errorf("Number(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestUKNumber(t *testing.T) {
	for _, n := range []string{"447700900123", "44123456789", "4480012345"} {
		if got := UKNumber(n); got != "+"+n || UKNumber(got) != got {
			t.Errorf("UKNumber(%q) = %q", n, got)
		}
	}
	for _, n := range []string{"", "44", "441234", "4407700900123", "441234567890123", "4477009012a3", "00447700900123", "12025550100", "999", "*44#", "tel:447700900123"} {
		if got := UKNumber(n); got != n {
			t.Errorf("changed %q to %q", n, got)
		}
	}
}

func TestUKIdentity(t *testing.T) {
	for from, to := range map[string]string{
		"tel:447700900123;ext=9": "tel:+447700900123;ext=9",
		"sip:447700900123;ext=5@ims.example;user=phone;transport=tcp": "sip:+447700900123;ext=5@ims.example;user=phone;transport=tcp",
		"sips:447700900123@ims.example;user=phone":                    "sips:+447700900123@ims.example;user=phone",
	} {
		if got := UKIdentity(from); got != to || UKIdentity(got) != got {
			t.Errorf("UKIdentity(%q) = %q", from, got)
		}
	}
	for _, n := range []string{"tel:447700900123;phone-context=example.net", "sip:447700900123;phone-context=example.net@ims.example;user=phone", "sip:447700900123@example.net", "tel:12025550100", "tel:112", "12345", "tel:441234", "urn:service:sos"} {
		if got := UKIdentity(n); got != n {
			t.Errorf("changed %q to %q", n, got)
		}
	}
}
