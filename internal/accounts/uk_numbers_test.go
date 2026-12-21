package accounts

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestUKHomeVoiceDialledNumber(t *testing.T) {
	a := loadBindings(t, nil)
	cfg := *a.Cfg()
	cfg.IMS.Domain, cfg.Accounts.Domain = "ims.example", "voice.example"
	a.SetConfig(&cfg)
	for _, tc := range []struct{ in, record, target string }{
		{"sip:442079460123@voice.example", "sip:+442079460123@voice.example", "sip:+442079460123@ims.example;user=phone"},
		{"sip:+442079460123@voice.example", "sip:+442079460123@voice.example", "sip:+442079460123@ims.example;user=phone"},
		{"tel:442079460123", "tel:+442079460123", "tel:+442079460123"},
		{"tel:442079460123;phone-context=example.org", "tel:442079460123;phone-context=example.org", "tel:442079460123;phone-context=example.org"},
		{"sip:999@voice.example", "sip:999@voice.example", "sip:999@ims.example;user=phone"},
		{"sip:112@voice.example", "sip:112@voice.example", "sip:112@ims.example;user=phone"},
		{"sip:*21*442079460123%23@voice.example", "sip:*21*442079460123%23@voice.example", "sip:*21*442079460123%23@ims.example;user=phone"},
		{"sip:alice@other.example", "sip:alice@other.example", "sip:alice@other.example"},
	} {
		if got := a.dialledURI(tc.in); got != tc.record {
			t.Errorf("recorded address for %q = %q, want %q", tc.in, got, tc.record)
		}
		if got := a.coreURI(tc.in); got != tc.target {
			t.Errorf("IMS target for %q = %q, want %q", tc.in, got, tc.target)
		}
	}
	for _, uri := range []string{"sip:442079460123@foreign.example", "sip:442079460123@voice.example;user=ip", "sip:442079460123;phone-context=local@voice.example;user=phone"} {
		if got := a.dialledURI(uri); got != uri {
			t.Errorf("changed scoped or non-phone address %q to %q", uri, got)
		}
	}
}

func TestUKHomeVoiceCallerDisplay(t *testing.T) {
	a := loadBindings(t, nil)
	cfg := *a.Cfg()
	cfg.Accounts.Domain = "voice.example"
	a.SetConfig(&cfg)
	for _, tc := range []struct{ display, user, want string }{
		{"442079460123", "442079460123", "+442079460123"},
		{"442079460123", "+442079460123", "+442079460123"},
		{"Reception", "442079460123", "Reception"},
		{"442079460124", "442079460123", "442079460124"},
	} {
		m := &sip.Message{}
		from := `"` + tc.display + `" <sip:` + tc.user + "@carrier.example>;tag=abc"
		m.Set(sip.HdrFrom, from)
		m.Set(sip.HdrPAssertedIdentity, "<tel:442079460123>")
		original, shown := a.presentCaller(m)
		addr, err := sip.ParseAddr(shown)
		if err != nil || original != from || m.Get(sip.HdrFrom) != from || addr.Tag() != "abc" || addr.URI.User != "+442079460123" || addr.Display != tc.want {
			t.Errorf("original %q shown %q for %q", original, shown, from)
		}
		m.Set(sip.HdrPrivacy, "id")
		_, hidden := a.presentCaller(m)
		if hidden != `"Anonymous" <sip:anonymous@anonymous.invalid>;tag=abc` {
			t.Errorf("withheld caller shown as %q", hidden)
		}
	}
}

func TestUKHomeVoiceRecordedCaller(t *testing.T) {
	const raw = "sip:442079460123@carrier.example"
	m := &sip.Message{}
	m.Set(sip.HdrFrom, "<"+raw+">;tag=abc")
	if got := recordCaller(m); got != raw {
		t.Fatalf("unmarked SIP user changed without an assertion: %q", got)
	}
	m.Set(sip.HdrPAssertedIdentity, "<tel:+442079460124>")
	if got := recordCaller(m); got != raw {
		t.Fatalf("different asserted number changed the user: %q", got)
	}
	m.Set(sip.HdrPAssertedIdentity, "<tel:+442079460123>")
	if got := recordCaller(m); got != "sip:+442079460123@carrier.example" {
		t.Fatalf("matching caller number missing: %q", got)
	}
	m.Set(sip.HdrFrom, "<sip:anonymous@anonymous.invalid>;tag=abc")
	m.Set(sip.HdrPrivacy, "id")
	if got := recordCaller(m); got != "sip:anonymous@anonymous.invalid" {
		t.Fatalf("anonymous caller changed: %q", got)
	}
}
