package scscf

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestRegistrationNumberPresentation(t *testing.T) {
	const (
		bare      = "sip:447700900123@ims.test"
		plus      = "sip:+447700900123@ims.test"
		phone     = plus + ";user=phone"
		temporary = "sip:001010000000001@ims.test"
	)
	for _, tc := range []struct {
		name, registered string
		profile          []ifc.PublicIdentity
		associated, gruu string
	}{
		{"paired alias", bare, []ifc.PublicIdentity{{URI: bare}, {URI: "tel:447700900123"}},
			"<" + phone + ">, <tel:+447700900123>", plus},
		{"explicit phone without tel", temporary, []ifc.PublicIdentity{{URI: temporary, Barred: true}, {URI: bare + ";user=phone"}},
			"<" + phone + ">", plus},
		{"paired short allocated line", "sip:441234@ims.test", []ifc.PublicIdentity{{URI: "sip:441234@ims.test"}, {URI: "tel:441234"}, {URI: "sip:+441234@ims.test"}, {URI: "tel:+441234"}},
			"<sip:+441234@ims.test>, <tel:+441234>", "sip:+441234@ims.test"},
		{"unmarked numeric username", bare, []ifc.PublicIdentity{{URI: bare}, {URI: "tel:447700900124"}},
			"<" + bare + ">, <tel:+447700900124>", bare},
		{"barred alias", bare, []ifc.PublicIdentity{{URI: bare, Barred: true}, {URI: "tel:447700900123"}, {URI: "sip:desk@ims.test"}},
			"<tel:+447700900123>, <sip:desk@ims.test>", "sip:desk@ims.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := registrar.New()
			sub := &ifc.Subscription{Profiles: []ifc.ServiceProfile{{Identities: tc.profile}}}
			rec, _ := store.Save(registrar.Registration{IMPU: tc.registered, Sub: sub,
				Contacts: []*registrar.Contact{{URI: "sip:device@192.0.2.1", Expires: time.Now().Add(time.Hour)}}})
			if got := associatedURIs(rec); got != tc.associated {
				t.Errorf("P-Associated-URI = %q, want %q", got, tc.associated)
			}
			if got := gruuIdentity(rec); got != tc.gruu {
				t.Errorf("GRUU identity = %q, want %q", got, tc.gruu)
			}
			if rec.IMPU != tc.registered {
				t.Fatal("changed HSS registration identity")
			}
			for _, id := range []string{tc.registered, tc.gruu} {
				if got, ok := store.Get(id); !ok || got.IMPU != tc.registered {
					t.Errorf("lost registration lookup for %q", id)
				}
			}
		})
	}
}

func TestServedNumberRetainsPhoneMarkerForLookup(t *testing.T) {
	for raw, want := range map[string]string{
		"sip:447700900123@IMS.test;user=phone": "sip:+447700900123@ims.test",
		"sip:447700900123@IMS.test":            "sip:447700900123@ims.test",
		"tel:447700900123":                     "tel:+447700900123",
		"tel:999":                              "tel:999",
	} {
		m := &sip.Message{}
		m.Add(sip.HdrPAssertedIdentity, "<"+raw+">")
		if got := servedOriginating(m); got != want {
			t.Errorf("servedOriginating(%q) = %q, want %q", raw, got, want)
		}
	}
}
