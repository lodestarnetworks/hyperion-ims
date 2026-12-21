package tas

import (
	"encoding/xml"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestUtCallerIDModes(t *testing.T) {
	const child = oirElement + "/default-behaviour"
	server := testUtDocument(t)
	for _, tc := range []struct {
		mode, active, behaviour string
	}{
		{"off", "false", "presentation-not-restricted"},
		{"temporary-allowed", "true", "presentation-not-restricted"},
		{"temporary-restricted", "true", "presentation-restricted"},
		{"permanent", "true", "presentation-restricted"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := Defaults(server.Cfg())
			s.OIR = tc.mode
			active, _, err := renderNode(server, s, oirElement+"/@active")
			if err != nil || string(active) != tc.active {
				t.Fatalf("active %q: %v", active, err)
			}
			value, kind, err := renderNode(server, s, child)
			if err != nil || kind != "application/xcap-el+xml" {
				t.Fatalf("default-behaviour: %s, %v", kind, err)
			}
			var wire struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			}
			if err := xml.Unmarshal(value, &wire); err != nil || wire.XMLName != (xml.Name{Space: simservsNS, Local: "default-behaviour"}) || wire.Value != tc.behaviour {
				t.Fatalf("standalone element %q: %v", value, err)
			}
			for _, path := range []string{child, oirElement, ""} {
				original := s
				value, _, err := renderNode(server, s, path)
				if err != nil {
					t.Fatal(err)
				}
				if err := applyNode(server, &s, path, http.MethodPut, value); err != nil || !reflect.DeepEqual(original, s) {
					t.Fatalf("round-trip %q: services changed or PUT failed: %+v %v", path, s, err)
				}
			}
		})
	}
}

func TestUtCallSettingsWrites(t *testing.T) {
	server := testUtDocument(t)
	s := Defaults(server.Cfg())
	s.Barring.International = true
	put := func(node, body string) {
		t.Helper()
		if err := applyNode(server, &s, node, http.MethodPut, []byte(body)); err != nil {
			t.Fatalf("PUT %s: %v", node, err)
		}
	}
	put("communication-waiting", `<ss:communication-waiting xmlns:ss="`+simservsNS+`" active="0"/>`)
	if s.CallWaiting || s.OIR != "off" {
		t.Fatalf("CW activation %v, OIR %q", s.CallWaiting, s.OIR)
	}
	put("communication-waiting/@active", "1")
	put(oirElement+"/default-behaviour", `<default-behaviour>presentation-restricted</default-behaviour>`)
	if !s.CallWaiting || !s.Barring.International || s.OIR != "off" {
		t.Fatalf("unrelated service or inactive OIR changed: %+v", s)
	}
	if err := server.Store.Set("test", s); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(server.Store.path)
	if err != nil {
		t.Fatal(err)
	}
	s, _ = reopened.Export("test")
	put(oirElement+"/@active", "true")
	if s.OIR != "temporary-restricted" {
		t.Fatalf("reactivated OIR %q", s.OIR)
	}
	put(oirElement+"/default-behaviour", `<ss:default-behaviour xmlns:ss="`+simservsNS+`">presentation-not-restricted</ss:default-behaviour>`)
	if s.OIR != "temporary-allowed" {
		t.Fatalf("OIR after child PUT %q", s.OIR)
	}
	put(oirElement, `<originating-identity-presentation-restriction active="1"/>`)
	if s.OIR != "temporary-restricted" {
		t.Fatalf("schema default %q", s.OIR)
	}
}

func TestUtRejectWrongServiceElement(t *testing.T) {
	server := testUtDocument(t)
	original := Defaults(server.Cfg())
	original.OIR = "permanent"
	for _, tc := range []struct{ node, body string }{
		{"communication-waiting", `<originating-identity-presentation active="false"/>`},
		{"communication-waiting", `<communication-waiting xmlns="urn:other" active="false"/>`},
		{"communication-waiting", `<communication-waiting active="1"/><communication-waiting active="0"/>`},
		{"communication-waiting/@active", ""},
		{"communication-waiting/@active", "False"},
		{"communication-waiting/NoReplyTimer", "45"},
		{oirElement + "/@active", "false"},
		{oirElement + "/default-behaviour", `<default-behaviour>presentation-not-restricted</default-behaviour>`},
		{oirElement + "/default-behaviour", `<default-behaviour xmlns="urn:other">presentation-restricted</default-behaviour>`},
		{oirElement + "/default-behaviour", `<default-behaviour>unrecognised</default-behaviour>`},
		{oirElement, `<originating-identity-presentation-restriction><x:default-behaviour xmlns:x="urn:other"/></originating-identity-presentation-restriction>`},
		{"", `<simservs xmlns="` + simservsNS + `"><communication-waiting active="0"/><originating-identity-presentation-restriction active="false"/></simservs>`},
		{"", `<unexpected xmlns="` + simservsNS + `"><communication-waiting active="0"/></unexpected>`},
	} {
		s := original
		if err := applyNode(server, &s, tc.node, http.MethodPut, []byte(tc.body)); err == nil || !reflect.DeepEqual(original, s) {
			t.Errorf("PUT %s %s: services changed or request accepted, %v", tc.node, strings.TrimSpace(tc.body), err)
		}
	}
}

func TestCallerIDServiceCodes(t *testing.T) {
	server := testUtDocument(t)
	caller := served{key: "test"}
	check := func(code, mode, message string) {
		t.Helper()
		reply, handled := server.mmi(caller, code)
		svc, _ := server.Services(caller.key)
		if !handled || !strings.Contains(reply, message) || svc.OIR != mode {
			t.Fatalf("%s: reply %q, mode %q", code, reply, svc.OIR)
		}
	}
	check("*31#", "temporary-restricted", "now withheld")
	check("*#31#", "temporary-restricted", "is withheld")
	check("#31#", "off", "now shown")
	svc, _ := server.Services(caller.key)
	if !svc.OIRInactiveRestricted {
		t.Fatal("deactivation lost the configured temporary default")
	}
	svc.OIR = "permanent"
	if err := server.Store.Set(caller.key, svc); err != nil {
		t.Fatal(err)
	}
	check("#31#", "permanent", "requires your number to be withheld")
	check("*31#", "permanent", "requires your number to be withheld")
	check("*#31#", "permanent", "is withheld")
}

func TestUtBSFRealm(t *testing.T) {
	server := testUtDocument(t)
	cfg := server.Cfg()
	cfg.IMS.Domain = "ims.mnc002.mcc001.3gppnetwork.org"
	cfg.TAS.Ut.BSFHost = "bsf.mnc002.mcc001.pub.3gppnetwork.org"
	if !server.bsfRealm(cfg.TAS.Ut.BSFHost) || !server.bsfRealm("bsf.ims.mnc002.mcc001.pub.3gppnetwork.org") || server.bsfRealm("bsf.foreign.invalid") {
		t.Fatal("incorrect PLMN BSF realm selection")
	}
	cfg.TAS.Ut.BSFHost = "bsf.custom.example"
	if !server.bsfRealm(cfg.TAS.Ut.BSFHost) || server.bsfRealm("bsf.ims.mnc002.mcc001.pub.3gppnetwork.org") {
		t.Fatal("site BSF realm override lost")
	}
}
