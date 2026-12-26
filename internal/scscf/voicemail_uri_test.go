package scscf

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// The voicemail platform's URI is configured bare or as a name-addr; the
// Request-URI of a call diverted there is the URI alone, with the
// parameters it was written with, and a value that is no URI diverts no
// call, said once in the log for each value (R7-VM-URI).
func TestVoicemailURI(t *testing.T) {
	for v, want := range map[string]string{
		"sip:vm@192.0.2.20":                                          "sip:vm@192.0.2.20",
		" sip:vm@192.0.2.20:5070;transport=tcp ":                     "sip:vm@192.0.2.20:5070;transport=tcp",
		"sip:+447700900123@vm.example;user=phone":                    "sip:+447700900123@vm.example;user=phone",
		"<sip:vm@192.0.2.20;transport=tcp>":                          "sip:vm@192.0.2.20;transport=tcp",
		`"Voice mail" <sip:+447700900123@vm.example;user=phone>;x=y`: "sip:+447700900123@vm.example;user=phone",
		"Voicemail <sips:vm@vm.example>":                             "sips:vm@vm.example",
		"tel:+447700900123":                                          "tel:+447700900123",
		"<tel:+447700900123>":                                        "tel:+447700900123",
		"<sip:vm@192.0.2.20":                                         "",
		"sip:vm@192.0.2.20>":                                         "",
		`"Voicemail <sip:vm@192.0.2.20>`:                             "",
		"sip:":                                                       "",
		"vm@192.0.2.20":                                              "",
		"sip:vm@192.0.2.20 x":                                        "",
	} {
		got, ok := voicemailURI(v)
		if want == "" && ok || want != "" && (!ok || got != want) {
			t.Errorf("%q: %q %v, want %q", v, got, ok, want)
		}
	}

	var logged bytes.Buffer
	s := &SCSCF{}
	s.Env = newHopSCSCF(t).Env
	s.Log = slog.New(slog.NewTextHandler(&logged, nil))
	for _, v := range []string{"<sip:vm@", "<sip:vm@", "sip:vm@ x", "<sip:vm@"} {
		s.warnVoicemailURI(v)
	}
	if n := strings.Count(logged.String(), "routing.voicemail.uri"); n != 3 {
		t.Errorf("logged %d times, want 3 (once for each new value):\n%s", n, logged.String())
	}
}

// With no voicemail URI, and no trunk to keep the Request-URI on, the log
// says that the URI is not set, once for each value, not that it is no
// URI (R8-VM-EMPTY).
func TestVoicemailURINotSet(t *testing.T) {
	var logged bytes.Buffer
	s := &SCSCF{}
	s.Env = newHopSCSCF(t).Env
	s.Log = slog.New(slog.NewTextHandler(&logged, nil))
	for _, v := range []string{"", "", " ", " "} {
		s.warnVoicemailURI(v)
	}
	out := logged.String()
	if n := strings.Count(out, "routing.voicemail.uri is not set"); n != 2 || strings.Contains(out, "not a URI") {
		t.Errorf("logged:\n%s\nwant that the URI is not set, once for each value", out)
	}
}
