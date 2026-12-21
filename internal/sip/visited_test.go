package sip

import "testing"

func TestVisitedNetworkValue(t *testing.T) {
	for in, want := range map[string]string{
		"ims.mnc002.mcc001.3gppnetwork.org": "ims.mnc002.mcc001.3gppnetwork.org",
		" lodestar ":                        "lodestar",
		"Lodestar Networks":                 `"Lodestar Networks"`,
		`a "b" \c`:                          `"a \"b\" \\c"`,
		"":                                  "",
	} {
		if got := VisitedNetworkValue(in); got != want {
			t.Errorf("VisitedNetworkValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFirstVisitedNetwork(t *testing.T) {
	for _, c := range []struct {
		values []string
		want   string
	}{
		{nil, ""},
		{[]string{""}, ""},
		{[]string{"ims.mnc002.mcc001.3gppnetwork.org"}, "ims.mnc002.mcc001.3gppnetwork.org"},
		{[]string{`"Visited, Network";rel=1, other.example`}, "Visited, Network"},
		{[]string{`"a \"q\" b"`}, `a "q" b`},
		{[]string{"first.example;x=1, second.example"}, "first.example"},
		{[]string{"", "second.example"}, "second.example"},
		{[]string{`"unterminated`}, ""},
	} {
		if got := FirstVisitedNetwork(c.values); got != c.want {
			t.Errorf("FirstVisitedNetwork(%q) = %q, want %q", c.values, got, c.want)
		}
	}
	// What VisitedNetworkValue writes reads back the same.
	for _, id := range []string{"ims.example.org", "Lodestar Networks", `odd "name"`} {
		if got := FirstVisitedNetwork([]string{VisitedNetworkValue(id)}); got != id {
			t.Errorf("round trip %q: got %q", id, got)
		}
	}
}
