package main

import (
	"slices"
	"testing"
)

func TestLocalPrefixes(t *testing.T) {
	got, err := localPrefixes("447700900, 441632960")
	if err != nil || !slices.Equal(got, []string{"447700900", "441632960"}) {
		t.Fatal(got, err)
	}
	for _, s := range []string{"", "0", "07700", "44+7", "4477,", ",44", "1,   ,2", "1234567890123456"} {
		if _, err := localPrefixes(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
